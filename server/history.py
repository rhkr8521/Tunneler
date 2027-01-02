"""접속 기록. 기록이 아무리 쌓여도 터널이 느려지지 않도록 새로 생긴 것만 별도 스레드에서 파일에 쓴다."""
from __future__ import annotations

import asyncio
import contextlib
import datetime
import ipaddress
import json
import os
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Tuple

MAX_SESSIONS_PER_DAY = 300  # IP 하나의 하루 접속 기록 수
MAX_LOGINS = 5000  # 대시보드 로그인 기록. 성공과 실패를 따로 세어, 실패를 쏟아부어도 성공한 기록이 밀려나지 않는다
MAX_PROBLEMS = 5000
USUAL_DAYS = 14  # 평소 수준을 볼 때 쓰는 날 수
FLUSH_SECONDS = 5.0
SCHEMA = """
CREATE TABLE IF NOT EXISTS visits (
    sub TEXT, day TEXT, ip TEXT, count INTEGER, first TEXT, last TEXT, PRIMARY KEY (sub, day, ip)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS visits_day ON visits (day);
CREATE TABLE IF NOT EXISTS hours (
    day TEXT, sub TEXT, hour INTEGER, count INTEGER, PRIMARY KEY (day, sub, hour)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY, sub TEXT, day TEXT, ip TEXT, started TEXT, ended TEXT, proto TEXT, mapping TEXT, port INTEGER);
CREATE INDEX IF NOT EXISTS sessions_ip ON sessions (sub, ip, day, id);
CREATE INDEX IF NOT EXISTS sessions_day ON sessions (day);
CREATE INDEX IF NOT EXISTS sessions_open ON sessions (id) WHERE ended IS NULL;
CREATE TABLE IF NOT EXISTS logins (
    id INTEGER PRIMARY KEY, at TEXT, ip TEXT, agent TEXT, result TEXT, session TEXT);
CREATE TABLE IF NOT EXISTS problems (
    id TEXT PRIMARY KEY, at REAL, ended REAL, kind TEXT, subject TEXT, level TEXT, data TEXT, quiet INTEGER) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS problems_at ON problems (at);
CREATE TABLE IF NOT EXISTS traffic (
    day TEXT, sub TEXT, hour INTEGER, bytes INTEGER, PRIMARY KEY (day, sub, hour)) WITHOUT ROWID;
"""
Batch = Tuple[List[tuple], List[tuple], List[tuple]]


def _near(ip: str) -> str:
    """같은 곳으로 볼 대역. 통신사가 주소를 조금씩 바꿔도 처음 보는 곳이 되지 않게 한다."""
    try:
        return str(ipaddress.ip_network(f"{ip}/{24 if '.' in ip else 48}", strict=False))
    except ValueError:
        return ip


def _day(ago: int = 0) -> str:
    return (datetime.datetime.now() - datetime.timedelta(days=ago)).strftime("%Y-%m-%d")


class History:
    def __init__(self, path: str, keep_days: int, log: Callable[[str], None], country: Callable[[str], str] = lambda ip: ""):
        self.path, self.keep_days, self.log, self.country = path, keep_days, log, country
        self.visits: Dict[Tuple[str, str, str], List[Any]] = {}  # 아직 쓰지 않은 것
        self.hours: Dict[Tuple[str, str, int], int] = {}
        self.sessions: Dict[int, Dict[str, Any]] = {}
        self.foreign: List[List[Any]] = [[], [], []]  # 다른 서버에서 받은 방문, 접속, 시간대
        self.share: Callable[[List[Tuple[str, List[Any]]]], None] = lambda rows: None  # 이 서버에서 생긴 것을 알린다
        self.pool = ThreadPoolExecutor(1, "history")  # DB는 이 스레드에서만 쓴다
        self.flushed_at = time.monotonic()
        self.busy = False
        self.db = self._open()
        self.next_id = (self.db.execute("SELECT max(id) FROM sessions").fetchone()[0] or 0) + 1

    def _open(self) -> sqlite3.Connection:
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        for attempt in range(2):
            os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
            db = sqlite3.connect(self.path, check_same_thread=False)
            try:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA synchronous=NORMAL")
                db.executescript(SCHEMA)
                db.create_function("country", 1, self.country)
                # 이전 실행이 갑자기 끝나 닫히지 않은 접속
                db.execute("UPDATE sessions SET ended = started WHERE ended IS NULL")
                db.commit()
                return db
            except sqlite3.DatabaseError as exc:
                db.close()
                if attempt:
                    raise
                keep = f"{self.path}.corrupt-{int(time.time())}"
                os.replace(self.path, keep)
                for extra in ("-wal", "-shm"):
                    with contextlib.suppress(OSError):
                        os.unlink(self.path + extra)
                self.log(f"HISTORY damaged, starting a new one: {exc} (kept: {keep})")
        raise AssertionError

    # ----- 기록: 메모리에만 적어 두므로 바로 끝난다 -----
    def seen(self, sub: str, ip: str) -> bool:
        """방문을 센다. 같은 초에 온 요청이라 세지 않았으면 False."""
        now = datetime.datetime.now()
        key, stamp = (sub, now.strftime("%Y-%m-%d"), ip), now.strftime("%H:%M:%S")
        item = self.visits.get(key)
        if item is None:
            self.visits[key] = [1, stamp, stamp]
        elif item[2] != stamp:  # 같은 초에 온 요청은 한 번으로 센다
            item[0] += 1
            item[2] = stamp
        else:
            return False
        hour = (key[1], sub, now.hour)
        self.hours[hour] = self.hours.get(hour, 0) + 1
        return True

    def start(self, sub: str, ip: str, proto: str, mapping: str, port: int) -> Dict[str, Any]:
        now = datetime.datetime.now().replace(microsecond=0)
        rec = {"id": self.next_id, "sub": sub, "day": now.strftime("%Y-%m-%d"), "ip": ip, "start": now.isoformat(),
               "end": None, "proto": proto, "mapping": mapping, "port": port}
        self.next_id += 1
        self.sessions[rec["id"]] = rec
        return rec

    def end(self, rec: Dict[str, Any]) -> None:
        if not rec["end"]:
            rec["end"] = datetime.datetime.now().replace(microsecond=0).isoformat()
            self.sessions[rec["id"]] = rec

    def login(self, at: str, ip: str, agent: str, result: str, session: str, new_place: Callable[[], None] = lambda: None) -> None:
        """대시보드 로그인 한 번. result는 ok, password, code, blocked. 전에 로그인한 적이 없는 곳이면 new_place를 부른다."""
        def run() -> None:
            try:
                with self.db:
                    if result == "ok":
                        places = {_near(row[0]) for row in self.db.execute("SELECT DISTINCT ip FROM logins WHERE result = 'ok'")}
                        if places and _near(ip) not in places:
                            new_place()
                    self.db.execute("INSERT INTO logins (at, ip, agent, result, session) VALUES (?,?,?,?,?)",
                                    (at, ip, agent, result, session))
                    self.db.execute("DELETE FROM logins WHERE (result = 'ok') = ?1 AND id <= (SELECT id FROM logins "
                                    "WHERE (result = 'ok') = ?1 ORDER BY id DESC LIMIT 1 OFFSET ?2)", (result == "ok", MAX_LOGINS))
            except sqlite3.Error as exc:
                self.log(f"HISTORY cannot save a login: {exc}")
        self.pool.submit(run)

    # ----- 이상 감지 -----
    def problem(self, p: Dict[str, Any]) -> None:
        def run() -> None:
            try:
                with self.db:
                    self.db.execute("INSERT OR REPLACE INTO problems VALUES (?,?,?,?,?,?,?,?)", (
                        p["id"], p["at"], p["ended"], p["kind"], p["subject"], p["level"],
                        json.dumps(p["data"], ensure_ascii=False), int(p["quiet"])))
                    self.db.execute("DELETE FROM problems WHERE ended > 0 AND at < (SELECT at FROM problems ORDER BY at DESC "
                                    "LIMIT 1 OFFSET ?)", (MAX_PROBLEMS,))
            except sqlite3.Error as exc:
                self.log(f"HISTORY cannot save an alert: {exc}")
        self.pool.submit(run)

    @staticmethod
    def _problem(row: tuple) -> Dict[str, Any]:
        p = dict(zip(("id", "at", "ended", "kind", "subject", "level", "data", "quiet"), row))
        return {**p, "data": json.loads(p["data"]), "quiet": bool(p["quiet"])}

    def all_problems(self) -> List[Dict[str, Any]]:
        """시작할 때만 부른다."""
        return [self._problem(r) for r in self.db.execute("SELECT * FROM problems ORDER BY at")]

    async def problems(self, page: int, size: int) -> Tuple[List[Dict[str, Any]], int, int]:
        """끝난 문제와 한 번 일어난 일을 최근 것부터. (목록, 쪽수, 지금 쪽)"""
        def query() -> Tuple[List[Dict[str, Any]], int, int]:
            total = self.db.execute("SELECT count(*) FROM problems WHERE ended > 0").fetchone()[0]
            pages = max(1, -(-total // size))
            at = min(page, pages)
            rows = self.db.execute("SELECT * FROM problems WHERE ended > 0 ORDER BY at DESC, id LIMIT ? OFFSET ?", (size, (at - 1) * size))
            return [self._problem(r) for r in rows], pages, at
        return await self._read(query)

    async def usual(self, traffic: Dict[Tuple[str, str, int], int]) -> Dict[str, Tuple[List[int], List[int]]]:
        """터널마다 지난 날들의 이 시간대(앞뒤 한 시간 포함) 접속 수와 전송량. traffic은 그전에 더해 둘 새 전송량이다."""
        now = datetime.datetime.now()

        def query() -> Dict[str, Tuple[List[int], List[int]]]:
            with self.db:
                self.db.executemany("INSERT INTO traffic VALUES (?,?,?,?) ON CONFLICT (day, sub, hour) DO UPDATE SET bytes = bytes + excluded.bytes",
                                    [(*key, n) for key, n in traffic.items()])
            result: Dict[str, Tuple[List[int], List[int]]] = {}
            for at, (table, column) in enumerate((("hours", "count"), ("traffic", "bytes"))):
                known = dict(self.db.execute(f"SELECT sub, min(day) FROM {table} GROUP BY sub").fetchall())
                best = {(sub, day): n for sub, day, n in self.db.execute(
                    f"SELECT sub, day, max({column}) FROM {table} WHERE day >= ? AND day < ? AND hour BETWEEN ? AND ? GROUP BY sub, day",
                    (_day(USUAL_DAYS), _day(), now.hour - 1, now.hour + 1))}
                for sub, first in known.items():
                    days = [d for d in (_day(ago) for ago in range(1, USUAL_DAYS + 1)) if d >= first]
                    result.setdefault(sub, ([], []))[at].extend(best.get((sub, d), 0) for d in days)
            return result
        return await self._read(query)

    # ----- 쓰기 -----
    def _take(self) -> Batch:
        visits = [(*key, *value) for key, value in self.visits.items()]
        sessions = [tuple(rec.values()) for rec in self.sessions.values()]
        hours = [(*key, count) for key, count in self.hours.items()]
        self.visits, self.sessions, self.hours = {}, {}, {}
        rows = [("v", list(v)) for v in visits] + [("s", list(s[1:])) for s in sessions if s[5]] + [("h", list(h)) for h in hours]
        if rows:
            self.share(rows)
        foreign, self.foreign = self.foreign, [[], [], []]
        return visits + foreign[0], sessions + foreign[1], hours + foreign[2]

    def merge(self, rows: List[Any]) -> None:
        """다른 서버에서 생긴 기록을 더한다. 접속 번호는 서버마다 따로이므로 새로 매긴다."""
        for kind, values in rows:
            if kind == "s":
                values = [self.next_id, *values]
                self.next_id += 1
            self.foreign["vsh".index(kind)].append(tuple(values))

    def _write(self, batch: Batch) -> None:
        visits, sessions, hours = batch
        if not visits and not sessions and not hours:
            return
        try:
            with self.db:
                self.db.executemany(
                    "INSERT INTO visits VALUES (?,?,?,?,?,?) ON CONFLICT (sub, day, ip) DO UPDATE SET "
                    "count = count + excluded.count, first = min(first, excluded.first), last = max(last, excluded.last)", visits)
                self.db.executemany("INSERT INTO hours VALUES (?,?,?,?) ON CONFLICT (day, sub, hour) DO UPDATE SET "
                                    "count = count + excluded.count", hours)
                self.db.executemany("INSERT OR REPLACE INTO sessions VALUES (?,?,?,?,?,?,?,?,?)", sessions)
                keys = {(s[1], s[3], s[2]) for s in sessions}
                self.db.executemany(
                    "DELETE FROM sessions WHERE sub = ?1 AND ip = ?2 AND day = ?3 AND id <= (SELECT id FROM sessions "
                    f"WHERE sub = ?1 AND ip = ?2 AND day = ?3 ORDER BY id DESC LIMIT 1 OFFSET {MAX_SESSIONS_PER_DAY})",
                    keys)
        except sqlite3.Error as exc:  # 디스크가 가득 차도 터널은 계속 동작해야 한다
            self.log(f"HISTORY cannot save: {exc}")

    async def tick(self) -> None:
        if self.busy or time.monotonic() - self.flushed_at < FLUSH_SECONDS or not (self.visits or self.sessions or any(self.foreign)):
            return
        self.busy = True
        try:
            await asyncio.get_running_loop().run_in_executor(self.pool, self._write, self._take())
        finally:
            self.flushed_at = time.monotonic()
            self.busy = False

    async def prune(self) -> None:
        def run() -> None:
            try:
                with self.db:
                    for table in ("visits", "sessions", "hours", "traffic"):
                        self.db.execute(f"DELETE FROM {table} WHERE day < ?", (_day(self.keep_days),))
                    self.db.execute("DELETE FROM logins WHERE at < ?", (_day(self.keep_days),))
                    self.db.execute("DELETE FROM problems WHERE ended > 0 AND at < ?", (time.time() - self.keep_days * 86400,))
            except sqlite3.Error as exc:
                self.log(f"HISTORY cannot prune: {exc}")
        await asyncio.get_running_loop().run_in_executor(self.pool, run)

    def flush(self) -> None:
        self.pool.submit(self._write, self._take()).result()

    def close(self) -> None:
        self.flush()
        self.pool.shutdown()
        self.db.close()

    # ----- 조회: 아직 쓰지 않은 것까지 먼저 쓰고 읽는다 -----
    async def _read(self, query: Callable[[], Any]) -> Any:
        batch = self._take()

        def run() -> Any:
            self._write(batch)
            return query()
        return await asyncio.get_running_loop().run_in_executor(self.pool, run)

    async def days(self, sub: str, days: int) -> List[Dict[str, Any]]:
        return await self._read(lambda: [{"date": d, "count": n} for d, n in self.db.execute(
            "SELECT day, count(*) FROM visits WHERE sub = ? AND day >= ? GROUP BY day ORDER BY day",
            (sub, _day(days - 1)))])

    async def visitors(self, sub: str, days: int, date: str, search: str, page: int, size: int
                       ) -> Tuple[List[Dict[str, Any]], int, int, int]:
        """(목록, 전체 수, 쪽수, 지금 쪽)"""
        where = "sub = ? AND day >= ? AND day <= ? AND instr(ip, ?) > 0"
        args = (sub, date or _day(days - 1), date or "9999", search)

        def query() -> Tuple[List[Dict[str, Any]], int, int, int]:
            total = self.db.execute(f"SELECT count(*) FROM visits WHERE {where}", args).fetchone()[0]
            pages = max(1, -(-total // size))
            at = min(page, pages)
            rows = self.db.execute(f"SELECT day, ip, count, first, last FROM visits WHERE {where} "
                                   "ORDER BY day DESC, ip LIMIT ? OFFSET ?", (*args, size, (at - 1) * size))
            return ([{"date": d, "ip": ip, "count": n, "first_seen": first, "last_seen": last}
                     for d, ip, n, first, last in rows], total, pages, at)
        return await self._read(query)

    @staticmethod
    def _filter(sub: str, search: str, countries: List[str]) -> Tuple[str, Tuple[str, ...]]:
        """터널과, IP 일부 또는 국가로 거르는 조건"""
        where, args = ["1"], []
        if sub:
            where.append("sub = ?")
            args.append(sub)
        if search:
            match = ["instr(ip, ?) > 0"]
            args.append(search)
            if countries:
                match.append(f"country(ip) IN ({','.join('?' * len(countries))})")
                args += countries
            where.append(f"({' OR '.join(match)})")
        return " AND ".join(where), tuple(args)

    async def month(self, month: str, sub: str, search: str, countries: List[str]) -> Dict[str, Dict[str, int]]:
        """그 달의 날짜마다 접속한 IP 수와 접속 횟수"""
        where, args = self._filter(sub, search, countries)
        return await self._read(lambda: {d: {"ips": ips, "visits": n} for d, ips, n in self.db.execute(
            f"SELECT day, count(DISTINCT ip), sum(count) FROM visits WHERE day BETWEEN ? AND ? AND {where} GROUP BY day",
            (month + "-01", month + "-31", *args))})

    async def on_day(self, day: str, sub: str, search: str, countries: List[str], page: int, size: int
                     ) -> Tuple[List[Dict[str, Any]], int, int]:
        """그날 접속한 IP를 많이 온 순서로. (목록, 쪽수, 지금 쪽)"""
        where, args = self._filter(sub, search, countries)

        def query() -> Tuple[List[Dict[str, Any]], int, int]:
            total = self.db.execute(f"SELECT count(*) FROM visits WHERE day = ? AND {where}", (day, *args)).fetchone()[0]
            pages = max(1, -(-total // size))
            at = min(page, pages)
            rows = self.db.execute(f"SELECT sub, ip, count, first, last FROM visits WHERE day = ? AND {where} "
                                   "ORDER BY count DESC, last DESC, ip, sub LIMIT ? OFFSET ?",
                                   (day, *args, size, (at - 1) * size))
            return [dict(zip(("tunnel", "ip", "count", "first_seen", "last_seen"), row)) for row in rows], pages, at
        return await self._read(query)

    async def stats(self, sub: str, days: int, top: int) -> Dict[str, Any]:
        """최근 며칠의 합계, 날짜별·국가별·시간대별 수, 자주 온 IP. 비교할 기록이 모자라면 previous는 None."""
        start, where, args = _day(days - 1), "sub = ?" if sub else "1", (sub,) if sub else ()

        def query() -> Dict[str, Any]:
            def run(sql: str, *values: Any) -> List[tuple]:
                return self.db.execute(sql, values).fetchall()

            before, oldest = _day(2 * days - 1), run("SELECT min(day) FROM visits")[0][0]
            previous = None
            if oldest and oldest <= before and 2 * days <= self.keep_days:
                previous = dict(zip(("ips", "visits"), run(
                    f"SELECT count(DISTINCT ip), coalesce(sum(count), 0) FROM visits WHERE day BETWEEN ? AND ? AND {where}",
                    before, _day(days), *args)[0]))
            by_day = run(f"SELECT day, count(DISTINCT ip), sum(count) FROM visits WHERE day >= ? AND {where} GROUP BY day",
                         start, *args)
            countries = run(f"SELECT country(ip) c, count(*) n FROM (SELECT DISTINCT ip FROM visits WHERE day >= ? "
                            f"AND {where}) GROUP BY c ORDER BY n DESC, c", start, *args)
            hours = dict(run(f"SELECT hour, sum(count) FROM hours WHERE day >= ? AND {where} GROUP BY hour", start, *args))
            return {
                "total": {"ips": sum(n for _, n in countries), "visits": sum(n for _, _, n in by_day)},
                "previous": previous,
                "days": {d: {"ips": ips, "visits": n} for d, ips, n in by_day},
                "countries": [{"country": c, "ips": n} for c, n in countries],
                "hours": [hours.get(h, 0) for h in range(24)],
                "hours_since": run("SELECT min(day) FROM hours")[0][0],
                "top": [dict(zip(("tunnel", "ip", "count", "last"), row)) for row in run(
                    f"SELECT sub, ip, sum(count) n, max(day || ' ' || last) at FROM visits WHERE day >= ? AND {where} "
                    "GROUP BY ip, sub ORDER BY n DESC, at DESC, ip LIMIT ?", start, *args, top)],
            }
        return await self._read(query)

    async def sessions_of(self, sub: str, ip: str, days: int, limit: int) -> Tuple[List[Dict[str, Any]], int]:
        where, args = "sub = ? AND ip = ? AND day >= ?", (sub, ip, _day(days - 1))

        def query() -> Tuple[List[Dict[str, Any]], int]:
            total = self.db.execute(f"SELECT count(*) FROM sessions WHERE {where}", args).fetchone()[0]
            rows = self.db.execute(f"SELECT started, ended, proto, mapping, port FROM sessions WHERE {where} "
                                   "ORDER BY id DESC LIMIT ?", (*args, limit))
            return [dict(zip(("start", "end", "proto", "mapping", "remote_port"), row)) for row in rows], total
        return await self._read(query)

    async def logins(self, failed: bool, page: int, size: int) -> Tuple[List[Dict[str, Any]], int, int]:
        """대시보드 로그인 기록을 최근 것부터. (목록, 쪽수, 지금 쪽)"""
        where = "result != 'ok'" if failed else "1"

        def query() -> Tuple[List[Dict[str, Any]], int, int]:
            total = self.db.execute(f"SELECT count(*) FROM logins WHERE {where}").fetchone()[0]
            pages = max(1, -(-total // size))
            at = min(page, pages)
            rows = self.db.execute(f"SELECT at, ip, agent, result, session FROM logins WHERE {where} "
                                   "ORDER BY at DESC, id DESC LIMIT ? OFFSET ?", (size, (at - 1) * size))
            return [dict(zip(("at", "ip", "agent", "result", "session"), row)) for row in rows], pages, at
        return await self._read(query)

    def last_login(self) -> str:
        """마지막으로 로그인에 성공한 때. 시작할 때만 부른다."""
        return self.db.execute("SELECT max(at) FROM logins WHERE result = 'ok'").fetchone()[0] or ""

    # ----- 3.0.2까지 쓰던 JSON 기록 -----
    def import_json(self, times_file: str, sessions_file: str, *unused: str) -> None:
        def load(path: str) -> Dict[str, Any]:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                return data if isinstance(data, dict) else {}
            except (OSError, ValueError):
                return {}
        files = [p for p in (times_file, sessions_file, *unused) if os.path.exists(p)]
        if not files:
            return
        try:
            with self.db:
                self.db.executemany("INSERT OR IGNORE INTO visits VALUES (?,?,?,?,?,?)", (
                    (sub, day, ip, len(at), at[0], at[-1]) for sub, days in load(times_file).items()
                    for day, ips in days.items() for ip, at in ips.items() if at))
                self.db.executemany(
                    "INSERT INTO sessions (sub, day, ip, started, ended, proto, mapping, port) VALUES (?,?,?,?,?,?,?,?)", (
                        (sub, day, ip, r.get("start"), r.get("end") or r.get("start"), r.get("proto"), r.get("mapping"),
                         r.get("remote_port")) for sub, days in load(sessions_file).items()
                        for day, ips in days.items() for ip, items in ips.items() for r in items))
        except (sqlite3.Error, AttributeError, TypeError) as exc:
            self.log(f"HISTORY cannot import the previous records: {exc}")
            return
        for path in files:
            with contextlib.suppress(OSError):
                os.unlink(path)
        self.next_id = (self.db.execute("SELECT max(id) FROM sessions").fetchone()[0] or 0) + 1
        self.log("HISTORY imported the previous records")

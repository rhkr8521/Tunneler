import asyncio
import json

from aiohttp import web
from conftest import AUTH
from history import MAX_SESSIONS_PER_DAY, History, _day


def make(tmp_path, logs=None):
    return History(str(tmp_path / "h.db"), 90, (logs if logs is not None else []).append)


def test_records_survive_restart_and_crash(tmp_path):
    async def body():
        db = make(tmp_path)
        for ip in ("1.1.1.1", "1.1.1.2", "2.2.2.2"):
            db.seen("t", ip)
            db.seen("t", ip)
        done, still_open = db.start("t", "1.1.1.1", "tcp", "ssh", 22), db.start("t", "1.1.1.1", "udp", "dns", 53)
        db.end(done)
        assert await db.days("t", 30) == [{"date": _day(), "count": 3}]
        items, total, pages, page = await db.visitors("t", 30, "", "1.1.1", 9, 1)
        assert (total, pages, page, items[0]["ip"]) == (2, 2, 2, "1.1.1.2") and items[0]["first_seen"]
        rows, total = await db.sessions_of("t", "1.1.1.1", 30, 500)
        assert total == 2 and [r["mapping"] for r in rows] == ["dns", "ssh"] and rows[0]["end"] is None
        # 끝나지 않은 채로 멈췄다가 다시 시작한 경우
        again = make(tmp_path)
        rows, _ = await again.sessions_of("t", "1.1.1.1", 30, 500)
        assert rows[0]["end"] == still_open["start"]
        assert again.start("t", "3.3.3.3", "tcp", "x", 1)["id"] > still_open["id"]
        db.close()
        again.close()
    asyncio.run(body())


def test_records_are_bounded(tmp_path):
    async def body():
        db = make(tmp_path)
        for _ in range(3):
            for _ in range(MAX_SESSIONS_PER_DAY // 2):
                db.end(db.start("t", "1.1.1.1", "tcp", "m", 1))
            last = db.next_id - 1
            await db.days("t", 1)
        assert (await db.sessions_of("t", "1.1.1.1", 1, 1))[1] == MAX_SESSIONS_PER_DAY
        assert db.db.execute("SELECT max(id) FROM sessions").fetchone()[0] == last
        db.visits[("t", _day(91), "9.9.9.9")] = [1, "00:00:00", "00:00:00"]
        db.visits[("t", _day(89), "9.9.9.9")] = [1, "00:00:00", "00:00:00"]
        await db.days("t", 1)
        await db.prune()
        assert [d["date"] for d in await db.days("t", 3650)] == [_day(89)]
        db.close()
    asyncio.run(body())


def test_damaged_file_and_previous_records(tmp_path):
    async def body():
        (tmp_path / "h.db").write_bytes(b"not a database" * 100)
        logs, times, sessions = [], tmp_path / "times.json", tmp_path / "sessions.json"
        times.write_text(json.dumps({"t": {_day(): {"1.1.1.1": ["10:00:00", "11:00:00"]}}}))
        sessions.write_text(json.dumps({"t": {_day(): {"1.1.1.1": [
            {"start": "a", "end": None, "proto": "tcp", "mapping": "m", "remote_port": 5}]}}}))
        db = make(tmp_path, logs)
        assert "damaged" in logs[0] and len(list(tmp_path.glob("*.corrupt-*"))) == 1
        db.import_json(str(times), str(sessions), str(tmp_path / "missing.json"))
        assert (await db.visitors("t", 30, "", "", 1, 10))[0] == [
            {"date": _day(), "ip": "1.1.1.1", "count": 2, "first_seen": "10:00:00", "last_seen": "11:00:00"}]
        assert (await db.sessions_of("t", "1.1.1.1", 30, 10))[0][0]["remote_port"] == 5
        assert not times.exists() and not sessions.exists()
        db.close()
    asyncio.run(body())


def test_calendar_counts_people_per_day_and_finds_them(tmp_path):
    async def body():
        where = {"1.1.1.1": "AU", "2.2.2.2": "FR", "3.3.3.3": "FR"}
        db = History(str(tmp_path / "h.db"), 90, print, where.get)
        for key, value in {("a", "2026-12-26", "1.1.1.1"): [5, "08:00:00", "09:00:00"],
                           ("b", "2026-12-26", "1.1.1.1"): [2, "10:00:00", "11:00:00"],
                           ("a", "2026-12-26", "2.2.2.2"): [9, "01:00:00", "02:00:00"],
                           ("a", "2026-12-31", "3.3.3.3"): [1, "01:00:00", "01:00:00"],
                           ("a", "2027-01-01", "3.3.3.3"): [1, "01:00:00", "01:00:00"]}.items():
            db.visits[key] = value
        # 같은 IP가 터널 두 곳에 와도 한 명으로 센다
        assert await db.month("2026-12", "", "", []) == {"2026-12-26": {"ips": 2, "visits": 16},
                                                         "2026-12-31": {"ips": 1, "visits": 1}}
        assert await db.month("2026-12", "b", "", []) == {"2026-12-26": {"ips": 1, "visits": 2}}
        assert list(await db.month("2026-12", "a", "1.1.1", [])) == ["2026-12-26"]
        assert (await db.month("2026-12", "", "fr", ["FR"]))["2026-12-26"] == {"ips": 1, "visits": 9}
        items, pages, page = await db.on_day("2026-12-26", "", "", [], 9, 2)
        assert (len(items), pages, page) == (1, 2, 2) and items[0]["tunnel"] == "b"
        items, _, _ = await db.on_day("2026-12-26", "", "", [], 1, 20)
        assert [i["count"] for i in items] == [9, 5, 2]
        db.close()
    asyncio.run(body())


def test_history_page_over_http(run):
    async def body(env):
        await env.server()
        tid, token = await env.create("홈")
        await env.route(tid, type="http", hostname="h.example.com", service="hello_world", path="")
        await env.connect(token)
        async with env.visit("GET", "/", host="h.example.com", ip="203.0.113.10") as r:
            assert r.status == 200

        async def get(query="", want=200):
            async with env.http.get(f"{env.url}/api/admin/history{query}", auth=AUTH) as r:
                assert r.status == want
                return await r.json()
        data = await get()
        assert data["date"] == data["today"] and data["days"][data["today"]] == {"ips": 1, "visits": 1} == data["total"]
        assert (data["items"][0]["ip"], data["items"][0]["tunnel"], data["items"][0]["blocked"]) == ("203.0.113.10", tid, False)
        assert (await get("?search=9.9.9"))["items"] == []
        other = await get(f"?month=2026-01&date={data['today']}")  # 다른 달로 넘겨도 고른 날짜는 그대로다
        assert other["days"] == {} and other["total"]["ips"] == 1 and len(other["items"]) == 1
        await get("?date=2026-13-01", 400)
        await env.admin(f"/api/managed/{tid}", {}, "DELETE")
        assert (await get())["items"][0]["tunnel"] == tid
        async with env.http.get(f"{env.url}/api/admin/history") as r:
            assert r.status == 401
    run(body)


def test_statistics_add_up_and_compare_only_full_periods(tmp_path):
    async def body():
        db = History(str(tmp_path / "h.db"), 90, print, {"1.1.1.1": "AU", "2.2.2.2": "FR", "3.3.3.3": "FR"}.get)
        for key, count in {("a", 0, "1.1.1.1"): 5, ("b", 0, "1.1.1.1"): 2, ("a", 6, "2.2.2.2"): 9,
                           ("a", 7, "3.3.3.3"): 4, ("a", 13, "3.3.3.3"): 1}.items():
            db.visits[(key[0], _day(key[1]), key[2])] = [count, "08:00:00", "09:00:00"]
        data = await db.stats("", 7, 10)
        # 같은 IP가 터널 두 곳에 와도 한 명으로 세고, 7일 전은 이전 기간이다
        assert data["total"] == {"ips": 2, "visits": 16} and data["previous"] == {"ips": 1, "visits": 5}
        assert data["days"] == {_day(): {"ips": 1, "visits": 7}, _day(6): {"ips": 1, "visits": 9}}
        assert data["countries"] == [{"country": "AU", "ips": 1}, {"country": "FR", "ips": 1}]
        assert [(t["tunnel"], t["count"], t["last"]) for t in data["top"]] == [
            ("a", 9, _day(6) + " 09:00:00"), ("a", 5, _day() + " 09:00:00"), ("b", 2, _day() + " 09:00:00")]
        assert (await db.stats("b", 7, 10))["total"] == {"ips": 1, "visits": 2}
        assert (await db.stats("", 30, 10))["previous"] is None  # 그만큼 오래된 기록이 없다
        assert data["hours"] == [0] * 24 and data["hours_since"] is None
        db.visits = {}
        for _ in range(2):
            db.seen("a", "1.1.1.1")  # 같은 초에 온 요청은 시간대별로도 한 번
        data = await db.stats("a", 7, 10)
        assert sum(data["hours"]) in (1, 2) and data["hours_since"] == _day() and data["total"]["visits"] == 18 + sum(data["hours"]) - 4
        db.hours[(_day(91), "a", 3)] = 5
        db.seen("a", "1.1.1.1")
        await db.stats("", 7, 1)
        await db.prune()
        assert db.db.execute("SELECT min(day) FROM hours").fetchone()[0] == _day()
        db.close()
    asyncio.run(body())


def test_statistics_over_http(run):
    async def page(request):
        return web.Response(text="x" * 5000)

    async def body(env):
        await env.server()
        base = await env.app(web.get("/", page))
        tid, token = await env.create("홈")
        await env.route(tid, type="http", hostname="h.example.com", service=base, path="")
        await env.connect(token)
        async with env.visit("GET", "/", host="h.example.com", ip="203.0.113.10") as r:
            assert r.status == 200

        async def get(query="", want=200):
            async with env.http.get(f"{env.url}/api/admin/stats{query}", auth=AUTH) as r:
                assert r.status == want
                return await r.json()
        for _ in range(50):  # 사용량은 잠시 모았다가 더한다
            data = await get("?days=7")
            if data["total"]["tx"]:
                break
            await asyncio.sleep(.1)
        assert len(data["days"]) == 7 and data["days"][-1]["date"] == data["today"] and data["days"][-1]["ips"] == 1
        assert data["total"]["tx"] == data["days"][-1]["tx"] > 0 and data["previous"] == {}
        assert data["by"] == [{"id": tid, "total": data["total"]["tx"] + data["total"]["rx"]}]
        assert (data["top"][0]["ip"], data["top"][0]["blocked"]) == ("203.0.113.10", False) and sum(data["hours"]) == 1
        other = await get("?tunnel=nope")
        assert len(other["days"]) == 30 and other["total"] == {"ips": 0, "visits": 0, "tx": 0, "rx": 0} and other["by"] == []
        await env.admin(f"/api/managed/{tid}", {}, "DELETE")
        assert (await get())["by"] == []  # 지운 터널은 사용량도 지워진다
        async with env.http.get(f"{env.url}/api/admin/stats") as r:
            assert r.status == 401
    run(body)


def test_turn_usage_is_counted_apart_from_tunnels(run):
    async def body(env):
        def day(ago, tx, rx):
            return {_day(ago): {"tx": tx, "rx": rx}}
        (env.dir / "usage.json").write_text(json.dumps({
            "turn:k1": {"daily": {**day(0, 100, 50), **day(3, 300, 150), **day(13, 30, 20)}},
            "turn:gone": {"daily": day(1, 7, 3)}, "turn:test": {"daily": day(0, 999, 999)}, "t": {"daily": day(0, 5, 5)}}))
        await env.server({"turn": {"keys": {"k1": {"name": "앱", "hash": "x", "created_at": 1}}}})

        async def get(query, want=200):
            async with env.http.get(f"{env.url}/api/admin/stats/turn{query}", auth=AUTH) as r:
                assert r.status == want
                return await r.json()
        data = await get("?days=7")
        assert data["total"] == {"tx": 407, "rx": 203} and data["previous"] == {"tx": 30, "rx": 20} and len(data["days"]) == 7
        assert data["by"] == [{"id": "k1", "total": 600}, {"id": "", "total": 10}] and data["average"] == 610 // 7
        assert (await get("?days=30&key=k1"))["average"] == 650 // 14  # 쓰기 시작한 날부터 센다
        assert (await get("?key=nope"))["total"] == {"tx": 0, "rx": 0}
        async with env.http.get(f"{env.url}/api/admin/stats?days=7", auth=AUTH) as r:
            assert (await r.json())["total"]["tx"] == 5
        async with env.http.get(f"{env.url}/api/admin/stats/turn") as r:
            assert r.status == 401
    run(body)

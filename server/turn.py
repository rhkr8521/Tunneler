# -*- coding: utf-8 -*-
"""TURN 서버. 중계는 coturn이 맡고, 여기서는 실행·임시 인증·사용량을 관리한다.

인증 정보는 coturn이 읽는 SQLite에 만료 시각과 함께 저장한다. 폐기하거나 만료되면 그 줄을 지우고,
이미 열린 중계도 coturn 관리 포트로 끊는다.
"""
from __future__ import annotations

import asyncio
import contextlib
import ctypes
import errno
import hashlib
import ipaddress
import logging
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("tunnel-server")

MAX_TTL = 48 * 3600
MAX_KEYS = 1000
# 중계를 통해 서버 내부망이나 다른 사설망에 들어가지 못하게 막는 주소
# ("::"는 넣으면 안 된다. coturn이 모든 주소로 해석해 중계가 전부 막힌다)
DENIED_PEERS = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "240.0.0.0/4", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32",
    "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10",
)
# coturn 로그. 4.6은 세션 번호가 줄 앞에, 4.19는 줄 끝에 있다
SESSION = re.compile(r"session (\d+)")
USERNAME = re.compile(r"user(?:name)?[= ]<([0-9a-f]{40})>")
EVENT = re.compile(r"(peer usage: |usage: | new, realm=|delete|closed \()")
TRAFFIC = re.compile(r", rp=\d+, rb=(\d+), sp=\d+, sb=(\d+)")
CUSTOM_ID = re.compile(r"[ -~]{1,64}")


class TurnError(ValueError):
    pass


def die_with_parent() -> None:
    """서버가 강제로 종료되어도 coturn만 남아 포트를 붙잡지 않게 한다 (Linux의 PR_SET_PDEATHSIG)."""
    with contextlib.suppress(OSError, AttributeError):
        ctypes.CDLL(None).prctl(1, signal.SIGTERM)


def local_address(family: int) -> str:
    """밖으로 나갈 때 쓰는 이 서버의 주소. 실제로 보내는 패킷은 없다."""
    with contextlib.suppress(OSError), socket.socket(family, socket.SOCK_DGRAM) as s:
        s.connect(("192.0.2.1", 9) if family == socket.AF_INET else ("2001:db8::1", 9))
        found = ipaddress.ip_address(s.getsockname()[0])
        if not found.is_loopback and not found.is_link_local and (family == socket.AF_INET or found.is_global):
            return str(found)
    return ""


def taken(addresses: List[str], port: int, kinds: Tuple[str, ...] = ("TCP", "UDP")) -> str:
    """다른 프로그램이 쓰고 있으면 "TCP, UDP 3478"처럼 돌려준다. 비어 있으면 빈 문자열이다."""
    busy = []
    for kind in kinds:
        for address in addresses:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            with socket.socket(family, socket.SOCK_STREAM if kind == "TCP" else socket.SOCK_DGRAM) as s:
                if kind == "TCP":  # 막 끊긴 연결이 남아 있는 것은 괜찮다
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.bind((address, port))
                except OSError as exc:
                    if exc.errno == errno.EADDRINUSE:
                        busy.append(kind)
                        break
    return f"{', '.join(busy)} {port}" if busy else ""


class TurnService:
    def __init__(self, data_dir: str, host: str, state: Dict[str, Any], on_usage: Callable[[str, int, int], None],
                 on_change: Callable[[], None]):
        self.dir = os.path.join(data_dir, "turn")
        self.enabled = os.getenv("TURN_ENABLED", "") == "1"
        self.host = os.getenv("TURN_HOST", "") or host or local_address(socket.AF_INET)
        self.port = int(os.getenv("TURN_PORT", "") or 3478)
        self.tls_port = int(os.getenv("TURN_TLS_PORT", "") or 5349)
        self.external = os.getenv("TURN_EXTERNAL_IP", "")
        low, _, high = (os.getenv("TURN_RELAY_RANGE", "") or "49160-50159").partition("-")
        self.relay = (int(low) + int(low) % 2, int(high))  # 짝수에서 시작하도록 맞춘다
        self.cert, self.key = os.getenv("TURN_TLS_CERT", ""), os.getenv("TURN_TLS_KEY", "")
        self.binary = os.getenv("TURN_BINARY", "") or shutil.which("turnserver", path="/usr/bin:/usr/local/bin:/usr/sbin") or ""
        self.state, self.on_usage, self.on_change = state, on_usage, on_change
        self.realm = self.host or "tunneler"
        self.db: Optional[sqlite3.Connection] = None
        self.process: Optional[asyncio.subprocess.Process] = None
        self.task: Optional[asyncio.Task] = None
        self.running, self.error, self.stopping = False, "", False
        self.conflict = ""  # 다른 프로그램이 쓰고 있는 포트
        self.restart_wanted: Any = None  # 이벤트 루프 안에서 만든다 (start)
        self.sessions: Dict[str, str] = {}  # coturn 세션 번호 -> 사용자 이름
        self.owners: Dict[str, str] = {}    # 사용자 이름 -> 키
        self.cli_port, self.cli_password = 0, ""
        self.cli_lock: Any = None
        self.addresses: List[str] = []
        self.external_used = ""
        self.cert_seen = 0.0

    # ===== 실행 =====
    async def start(self) -> None:
        self.restart_wanted, self.cli_lock = asyncio.Event(), asyncio.Lock()
        if not self.enabled:
            return
        if not self.binary:
            self.error = "not_installed"
            return
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        path = os.path.join(self.dir, "users.db")
        self.db = sqlite3.connect(path, isolation_level=None, timeout=5)
        os.chmod(path, 0o600)
        self.db.executescript("""
            PRAGMA journal_mode=DELETE;
            CREATE TABLE IF NOT EXISTS turnusers_lt (realm varchar(127) default '', name varchar(512), hmackey char(128), PRIMARY KEY (realm,name));
            CREATE TABLE IF NOT EXISTS turn_secret (realm varchar(127) default '', value varchar(256), PRIMARY KEY (realm,value));
            CREATE TABLE IF NOT EXISTS allowed_peer_ip (realm varchar(127) default '', ip_range varchar(256), PRIMARY KEY (realm,ip_range));
            CREATE TABLE IF NOT EXISTS denied_peer_ip (realm varchar(127) default '', ip_range varchar(256), PRIMARY KEY (realm,ip_range));
            CREATE TABLE IF NOT EXISTS turn_origin_to_realm (origin varchar(127), realm varchar(127), PRIMARY KEY (origin));
            CREATE TABLE IF NOT EXISTS turn_realm_option (realm varchar(127) default '', opt varchar(32), value varchar(128), PRIMARY KEY (realm,opt));
            CREATE TABLE IF NOT EXISTS oauth_key (kid varchar(128), ikm_key varchar(256), timestamp bigint default 0, lifetime integer default 0, as_rs_alg varchar(64) default '', realm varchar(127), PRIMARY KEY (kid));
            CREATE TABLE IF NOT EXISTS admin_user (name varchar(32), realm varchar(127), password varchar(127), PRIMARY KEY (name));
            CREATE TABLE IF NOT EXISTS tunneler_credentials (name TEXT PRIMARY KEY, key_id TEXT NOT NULL, custom_id TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL);
        """)
        self.owners = dict(self.db.execute("SELECT name, key_id FROM tunneler_credentials"))
        self.task = asyncio.create_task(self._supervise())

    async def stop(self) -> None:
        self.stopping = True
        if self.task:
            self.task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self.task
        await self._kill()
        if self.db:
            self.db.close()
            self.db = None

    async def _kill(self) -> None:
        process, self.process = self.process, None
        if process and process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                process.terminate()
            try:
                await asyncio.wait_for(process.wait(), 3)
            except asyncio.TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    process.kill()
                await process.wait()

    async def _config(self) -> str:
        help_text = ""
        with contextlib.suppress(OSError, asyncio.TimeoutError):
            probe = await asyncio.create_subprocess_exec(self.binary, "--help", stdout=asyncio.subprocess.PIPE,
                                                         stderr=asyncio.subprocess.STDOUT)
            help_text = (await asyncio.wait_for(probe.communicate(), 10))[0].decode(errors="replace")
        v4 = os.getenv("TURN_LISTEN_IP", "") or local_address(socket.AF_INET)
        v6 = "" if os.getenv("TURN_LISTEN_IP") else local_address(socket.AF_INET6)
        self.addresses = [a for a in (v4, v6) if a]
        self.external_used = self.external
        if not self.external and v4 and ipaddress.ip_address(v4).is_private and self.host:
            # 클라우드 서버는 사설 주소만 가지고 공인 주소가 바깥에서 연결된다
            with contextlib.suppress(OSError, asyncio.TimeoutError):
                found = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(
                    self.host, None, family=socket.AF_INET), 5)
                if found and ipaddress.ip_address(found[0][4][0]).is_global:
                    self.external_used = found[0][4][0]
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.cli_port = s.getsockname()[1]
        self.cli_password = secrets.token_hex(16)
        limits = self.limits()
        lines = [
            f"listening-port={self.port}", *(f"listening-ip={a}" for a in self.addresses),
            f"min-port={self.relay[0]}", f"max-port={self.relay[1]}", f"realm={self.realm}", "lt-cred-mech",
            f"userdb={os.path.join(self.dir, 'users.db')}", "fingerprint", "stale-nonce=600", "no-tcp-relay",
            "no-multicast-peers", "verbose", "log-file=stdout", f"pidfile={os.path.join(self.dir, 'turnserver.pid')}",
            "cli-ip=127.0.0.1", f"cli-port={self.cli_port}", f"cli-password={self.cli_password}",
            *(f"denied-peer-ip={net[0]}-{net[-1]}" for net in map(ipaddress.ip_network, DENIED_PEERS)),
            # 두 참가자가 모두 이 서버로 중계할 때 서로의 중계 주소로 보낼 수 있어야 한다
            *(f"allowed-peer-ip={a}" for a in self.addresses),
        ]
        if self.external_used and v4:
            lines.append(f"external-ip={self.external_used}/{v4}")
        if re.search(r"^\s*--cli\s", help_text, re.M):
            lines.append("cli")
        if "--no-dtls" in help_text:
            lines.append("no-dtls")
        if "--no-rfc5780" in help_text:
            lines.append("no-rfc5780")
        if limits["user_quota"]:
            lines.append(f"user-quota={limits['user_quota']}")
        if limits["max_mbps"]:
            lines.append(f"max-bps={limits['max_mbps'] * 125000}")
        if self.tls:
            lines += [f"tls-listening-port={self.tls_port}", f"cert={self.cert}", f"pkey={self.key}"]
            self.cert_seen = os.path.getmtime(self.cert)
        else:
            lines.append("no-tls")
        path = os.path.join(self.dir, "turnserver.conf")
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write("\n".join(lines) + "\n")
        return path

    @property
    def tls(self) -> bool:
        return bool(self.cert and self.key and os.access(self.cert, os.R_OK) and os.access(self.key, os.R_OK))

    async def _supervise(self) -> None:
        delay = 1.0
        while True:
            started = time.monotonic()
            self.restart_wanted.clear()
            try:
                config = await self._config()
                # coturn은 포트를 열지 못해도 오류만 남기고 계속 돈다. 그러면 방문자는 엉뚱한 프로그램에 연결된다
                self.conflict = " · ".join(filter(None, (taken(self.addresses, self.port),
                                                         self.tls and taken(self.addresses, self.tls_port, ("TCP",)))))
                if self.conflict:
                    raise OSError("port_in_use")
                self.process = await asyncio.create_subprocess_exec(
                    self.binary, "-c", config, cwd=self.dir, stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, limit=1 << 20,
                    preexec_fn=die_with_parent)
                reader = asyncio.create_task(self._read(self.process))
                ready = asyncio.create_task(self._announce(self.process))
                wanted = asyncio.create_task(self.restart_wanted.wait())
                try:
                    await asyncio.wait({reader, wanted}, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    for task in (reader, ready, wanted):
                        task.cancel()
                asked = self.restart_wanted.is_set()
            except OSError as exc:
                self.error, asked = str(exc), False
            self.running = False
            self.sessions.clear()
            await self._kill()
            self.on_change()
            if asked:
                continue
            logger.error("TURN stopped: %s %s", self.error or "unknown reason", self.conflict)
            delay = 1.0 if time.monotonic() - started > 60 else min(delay * 2, 60)
            await asyncio.sleep(delay)

    async def _announce(self, process: asyncio.subprocess.Process) -> None:
        for _ in range(100):
            await asyncio.sleep(0.1)
            with contextlib.suppress(OSError):
                _, writer = await asyncio.open_connection("127.0.0.1", self.cli_port)
                writer.close()
                with contextlib.suppress(OSError):  # 다른 프로그램이 포트를 쓰고 있으면 coturn은 오류만 남기고 계속 돈다
                    for address in self.addresses:
                        _, writer = await asyncio.open_connection(address, self.port)
                        writer.close()
                    self.running, self.error = True, ""
                    logger.info("TURN STARTED %s:%s relay %s-%s%s", self.host, self.port, *self.relay,
                                f" tls {self.tls_port}" if self.tls else "")
                    self.on_change()
                    return
        self.error = self.error or "port_unavailable"
        self.on_change()

    async def _read(self, process: asyncio.subprocess.Process) -> None:
        while True:
            try:
                raw = await process.stdout.readline()
            except ValueError:  # 지나치게 긴 줄
                continue
            if not raw:
                return
            line = raw.decode(errors="replace").rstrip()
            logger.debug("coturn: %s", line)
            found = SESSION.search(line), USERNAME.search(line), EVENT.search(line)
            if not all(found):
                if re.search(r"\b(ERROR|FATAL)\b|[Cc]annot|[Ff]ailed", line) and "processed" not in line:
                    self.error = re.sub(r"^[\d:. -]*(ERROR|FATAL)?:? *", "", line)[:200]
                continue
            session, user, what = (m[1] for m in found)
            if what.startswith(" new"):
                self.sessions[session] = user
                self.on_change()
            elif what in ("delete", "closed ("):
                if self.sessions.pop(session, None):
                    self.on_change()
            elif what == "usage: ":
                amount = TRAFFIC.search(line)
                owner = self.owners.get(user)
                if amount and owner:  # 줄마다 그 사이에 늘어난 양이 적힌다
                    self.on_usage(owner, int(amount[2]), int(amount[1]))

    def restart(self) -> None:
        self.restart_wanted.set()

    # ===== 관리 포트 =====
    async def _close_sessions(self, users: Set[str]) -> None:
        """폐기한 인증으로 이미 열려 있는 중계를 끊는다."""
        for _ in range(3):  # 폐기하는 순간 열리던 중계까지 잡는다
            targets = [s for s, user in self.sessions.items() if user in users]
            if targets and self.process:
                async with self.cli_lock:
                    with contextlib.suppress(OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
                        reader, writer = await asyncio.open_connection("127.0.0.1", self.cli_port)
                        try:
                            await asyncio.wait_for(reader.readuntil(b"password: "), 3)
                            writer.write(self.cli_password.encode() + b"\r\n")
                            await asyncio.wait_for(reader.readuntil(b"> "), 3)
                            for target in targets:
                                writer.write(f"cs {target}\r\n".encode())
                                await asyncio.wait_for(reader.readuntil(b"> "), 3)
                        finally:
                            writer.close()
            await asyncio.sleep(0.4)

    # ===== 인증 =====
    def limits(self) -> Dict[str, int]:
        saved = self.state.setdefault("limits", {})
        return {"user_quota": int(saved.get("user_quota") or 0), "max_mbps": int(saved.get("max_mbps") or 0)}

    def key_for(self, key_id: str, token: str) -> Optional[Dict[str, Any]]:
        key = self.state["keys"].get(key_id)
        digest = hashlib.sha256(token.encode()).hexdigest()
        return key if key and secrets.compare_digest(digest, key["token_hash"]) else None

    def create_key(self, name: str) -> Tuple[str, str]:
        if len(self.state["keys"]) >= MAX_KEYS:
            raise TurnError("too_many_keys")
        key_id, token = secrets.token_hex(16), secrets.token_hex(32)
        self.state["keys"][key_id] = {"name": name, "token_hash": hashlib.sha256(token.encode()).hexdigest(),
                                      "created_at": time.time()}
        return key_id, token

    def issue(self, key_id: str, ttl: Any, custom_id: Any = None) -> Tuple[str, str, float]:
        if not self.db or not self.running:
            raise TurnError("turn_not_running")
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not 1 <= ttl <= MAX_TTL:
            raise TurnError("bad_ttl")
        if custom_id not in (None, "") and not (isinstance(custom_id, str) and CUSTOM_ID.fullmatch(custom_id)):
            raise TurnError("bad_custom_identifier")
        user, password, now = secrets.token_hex(20), secrets.token_hex(32), time.time()
        digest = hashlib.md5(f"{user}:{self.realm}:{password}".encode()).hexdigest()  # coturn이 정한 형식
        self.db.execute("BEGIN")
        self.db.execute("INSERT INTO turnusers_lt VALUES (?,?,?)", (self.realm, user, digest))
        self.db.execute("INSERT INTO tunneler_credentials VALUES (?,?,?,?,?)", (user, key_id, custom_id or "", now, now + ttl))
        self.db.execute("COMMIT")
        self.owners[user] = key_id
        return user, password, now + ttl

    def _forget(self, where: str, *args: Any) -> Set[str]:
        if not self.db:
            return set()
        users = {row[0] for row in self.db.execute(f"SELECT name FROM tunneler_credentials WHERE {where}", args)}
        if users:
            self.db.execute("BEGIN")
            self.db.executemany("DELETE FROM turnusers_lt WHERE name=?", [(u,) for u in users])
            self.db.executemany("DELETE FROM tunneler_credentials WHERE name=?", [(u,) for u in users])
            self.db.execute("COMMIT")
        return users

    async def _drop(self, users: Set[str]) -> None:
        if users:
            await self._close_sessions(users)
            for user in users:  # 끊으면서 남긴 마지막 사용량까지 집계한 뒤 잊는다
                self.owners.pop(user, None)

    async def revoke(self, key_id: str, user: str) -> bool:
        users = self._forget("name=? AND key_id=?", user, key_id)
        await self._drop(users)
        return bool(users)

    async def delete_key(self, key_id: str) -> bool:
        if not self.state["keys"].pop(key_id, None):
            return False
        await self._drop(self._forget("key_id=?", key_id))
        return True

    async def tick(self) -> None:
        """몇 초마다 부른다: 만료된 인증을 정리하고 갱신된 인증서를 다시 읽힌다."""
        await self._drop(self._forget("expires<=?", time.time()))
        if self.process and self.process.returncode is None and self.cert:
            with contextlib.suppress(OSError, ProcessLookupError):
                changed = os.path.getmtime(self.cert)
                if changed != self.cert_seen:
                    if self.cert_seen:
                        self.process.send_signal(signal.SIGUSR2)
                        self.cert_seen = changed
                    else:  # TLS 없이 시작한 뒤 인증서가 생겼다
                        self.restart()

    # ===== 화면과 API에 보여 줄 값 =====
    def urls(self) -> Tuple[List[str], List[str]]:
        host = f"[{self.host}]" if ":" in self.host else self.host
        turn = [f"turn:{host}:{self.port}?transport=udp", f"turn:{host}:{self.port}?transport=tcp"]
        if self.tls:
            turn.append(f"turns:{host}:{self.tls_port}?transport=tcp")
        return [f"stun:{host}:{self.port}"], turn

    def snapshot(self) -> Dict[str, Any]:
        active: Dict[str, int] = {}
        for user in self.sessions.values():
            owner = self.owners.get(user, "")
            active[owner] = active.get(owner, 0) + 1
        local = self.addresses[0] if self.addresses else ""
        private = bool(local) and ipaddress.ip_address(local).is_private and not self.external_used
        return {
            "enabled": self.enabled, "running": self.running, "error": self.error,
            "conflict": self.conflict, "host": self.host, "port": self.port,
            "tls_port": self.tls_port if self.tls else 0, "relay": list(self.relay), "external_ip": self.external_used or local,
            "private_only": private, "sessions": len(self.sessions), "limits": self.limits(),
            "keys": [{"id": k, "name": v["name"], "created_at": v["created_at"], "last_used": v.get("last_used") or 0,
                      "sessions": active.get(k, 0)} for k, v in self.state["keys"].items()],
        }

    def credentials(self, key_id: str) -> List[Dict[str, Any]]:
        if not self.db:
            return []
        busy: Dict[str, int] = {}
        for user in self.sessions.values():
            busy[user] = busy.get(user, 0) + 1
        return [{"username": name, "custom_id": custom, "created": created, "expires": expires, "sessions": busy.get(name, 0)}
                for name, custom, created, expires in self.db.execute(
                    "SELECT name, custom_id, created, expires FROM tunneler_credentials WHERE key_id=? "
                    "ORDER BY created DESC LIMIT 200", (key_id,))]

# -*- coding: utf-8 -*-
"""서버 여러 대를 하나처럼 쓰기.

  - 한 대가 메인이다. 설정은 메인에서만 바꾸고, 나머지는 메인의 설정을 그대로 복사해 쓴다.
  - 모든 서버가 방문자를 받는다. 방문자는 공용 이름(BASE_DOMAIN)의 DNS 레코드로 나뉜다.
  - 클라이언트는 모든 서버에 연결해 둔다. 그래서 어느 서버로 들어온 방문자든 같은 서비스로 이어진다.
  - 한 대가 죽으면 그 서버의 주소를 DNS에서 빼고, 살아나면 다시 넣는다.

서버끼리는 공용 이름의 인증서를 확인한 HTTPS로, 정해 둔 IP에만 연결한다. 요청마다 공유 키로 서명하므로 키는
참가할 때 한 번만 오간다. 서명에는 보낸 서버, 받을 서버, 시각, 일회용 값, 주소, 내용이 모두 들어간다.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import sys
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web
from aiohttp.abc import AbstractResolver
from yarl import URL

from cloudflare import Cloudflare, CloudflareError, check_token, my_addresses, zone_of

INTERVAL = float(os.getenv("CLUSTER_INTERVAL") or 3)
FRESH = max(1.0, INTERVAL * 4)  # 이 시간 안에 응답했으면 살아 있는 것으로 본다
DOWN_AFTER = float(os.getenv("CLUSTER_DOWN_SECONDS") or 30)  # 이만큼 응답이 없으면 DNS에서 뺀다
UP_AFTER = float(os.getenv("CLUSTER_UP_SECONDS") or 20)
DNS_REFRESH = 300.0
TOKEN_CHECK = 600.0  # 이 서버에서 Cloudflare 토큰을 쓸 수 있는지 확인하는 간격. 거절되면 더 자주 본다
CODE_SECONDS = 3600
CLOCK_SKEW = 120
MAX_SERVERS = 5
MAX_BODY = 32 * 1024 * 1024
BATCH_ROWS, MAX_ROWS = 4000, 200000
SIGN_HEADERS = ("X-Tunneler-Server", "X-Tunneler-Time", "X-Tunneler-Nonce", "X-Tunneler-Sign", "X-Tunneler-Visitor",
                "X-Tunneler-Body")
UNSIGNED_BODY = "-"  # 대시보드 요청을 전달할 때. 내용은 TLS가 지킨다
HOSTNAME = re.compile(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?")


class ClusterError(Exception):
    """첫 인자는 화면이 번역하는 코드."""

    def __init__(self, code: str, detail: str = "", status: int = 400):
        super().__init__(code)
        self.code, self.detail, self.status = code, detail, status


def is_loopback(host: str) -> bool:
    with contextlib.suppress(ValueError):
        return ipaddress.ip_address(host).is_loopback
    return False


def clean_ip(value: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return ""


def encode_code(data: Dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode().rstrip("=")


def decode_code(code: str) -> Dict[str, str]:
    """참가 코드를 확인한다. 평문 HTTP로는 키를 주고받지 않는다."""
    try:
        data = json.loads(base64.urlsafe_b64decode(code + "=" * (-len(code) % 4)))
        url, server, secret = str(data["u"]), str(data["i"]), str(data["s"])
        parts = urlsplit(url)
        host = parts.hostname or ""
    except (ValueError, KeyError, TypeError):
        raise ClusterError("bad_code") from None
    if not host or parts.path or not (parts.scheme == "https" or (parts.scheme == "http" and is_loopback(host))):
        raise ClusterError("bad_code")
    return {"url": url, "id": server, "secret": secret}


def sign(key: str, *parts: str) -> str:
    return hmac.new(key.encode(), "\n".join(parts).encode("utf-8", "surrogateescape"), hashlib.sha256).hexdigest()


def signed_headers(key: str, sender: str, receiver: str, method: str, target: str, body: Optional[bytes],
                   visitor: str = "") -> Dict[str, str]:
    now, nonce = str(int(time.time())), secrets.token_hex(12)
    digest = UNSIGNED_BODY if body is None else hashlib.sha256(body).hexdigest()
    mark = sign(key, sender, receiver, now, nonce, method, target, digest, visitor)
    return dict(zip(SIGN_HEADERS, (sender, now, nonce, mark, visitor, digest)))


class Pinned(AbstractResolver):
    """이름을 DNS에 묻지 않고 정해 둔 주소로 연결한다. 공용 이름은 DNS에서 다른 서버를 가리킬 수 있다."""

    def __init__(self, ips: Iterable[str]):
        self.ips = list(ips)

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET) -> List[Dict[str, Any]]:
        return [{"hostname": host, "host": ip, "port": port, "family": socket.AF_INET6 if ":" in ip else socket.AF_INET,
                 "proto": 0, "flags": socket.AI_NUMERICHOST} for ip in self.ips]

    async def close(self) -> None:
        pass


class Outbox:
    """다른 서버 하나에 보낼 사용량, 접속 기록, 알림. 받았다는 답을 들을 때까지 같은 묶음을 다시 보낸다."""

    def __init__(self) -> None:
        self.usage: Dict[Tuple[str, str], List[int]] = {}
        self.rows: List[Tuple[str, List[Any]]] = []
        self.events: List[List[Any]] = []
        self.sending: Optional[Dict[str, Any]] = None

    def add_usage(self, day: str, sub: str, tx: int, rx: int) -> None:
        item = self.usage.setdefault((day, sub), [0, 0])
        item[0] += tx
        item[1] += rx

    def add_rows(self, rows: List[Tuple[str, List[Any]]]) -> None:
        self.rows += rows
        if len(self.rows) > MAX_ROWS:  # 오래 꺼진 서버 때문에 메모리가 끝없이 늘지 않게 한다
            del self.rows[:len(self.rows) - MAX_ROWS]

    def take(self) -> Optional[Dict[str, Any]]:
        if self.sending is None and (self.usage or self.rows or self.events):
            self.sending = {"id": secrets.token_hex(8), "usage": [[*key, *value] for key, value in self.usage.items()],
                            "rows": self.rows[:BATCH_ROWS], "events": self.events[:1000]}
            self.usage = {}
            del self.rows[:BATCH_ROWS]
            del self.events[:1000]
        return self.sending

    def dump(self) -> List[Any]:
        return [self.sending, [[*key, *value] for key, value in self.usage.items()], self.rows]

    def restore(self, saved: List[Any]) -> None:
        self.sending, usage, rows = saved
        for item in usage:
            self.add_usage(*item)
        self.add_rows(rows)

    def ack(self, batch: Any) -> None:
        if self.sending and self.sending["id"] == batch:
            self.sending = None

    @property
    def waiting(self) -> bool:
        return bool(self.sending or len(self.rows) >= BATCH_ROWS or self.events)


class Peer:
    """다른 서버 하나의 지금 상태. 저장하지 않는다."""

    def __init__(self) -> None:
        self.seen = float("-inf")     # 내가 보낸 요청에 마지막으로 답한 때
        self.status: Dict[str, Any] = {}
        self.status_at = float("-inf")
        self.sees: Dict[str, bool] = {}  # 그 서버가 직접 연결할 수 있는 서버들
        self.sees_at = float("-inf")
        self.rev = self.version = self.error = ""
        self.token: Dict[str, Any] = {}  # 그 서버에서 Cloudflare 토큰이 거절된 이유
        self.batch: Any = None        # 마지막으로 받은 묶음
        self.outbox = Outbox()
        self.http: Any = None
        self.http_for: Any = None
        self.task: Any = None
        self.wake = asyncio.Event()

    async def close(self) -> None:
        if self.task:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
        if self.http:
            await self.http.close()
            self.http = None


class Hooks:
    """server.py가 채우는 기능."""
    live: Callable[[], Dict[str, Any]]                     # 지금 상태 (접속자, 연결한 컴퓨터 등)
    shared: Callable[[], Dict[str, Any]]                   # 다른 서버가 복사해 갈 설정
    apply: Callable[[Dict[str, Any], bool], Any]           # 복사한 설정을 적용한다 (코루틴). 둘째 값: 내 설정을 먼저 보관할지
    merge: Callable[[str, Dict[str, Any]], Any]            # 다른 서버의 사용량과 기록을 더한다 (코루틴)
    reset: Callable[[], Any]                               # 목록에서 빠졌을 때 설정을 지운다 (코루틴)
    changed: Callable[[], None]                            # 서버 목록이나 상태가 바뀌었다
    reports: Callable[[], Dict[str, Tuple[int, int]]]      # 클라이언트가 본 서버 상태: id -> (연결됨, 연결 안 됨)
    taken: Callable[[str], bool]                           # 경로로 쓰는 이름인지
    probe: Callable[[str], Any]                            # 시험용 포트를 잠깐 연다 (코루틴)
    renew: Callable[[], None]                              # 실패한 인증서 발급을 바로 다시 시도한다


class Cluster:
    def __init__(self, path: str, version: str, shared: str, cloudflare: Cloudflare, hooks: Hooks,
                 write: Callable[[str, bytes], None], log: Callable[[str], None]):
        self.path, self.version, self.shared = path, version, shared
        self.cloudflare, self.hooks, self.write, self.log = cloudflare, hooks, write, log
        self.data: Dict[str, Any] = {}
        self.peers: Dict[str, Peer] = {}
        self.rev = ""
        self.dirty = True
        self.nonces: Dict[str, float] = {}
        self.codes: Dict[str, float] = {}
        self.old_key: Tuple[str, float] = ("", 0.0)
        self.out: Dict[str, float] = {}      # DNS에서 뺀 서버 -> 뺀 시각
        self.up_since: Dict[str, float] = {}
        self.down_since: Dict[str, float] = {}
        self.dns_error: Dict[str, str] = {}
        self.token: Dict[str, Any] = {}      # 이 서버에서 Cloudflare 토큰이 거절된 이유
        self._token_done: Tuple[str, float] = ("", float("-inf"))
        self._dns_done: Tuple[Any, float] = (None, 0.0)
        self._known_out = False
        self.started = time.monotonic()
        self.pulling: Any = None
        self.lock: Any = None
        self.task: Any = None
        with contextlib.suppress(FileNotFoundError):
            with open(path, encoding="utf-8") as f:
                self.data = json.load(f)  # 손상되었으면 시작하지 않는다. 혼자라고 여기고 DNS를 바꾸면 안 된다

    # ----- 목록 -----
    @property
    def me(self) -> str:
        return self.data.get("me") or ""

    @property
    def servers(self) -> Dict[str, Dict[str, Any]]:
        return self.data.get("servers") or {}

    @property
    def on(self) -> bool:
        return len(self.servers) > 1

    @property
    def main(self) -> str:
        return self.data.get("main") or ""

    @property
    def is_main(self) -> bool:
        return self.main == self.me  # 혼자일 때는 둘 다 비어 있다

    @property
    def hosts(self) -> List[str]:
        return [s["host"] for s in self.servers.values()]

    @property
    def host(self) -> str:
        return self.servers[self.me]["host"] if self.me in self.servers else ""

    def name(self, server: str) -> str:
        return (self.servers.get(server) or {}).get("name") or server

    def save(self) -> None:
        self.write(self.path, json.dumps(self.data, ensure_ascii=False).encode())

    def touch(self) -> None:
        """메인의 설정이 바뀌었다. 곧 다른 서버가 복사해 간다."""
        self.dirty = True
        if self.on:
            self.kick()

    def kick(self) -> None:
        for peer in self.peers.values():
            peer.wake.set()

    def list_changed(self) -> None:
        self.data["serial"] = self.data.get("serial", 0) + 1
        self.save()
        self.touch()
        self._match_peers()
        self.hooks.changed()

    def _match_peers(self) -> None:
        for server in [s for s in self.peers if s not in self.servers]:
            asyncio.ensure_future(self.peers.pop(server).close())
        for server in self.servers:
            if server != self.me and server not in self.peers:
                peer = self.peers[server] = Peer()
                peer.task = asyncio.ensure_future(self._talk(server, peer))

    # ----- 시작과 종료 -----
    async def start(self) -> None:
        self.lock = asyncio.Lock()
        self._match_peers()
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError):  # 끄기 전에 보내지 못한 것
            with open(self.path + ".outbox", encoding="utf-8") as f:
                for server, batch in json.load(f).items():
                    if server in self.peers:
                        self.peers[server].outbox.restore(batch)
            os.unlink(self.path + ".outbox")
        self.task = asyncio.ensure_future(self._watch())

    async def stop(self) -> None:
        for task in (self.task, self.pulling):
            if task:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        left = {s: p.outbox.dump() for s, p in self.peers.items() if p.outbox.sending or p.outbox.usage or p.outbox.rows}
        if left:
            self.write(self.path + ".outbox", json.dumps(left).encode())
        for peer in list(self.peers.values()):
            await peer.close()

    # ----- 서명한 요청 -----
    def _base(self, server: str) -> str:
        url = self.servers[server]["url"]
        return url if is_loopback(urlsplit(url).hostname or "") else f"https://{self.shared}"

    def session(self, server: str) -> aiohttp.ClientSession:
        info, peer = self.servers[server], self.peers[server]
        key = (self._base(server), tuple(info["ips"]))
        if peer.http is None or peer.http_for != key:
            if peer.http:
                asyncio.ensure_future(peer.http.close())
            connector = aiohttp.TCPConnector(resolver=None if is_loopback(urlsplit(key[0]).hostname or "") else Pinned(key[1]),
                                             use_dns_cache=False, limit=0)
            peer.http, peer.http_for = aiohttp.ClientSession(
                connector=connector, cookie_jar=aiohttp.DummyCookieJar(), auto_decompress=False), key
        return peer.http

    def target(self, server: str, path: str) -> URL:
        return URL(self._base(server) + path, encoded=True)

    def sign_for(self, server: str, method: str, path: str, body: Optional[bytes], visitor: str = "") -> Dict[str, str]:
        return signed_headers(self.data["key"], self.me, server, method, path, body, visitor)

    async def send(self, server: str, method: str, path: str, data: Any = None, timeout: float = 8) -> Dict[str, Any]:
        """다른 서버를 부른다. 답하지 않으면 unreachable, 거절하면 그 이유를 ClusterError로 알린다."""
        if server not in self.peers:
            raise ClusterError("not_found", status=404)
        peer, body = self.peers[server], b"" if data is None else json.dumps(data, separators=(",", ":")).encode()
        try:
            async with self.session(server).request(
                    method, self.target(server, path), data=body, allow_redirects=False,
                    headers={**self.sign_for(server, method, path, body), "Content-Type": "application/json"},
                    timeout=aiohttp.ClientTimeout(total=timeout)) as r:
                raw = await r.content.read(MAX_BODY + 1)
                while len(raw) <= MAX_BODY and not r.content.at_eof():
                    raw += await r.content.read(MAX_BODY)
                reply = json.loads(raw)
                if not isinstance(reply, dict) or "cluster" not in reply:
                    raise ValueError(f"HTTP {r.status}")  # nginx가 대신 답했다
        # 상대가 다시 시작하는 순간에는 aiohttp가 AssertionError나 RuntimeError를 낸다
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError, ValueError, AssertionError, RuntimeError) as exc:
            peer.error = "unreachable"
            raise ClusterError("unreachable", str(exc) or type(exc).__name__, 502) from None
        peer.seen = time.monotonic()
        if r.status != 200:
            peer.error = str(reply.get("reason") or "error")
            term, mine = int(reply.get("term") or 0), self.data.get("term", 0)
            if peer.error == "unknown_server" and (term > mine or (term == mine and server == self.main)):
                self.log(f"SERVERS this server was removed by {self.name(server)}")
                asyncio.ensure_future(self.leave())
            raise ClusterError(peer.error, status=r.status)
        peer.error = ""
        return reply

    def verify(self, request: web.Request, target: str) -> Tuple[str, str]:
        """요청을 보낸 서버의 id와 내용의 해시. 서명이 맞지 않으면 ClusterError. 내용을 받기 전에 부를 수 있다."""
        sender, sent, nonce, mark, visitor, digest = (request.headers.get(h, "") for h in SIGN_HEADERS)
        if not self.data.get("key") or not sender:
            raise ClusterError("not_signed", status=403)
        keys = [self.data["key"]] + ([self.old_key[0]] if self.old_key[1] > time.monotonic() else [])
        good = any(hmac.compare_digest(mark.encode(), sign(
            key, sender, self.me, sent, nonce, request.method, target, digest, visitor).encode()) for key in keys)
        if sender not in self.servers:
            raise ClusterError("unknown_server", status=410)
        if not good:
            raise ClusterError("bad_signature", status=403)
        now = time.time()
        if not sent.isdigit() or abs(now - int(sent)) > CLOCK_SKEW:
            raise ClusterError("clock", status=403)
        if nonce in self.nonces:
            raise ClusterError("replayed", status=403)
        for old in [n for n, at in self.nonces.items() if at < now - 2 * CLOCK_SKEW - 5] if len(self.nonces) > 1000 else ():
            del self.nonces[old]
        self.nonces[nonce] = now
        return sender, digest

    # ----- 상태 주고받기 -----
    def current_rev(self) -> str:
        if self.dirty and self.is_main:
            self.dirty = False
            blob = json.dumps(self.share(), sort_keys=True, separators=(",", ":")).encode()
            self.rev = hashlib.sha256(blob).hexdigest()[:24]
        return self.rev

    def head(self) -> Dict[str, Any]:
        return {"cluster": 1, "id": self.me, "term": self.data.get("term", 0), "main": self.main, "rev": self.current_rev(),
                "version": self.version, "token": self.token, "sees": {s: self.sees(s) for s in self.servers},
                "out": self.out if self._known_out else None}

    def share(self) -> Dict[str, Any]:
        return {"servers": self.servers, "serial": self.data.get("serial", 0), "mode": self.mode, "admin": self.data.get("admin") or {}, **self.hooks.shared()}

    def _heard(self, server: str, head: Dict[str, Any]) -> None:
        """다른 서버가 알려 온 것을 반영한다."""
        peer = self.peers.get(server)
        if peer is None:
            return
        peer.rev, peer.version = str(head.get("rev") or ""), str(head.get("version") or "")[:40]
        token = head.get("token")
        peer.token = {"code": str(token.get("code"))[:40], "ips": [ip for ip in map(clean_ip, token.get("ips") or []) if ip][:4]} \
            if isinstance(token, dict) and token.get("code") else {}
        peer.sees, peer.sees_at = {str(k): bool(v) for k, v in (head.get("sees") or {}).items()}, time.monotonic()
        term, main = int(head.get("term") or 0), str(head.get("main") or "")
        mine = self.data.get("term", 0)
        if main in self.servers and main != self.main and (term > mine or (term == mine and main < self.main)):
            self._follow(main, term)
        if server == self.leader() and isinstance(head.get("out"), dict):
            self.out = {str(k): float(v) for k, v in head["out"].items() if k in self.servers}
            self._known_out = True
        if server == self.main and not self.is_main and peer.rev and peer.rev != self.rev:
            self.pull_soon()

    def _follow(self, main: str, term: int) -> None:
        if self.is_main:
            self.log(f"SERVERS {self.name(main)} is the main server now; my settings are kept in a backup")
            self.data["was_main"] = True  # 다음에 설정을 받을 때 내 것을 먼저 보관한다
        self.data.update(main=main, term=term)
        self.rev = ""
        self.save()
        self.hooks.changed()

    async def _talk(self, server: str, peer: Peer) -> None:
        """서버 하나에 내 상태를 계속 알린다. 답이 오면 그 서버가 살아 있다는 뜻이다."""
        while True:
            peer.wake.clear()
            try:
                reply = await self.send(server, "POST", "/_cluster/status", {
                    **self.head(), "live": self.hooks.live(), "batch": peer.outbox.take()})
                peer.outbox.ack(reply.get("ack"))
                self._heard(server, reply)
            except ClusterError:
                pass
            except Exception as exc:  # 한 서버의 이상한 답 때문에 멈추지 않는다
                self.log(f"SERVERS {self.name(server)}: {type(exc).__name__}: {exc}")
                await asyncio.sleep(INTERVAL)
            if peer.outbox.waiting and not peer.error:
                await asyncio.sleep(0.05)
                continue
            quick = not peer.error and peer.status.get("live", {}).get("watched")
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(peer.wake.wait(), min(1.0, INTERVAL) if quick else INTERVAL)
            await asyncio.sleep(0.05)  # 한꺼번에 바뀐 것은 모아서 보낸다

    def pull_soon(self) -> None:
        if self.pulling is None or self.pulling.done():
            self.pulling = asyncio.ensure_future(self.pull())

    async def pull(self) -> None:
        """메인의 설정을 가져와 적용한다."""
        async with self.lock:
            if self.is_main:
                return
            try:
                reply = await self.send(self.main, "GET", "/_cluster/state", timeout=20)
            except ClusterError:
                return  # 다음 상태 교환에서 다시 시도한다
            if reply.get("main") != self.main or reply.get("id") != self.main or reply.get("rev") == self.rev:
                return
            state = reply["state"]
            if self.me not in state["servers"]:
                return
            self.data.update(servers=state["servers"], serial=state["serial"], mode=state["mode"], admin=state["admin"])
            keep = self.data.pop("was_main", False)
            self.save()
            await self.hooks.apply(state, keep)
            self.rev = reply["rev"]
        self._match_peers()
        self.hooks.changed()

    def note_usage(self, day: str, sub: str, tx: int, rx: int) -> None:
        for peer in self.peers.values():
            peer.outbox.add_usage(day, sub, tx, rx)

    def note_rows(self, rows: List[Tuple[str, List[Any]]]) -> None:
        for peer in self.peers.values():
            peer.outbox.add_rows(rows)

    def tell(self, *event: Any, to: str = "") -> None:
        """모든 서버(to를 주면 그 서버)가 바로 알아야 하는 일"""
        for server, peer in self.peers.items():
            if to and server != to:
                continue
            if len(peer.outbox.events) < 5000:
                peer.outbox.events.append(list(event))
            peer.wake.set()

    # ----- 누가 살아 있는지 -----
    def sees(self, server: str) -> bool:
        return server == self.me or (server in self.peers and time.monotonic() - self.peers[server].seen < FRESH)

    def reachable(self, server: str) -> bool:
        """다른 서버 중 하나라도 연결되면 살아 있다. 서버끼리의 회선만 끊겼을 수 있으므로, 모두 연결하지 못할 때는
        연결한 컴퓨터들이 본 것을 따른다."""
        now, views = time.monotonic(), []
        for other in self.servers:
            if other == server:
                continue
            if other == self.me:
                views.append(self.sees(server))
            elif now - self.peers[other].sees_at < FRESH:
                views.append(self.peers[other].sees.get(server, False))
        if not views or any(views):
            return True
        up, down = self.hooks.reports().get(server, (0, 0))
        return up > down

    def leader(self) -> str:
        """DNS를 맡는 서버. 메인이 죽었으면 살아 있는 서버 중 가장 먼저 참가한 것이다."""
        if self.reachable(self.main):
            return self.main
        return next((s for s in self.servers if s != self.main and self.sees(s)), self.me)

    @property
    def mode(self) -> str:
        return self.data.get("mode") or "all"

    def _ready(self, server: str, up_for: float) -> bool:
        """다시 방문자를 받아도 되는지. 설정이 최신이고, 여기 연결한 컴퓨터가 그 서버에도 연결되어 있어야 한다."""
        if up_for > max(180.0, UP_AFTER * 6):
            return True
        if server != self.me and (not self.live_of(server) or self.peers[server].rev != self.current_rev()):
            return False
        live = {**dict(self.others()), self.me: self.hooks.live()}
        theirs = live.pop(server)["tunnels"]
        return all((theirs.get(t) or {}).get("replicas") for other in live.values()
                   for t, info in other["tunnels"].items() if info["replicas"])

    async def _watch(self) -> None:
        while True:
            await asyncio.sleep(INTERVAL)
            try:
                if self.on:
                    await self._check_token()
                    await self._judge()
            except CloudflareError as exc:
                self._dns_failed(exc)
            except Exception as exc:
                self.log(f"SERVERS check failed: {type(exc).__name__}: {exc}")

    async def _check_token(self) -> None:
        """메인이 죽으면 이 서버가 DNS를 바꾸고, 인증서도 직접 받는다. 여기서도 토큰을 쓸 수 있어야 한다."""
        token, zone, now = self.cloudflare.data.get("token") or "", zone_of(self.shared, self.cloudflare.zones), time.monotonic()
        main = self.peers.get(self.main)
        if self.is_main or not token or not zone or not main or main.sees_at == float("-inf"):
            return
        before, at = self._token_done
        if token == before and now - at < (max(10.0, INTERVAL) if self.token else TOKEN_CHECK) * min(1.0, INTERVAL):
            return
        self._token_done = (token, now)
        try:
            await check_token(token, zone)
            found: Dict[str, Any] = {}
        except CloudflareError as exc:
            if exc.code != "cf_forbidden":
                return  # 잠깐의 통신 오류일 수 있다
            found = {"code": "token_refused", "ips": await my_addresses()}
        if found and not self.token:
            self.log(f"SERVERS Cloudflare refuses the token from this server ({', '.join(found['ips'])})")
        if not found and (self.token or (token != before and not main.sees.get(self.me))):
            self.hooks.renew()
        if found != self.token:
            self.token = found
            self.hooks.changed()

    def problem(self, server: str) -> Dict[str, Any]:
        """화면에서 고치는 방법을 알려 줄 문제"""
        if server == self.me:
            return self.token
        peer = self.peers.get(server)
        if not peer or time.monotonic() - peer.status_at > FRESH:
            return {}
        # 그 서버는 나에게 연결하는데 나는 연결하지 못한다. 443이 막혔거나 인증서가 없다
        return peer.token or ({"code": "not_reachable", "ips": []} if peer.error == "unreachable" else {})

    def _dns_failed(self, exc: CloudflareError) -> None:
        if self.dns_error.get("code") != exc.code:
            self.log(f"SERVERS DNS {exc.code}: {exc.detail}")
        self.dns_error = {"code": exc.code, "detail": exc.detail}
        self.hooks.changed()

    async def _judge(self) -> None:
        now = time.monotonic()
        for server in self.servers:
            good, bad = (self.up_since, self.down_since) if self.reachable(server) else (self.down_since, self.up_since)
            good.setdefault(server, now)
            bad.pop(server, None)
        if self.leader() != self.me or now - self.started < max(DOWN_AFTER / 2, INTERVAL * 3):
            return
        serving = [s for s, info in self.servers.items() if info.get("serving")]
        if not self._known_out:  # 막 시작했다. 지금 DNS에 없는 서버는 전에 뺀 것이다
            live = set(await self.cloudflare.addresses(self.shared))
            self.out = {s: time.time() for s in serving if not live & set(self.servers[s]["ips"])} if live else {}
            self._known_out = True
        before = dict(self.out)
        for server in serving:
            if server not in self.out and now - self.down_since.get(server, now) >= DOWN_AFTER:
                self.out[server] = time.time()
                self.log(f"SERVERS {self.name(server)} does not answer; visitors go to the other servers")
            elif server in self.out and server in self.up_since and now - self.up_since[server] >= UP_AFTER \
                    and self._ready(server, now - self.up_since[server]):
                del self.out[server]
                self.log(f"SERVERS {self.name(server)} is back")
        for server in [s for s in self.out if s not in serving]:
            del self.out[server]
        if before != self.out:
            self.hooks.changed()
        await self.sync_dns()

    def taking(self) -> List[str]:
        """지금 방문자를 받는 서버. 모두 죽은 것으로 보이면 비어 있다."""
        order = sorted(self.servers, key=lambda s: s != self.main)
        live = [s for s in order if self.servers[s].get("serving") and s not in self.out]
        return live[:1] if self.mode == "standby" else live

    async def sync_dns(self, force: bool = False) -> None:
        want = sorted({ip for s in self.taking() for ip in self.servers[s]["ips"]})
        state, at = self._dns_done
        now = time.monotonic()
        everything = (want, sorted((i["host"], *i["ips"]) for i in self.servers.values()))
        if not want or (not force and state == everything and now - at < DNS_REFRESH):
            return
        # 메인이 아니면 목록이 조금 늦을 수 있다. 죽은 서버의 주소만 뺀다
        known = {ip for s, info in self.servers.items() for ip in info["ips"] if self.is_main or s in self.out}
        await self.cloudflare.set_addresses(self.shared, want, known)
        for info in self.servers.values():
            if info.get("joined"):
                await self.cloudflare.set_addresses(info["host"], info["ips"], info["ips"])
        self._dns_done = (everything, now)
        if self.dns_error:
            self.dns_error = {}
            self.hooks.changed()

    # ----- 관리: 메인에서만 부른다 -----
    def free_name(self, number: int) -> str:
        """tunnel.example.com -> tunnel-2.example.com"""
        label, _, rest = self.shared.partition(".")
        zone = (zone_of(self.shared, self.cloudflare.zones) or {}).get("name")
        return f"tunnel-{number}.{self.shared}" if zone == self.shared else f"{label}-{number}.{rest}"

    def suggestion(self) -> str:
        number = 2
        while self.free_name(number) in self.hosts or self.hooks.taken(self.free_name(number)):
            number += 1
        return self.free_name(number)

    async def _host(self, raw: Any) -> str:
        host = str(raw or "").strip().lower().rstrip(".")
        if len(host) > 200 or not HOSTNAME.fullmatch(host):
            raise ClusterError("bad_hostname")
        if not zone_of(host, self.cloudflare.zones):
            raise ClusterError("server_outside_zone")
        if host == self.shared or host in self.hosts or self.hooks.taken(host):
            raise ClusterError("hostname_taken")
        if await self.cloudflare.records_of(host):
            raise ClusterError("dns_record_exists")
        return host

    async def prepare(self, url: str, avoid: str) -> None:
        """첫 서버를 추가하기 전에 이 서버를 목록에 올린다."""
        found = await self.cloudflare.records_of(self.shared)
        if any(r.get("proxied") for r in found):
            raise ClusterError("shared_is_proxied")
        if self.me:
            return
        if not found or any(r["type"] not in ("A", "AAAA") for r in found) or len({r["type"] for r in found}) != len(found):
            raise ClusterError("shared_needs_address")
        number = 1
        while self.free_name(number) == avoid or self.hooks.taken(self.free_name(number)) or await self.cloudflare.records_of(self.free_name(number)):
            number += 10
        host, ips = self.free_name(number), sorted(clean_ip(r["content"]) for r in found)
        await self.cloudflare.set_addresses(host, ips, ips)
        me = secrets.token_hex(8)
        self.data = {**self.data, "me": me, "main": me, "term": 1, "key": secrets.token_hex(32), "mode": "all", "pending": {},
                     "servers": {me: {"name": self.shared.partition(".")[0] + " 1", "host": host, "url": url or f"https://{host}",
                                      "ips": ips, "serving": True, "joined": time.time()}}}
        self._known_out = True

    def _new_code(self, server: str, url: str) -> Dict[str, Any]:
        secret = secrets.token_urlsafe(32)
        expires = int(time.time()) + CODE_SECONDS
        self.data["pending"][server] = {"hash": hashlib.sha256(secret.encode()).hexdigest(), "expires": expires}
        return {"id": server, "code": encode_code({"u": url, "i": server, "s": secret}), "expires": expires}

    def clean_name(self, raw: Any, own: str = "") -> str:
        name = re.sub(r"\s+", " ", str(raw or "")).strip()
        if not name or len(name) > 40 or re.search(r"[\x00-\x1f\x7f]", name):
            raise ClusterError("bad_name")
        if any(s != own and info["name"].lower() == name.lower() for s, info in self.servers.items()):
            raise ClusterError("duplicate_name")
        return name

    async def add(self, name: Any, host: Any, origin: str, own_url: str) -> Dict[str, Any]:
        async with self.lock:
            if not self.cloudflare.zones or not zone_of(self.shared, self.cloudflare.zones):
                raise ClusterError("servers_need_cloudflare")
            if len(self.servers) >= MAX_SERVERS:
                raise ClusterError("too_many_servers")
            name, host = self.clean_name(name), await self._host(host)
            await self.prepare(own_url, host)
            server = secrets.token_hex(8)
            self.servers[server] = {"name": name, "host": host, "url": f"https://{host}", "ips": [], "serving": False, "joined": 0}
            made = self._new_code(server, origin)
            self.list_changed()
        self.log(f"SERVERS {name} ({host}) was added and waits for its install command")
        return made

    def renew_code(self, server: str, origin: str) -> Dict[str, Any]:
        if server not in self.servers or self.servers[server]["joined"]:
            raise ClusterError("not_found", status=404)
        made = self._new_code(server, origin)
        self.save()
        return made

    async def join(self, body: Dict[str, Any], ip: str) -> Dict[str, Any]:
        """새 서버가 코드로 참가한다. 코드는 1시간 동안, 그 서버가 연결될 때까지만 쓸 수 있다."""
        server, secret = str(body.get("id") or ""), str(body.get("secret") or "")
        pending = (self.data.get("pending") or {}).get(server)
        digest = hashlib.sha256(secret.encode()).hexdigest()
        if not hmac.compare_digest(digest, pending["hash"] if pending else "0" * 64) or not pending:
            raise ClusterError("bad_code", status=403)
        if pending["expires"] < time.time() or server not in self.servers or not self.is_main:
            raise ClusterError("code_expired", status=403)
        info, url = self.servers[server], ""
        if is_loopback(ip):  # 한 컴퓨터에서 시험할 때만 주소를 직접 정할 수 있다
            ip, url = clean_ip(body.get("ip")) or ip, str(body.get("url") or "")
        if any(ip in other["ips"] for s, other in self.servers.items() if s != server):
            raise ClusterError("same_address")
        async with self.lock:
            await self.cloudflare.set_addresses(info["host"], [ip], [ip, *info["ips"]], strict=True)
            info["ips"] = [ip]
            if url and is_loopback(urlsplit(url).hostname or ""):
                info["url"] = url
            old = self.peers.pop(server, None)
            if old:
                await old.close()
            self.list_changed()
        self.log(f"SERVERS {info['name']} joined from {ip}")
        return {"cluster": {"me": server, "main": self.main, "term": self.data["term"], "key": self.data["key"],
                            "mode": self.mode, "servers": self.servers, "admin": self.data.get("admin") or {}},
                "host": info["host"]}

    async def serve(self, server: str, on: bool) -> None:
        if server not in self.servers:
            raise ClusterError("not_found", status=404)
        if on and not await self.synced(server):
            raise ClusterError("server_not_ready", status=409)
        if not on and not [s for s in self.taking() if s != server]:
            raise ClusterError("last_server", status=409)
        self.servers[server]["serving"] = on
        self.out.pop(server, None)
        self.down_since.pop(server, None)
        self.list_changed()
        self.log(f"SERVERS {self.name(server)} {'takes' if on else 'no longer takes'} visitors")
        try:
            await self.sync_dns(force=True)
        except CloudflareError as exc:
            self._dns_failed(exc)
            raise ClusterError(exc.code, exc.detail, 502) from None

    async def synced(self, server: str) -> bool:
        """그 서버가 지금 설정을 모두 받았는지. 방금 바꿨으면 잠깐 기다린다."""
        for _ in range(50):
            if server == self.me or (self.sees(server) and self.peers[server].rev == self.current_rev()):
                return True
            await asyncio.sleep(0.1)
        return False

    def rename(self, server: str, name: Any) -> None:
        if server not in self.servers:
            raise ClusterError("not_found", status=404)
        self.servers[server]["name"] = self.clean_name(name, server)
        self.list_changed()

    async def set_mode(self, mode: str) -> None:
        if mode not in ("all", "standby"):
            raise ClusterError("bad_request")
        self.data["mode"] = mode
        self.list_changed()
        try:
            await self.sync_dns(force=True)
        except CloudflareError as exc:
            self._dns_failed(exc)

    async def remove(self, server: str) -> None:
        """목록에서 빼고 키를 바꾼다. 남은 서버가 모두 새 키를 받을 수 있을 때만 한다."""
        if server not in self.servers:
            raise ClusterError("not_found", status=404)
        if server == self.main:
            raise ClusterError("main_server", status=409)
        rest = [s for s, info in self.servers.items() if s not in (server, self.me) and info["joined"]]
        if not all(self.sees(s) for s in rest):
            raise ClusterError("others_unreachable", status=409)
        async with self.lock:
            info = self.servers[server]
            if info.get("serving"):
                info["serving"] = False
                with contextlib.suppress(CloudflareError):
                    await self.sync_dns(force=True)
            with contextlib.suppress(ClusterError):
                await self.send(server, "POST", "/_cluster/leave", {})
            key = secrets.token_hex(32)
            for other in rest:
                try:
                    await self.send(other, "POST", "/_cluster/rekey", {"key": key})
                except ClusterError as exc:
                    self.log(f"SERVERS {self.name(other)} did not take the new key: {exc.code}")
            self.old_key = (self.data["key"], time.monotonic() + 60)
            self.data["key"] = key
            del self.servers[server]
            self.data["pending"].pop(server, None)
            for table in (self.out, self.up_since, self.down_since):
                table.pop(server, None)
            self.list_changed()
            with contextlib.suppress(CloudflareError):
                await self.cloudflare.set_addresses(info["host"], [], info["ips"])
        self.log(f"SERVERS {info['name']} was removed")

    async def hand_over(self, server: str) -> None:
        """다른 서버를 메인으로 바꾼다. 그 서버가 최신 설정을 받은 것을 확인하고 넘긴다."""
        if server not in self.servers or server == self.me:
            raise ClusterError("not_found", status=404)
        if not await self.synced(server):
            raise ClusterError("server_not_ready", status=409)
        reply = await self.send(server, "POST", "/_cluster/promote", {"rev": self.current_rev()}, timeout=30)
        self._heard(server, reply)

    def take_over(self) -> None:
        """메인이 죽었을 때 이 서버가 메인이 된다."""
        if self.is_main:
            return
        # 서버끼리의 회선만 끊겼고 연결한 컴퓨터들은 메인을 보고 있다면 메인이 둘이 된다
        if self.sees(self.main) and not self.peers[self.main].error or self.reachable(self.main):
            raise ClusterError("main_is_alive", status=409)
        self._become_main()

    def _become_main(self) -> None:
        self.data.update(main=self.me, term=self.data["term"] + 1)
        self.data.setdefault("pending", {})
        self.log(f"SERVERS {self.name(self.me)} (this server) is the main server now")
        self.list_changed()

    async def leave(self) -> None:
        """목록에서 빠졌다. 터널 비밀과 인증 정보를 남기지 않는다."""
        if not self.data:
            return
        self.data = {}
        self.out.clear()
        for peer in list(self.peers.values()):
            if peer.task is not asyncio.current_task():
                await peer.close()
        self.peers.clear()
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.path)
        await self.hooks.reset()
        self.hooks.changed()

    # ----- 포트 확인 -----
    async def check(self, server: str) -> List[Dict[str, Any]]:
        """새 서버가 방문자를 받을 수 있는지 밖에서 접속해 본다."""
        if server not in self.servers or server == self.me:
            raise ClusterError("not_found", status=404)
        joined, ips = self.sees(server) and not self.peers[server].error, self.servers[server]["ips"]
        peer = self.peers[server]
        items = [{"key": "link", "ok": joined, "detail": "" if joined else peer.error}]
        if not joined:
            return items
        items.append({"key": "sync", "ok": await self.synced(server)})
        ip, local = ips[0], is_loopback(ips[0])

        async def knock(port: int) -> bool:
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), 4)
                writer.close()
                return True
            except (OSError, asyncio.TimeoutError):
                return False
        closed = [] if local else [p for p, good in zip((80, 443), await asyncio.gather(knock(80), knock(443))) if not good]
        items.append({"key": "web", "ok": not closed, "detail": ", ".join(map(str, closed))})
        probe = await self.send(server, "POST", "/_cluster/probe", {})
        token = str(probe["token"]).encode()

        async def tcp() -> bool:
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, int(probe["tcp"])), 4)
                try:
                    return await asyncio.wait_for(reader.read(64), 4) == token
                finally:
                    writer.close()
            except (OSError, asyncio.TimeoutError, TypeError):
                return False

        async def udp() -> bool:
            loop, answer = asyncio.get_running_loop(), asyncio.get_running_loop().create_future()

            class Listener(asyncio.DatagramProtocol):
                def datagram_received(self, data: bytes, addr: Any) -> None:
                    if data == token and not answer.done():
                        answer.set_result(True)
            try:
                transport, _ = await loop.create_datagram_endpoint(Listener, local_addr=("0.0.0.0", 0))
            except (OSError, TypeError):
                return False
            try:
                for _ in range(4):
                    transport.sendto(token, (ip, int(probe["udp"])))
                    with contextlib.suppress(asyncio.TimeoutError):
                        return await asyncio.wait_for(asyncio.shield(answer), 1)
                return False
            finally:
                transport.close()
        tcp_ok, udp_ok = await asyncio.gather(tcp(), udp())
        items += [{"key": "tcp", "ok": tcp_ok}, {"key": "udp", "ok": udp_ok}]
        mine = {(t, r["id"]) for t, info in self.hooks.live()["tunnels"].items() for r in info["replicas"]}
        theirs = {(t, r["id"]) for t, info in peer.status.get("live", {}).get("tunnels", {}).items() for r in info["replicas"]}
        items.append({"key": "clients", "ok": mine <= theirs, "have": len(mine & theirs), "want": len(mine)})
        return items

    # ----- 화면에 보여 줄 값 -----
    def snapshot(self) -> Dict[str, Any]:
        items, taking, now = [], self.taking(), time.time()
        newest = self.current_rev() if self.is_main else self.peers[self.main].rev if self.main in self.peers else ""
        for server, info in self.servers.items():
            peer = self.peers.get(server)
            up = self.sees(server) and not (peer and peer.error)
            state = "ok" if up else "waiting" if not info.get("joined") else "down"
            pending = (self.data.get("pending") or {}).get(server)
            items.append({
                "id": server, "name": info["name"], "host": info["host"], "ip": ", ".join(info["ips"]), "state": state,
                "error": peer.error if peer and not up else "", "problem": self.problem(server), "serving": bool(info.get("serving")),
                "taking": server in taking, "out_at": self.out.get(server) or 0,
                "version": self.version if server == self.me else peer.version if peer else "",
                "synced": server == self.main or (peer.rev if peer else self.rev) == newest,
                "code_expired": bool(state == "waiting" and (not pending or pending["expires"] < now))})
        return {"on": self.on, "me": self.me, "main": self.main, "is_main": self.is_main,
                "main_ok": self.is_main or (self.sees(self.main) and not self.peers[self.main].error if self.main in self.peers else False),
                "mode": self.mode, "dns_error": self.dns_error, "items": items, "max": MAX_SERVERS,
                "suggestion": self.suggestion() if self.shared else ""}

    def live_of(self, server: str) -> Dict[str, Any]:
        """다른 서버가 마지막으로 알려 온 상태. 오래되었으면 비어 있다."""
        peer = self.peers.get(server)
        return peer.status["live"] if peer and peer.status and time.monotonic() - peer.status_at < FRESH * 2 else {}

    def others(self) -> Iterable[Tuple[str, Dict[str, Any]]]:
        return [(s, live) for s in self.peers for live in [self.live_of(s)] if live]

    @property
    def stamp(self) -> List[int]:
        """서버 목록의 순서. 클라이언트가 늦게 온 옛 목록을 가려낸다."""
        return [self.data.get("term", 0), self.data.get("serial", 0)]

    def for_clients(self) -> List[Dict[str, str]]:
        """클라이언트가 연결할 서버. 한 대뿐이면 비어 있다."""
        ready = [{"id": s, "url": re.sub(r"^http", "ws", info["url"]) + "/_ws"} for s, info in self.servers.items() if info.get("joined")]
        return ready if len(ready) > 1 else []

    # ----- 다른 서버가 부르는 주소 -----
    async def _signed(self, request: web.Request) -> Tuple[str, Dict[str, Any]]:
        sender, digest = self.verify(request, str(request.rel_url))  # 모르는 상대가 보낸 내용은 받지 않는다
        raw = bytearray()
        async for chunk in request.content.iter_chunked(65536):
            raw += chunk
            if len(raw) > MAX_BODY:
                raise ClusterError("too_large", status=413)
        if not hmac.compare_digest(digest.encode(), hashlib.sha256(raw).hexdigest().encode()):
            raise ClusterError("bad_signature", status=403)
        return sender, json.loads(raw) if raw else {}

    async def claim(self, code: str, expires: float) -> bool:
        """일회용 로그인 코드를 처음 쓰는 것인지. 한 서버가 정하므로 두 서버에서 한 번씩 쓸 수 없다."""
        judge = self.leader() if self.on else self.me
        if judge != self.me:
            try:
                return bool((await self.send(judge, "POST", "/_cluster/claim", {"code": code, "expires": expires}, timeout=4))["fresh"])
            except ClusterError:
                self.tell("claimed", code, expires)
        return self.claimed(code, expires)

    def claimed(self, code: str, expires: float) -> bool:
        now = time.time()
        self.codes = {k: v for k, v in self.codes.items() if v > now}
        fresh = code not in self.codes
        self.codes[code] = expires
        return fresh

    async def on_claim(self, sender: str, body: Dict[str, Any], request: web.Request) -> Dict[str, Any]:
        return {"fresh": self.claimed(str(body["code"]), float(body["expires"]))}

    def handler(self, what: Callable[[str, Dict[str, Any], web.Request], Any]) -> Any:
        async def handle(request: web.Request) -> web.StreamResponse:
            try:
                sender, body = await self._signed(request)
                reply = await what(sender, body, request)
                return reply if isinstance(reply, web.StreamResponse) else web.json_response({**self.head(), **(reply or {})})
            except ClusterError as exc:
                # 모르는 상대에게는 이유 말고 아무것도 알려 주지 않는다
                return web.json_response({"cluster": 1, "reason": exc.code, "term": self.data.get("term", 0) if exc.status == 410 else 0},
                                         status=exc.status)
        return handle

    async def on_status(self, sender: str, body: Dict[str, Any], request: web.Request) -> Dict[str, Any]:
        peer, info = self.peers[sender], self.servers[sender]
        peer.status, peer.status_at = {"live": body["live"]}, time.monotonic()
        batch = body.get("batch")
        if batch and batch["id"] != peer.batch:
            peer.batch = batch["id"]
            await self.hooks.merge(sender, batch)
        if self.is_main and not info.get("joined"):
            info["joined"] = time.time()
            self.data["pending"].pop(sender, None)  # 코드는 이제 쓸 수 없다
            self.log(f"SERVERS {info['name']} is connected")
            self.list_changed()
        self._heard(sender, body)
        return {"ack": batch["id"] if batch else None}

    async def on_challenge(self, sender: str, body: Dict[str, Any], request: web.Request) -> Dict[str, Any]:
        return {"text": read_challenge(str(body.get("name") or ""))}

    async def challenge(self, name: str) -> str:
        """인증기관의 확인 요청이 다른 서버로 들어왔을 때 답을 찾아 준다."""
        async def ask(server: str) -> str:
            with contextlib.suppress(ClusterError):
                return str((await self.send(server, "POST", "/_cluster/challenge", {"name": name}, timeout=4)).get("text") or "")
            return ""
        others = [s for s in self.servers if s != self.me and self.sees(s)]
        return next((text for text in await asyncio.gather(*map(ask, others)) if text), "") if self.on else ""

    async def on_state(self, sender: str, body: Dict[str, Any], request: web.Request) -> Dict[str, Any]:
        if not self.is_main:
            raise ClusterError("not_main", status=409)
        return {**self.head(), "state": self.share()}

    async def on_promote(self, sender: str, body: Dict[str, Any], request: web.Request) -> None:
        if sender != self.main:
            raise ClusterError("not_main", status=409)
        for _ in range(3):
            if self.rev == body.get("rev"):
                break
            await self.pull()
        if self.rev != body.get("rev"):
            raise ClusterError("server_not_ready", status=409)
        self._become_main()

    async def on_rekey(self, sender: str, body: Dict[str, Any], request: web.Request) -> None:
        if sender != self.main or not re.fullmatch(r"[0-9a-f]{64}", str(body.get("key"))):
            raise ClusterError("not_main", status=409)
        self.old_key = (self.data["key"], time.monotonic() + 60)
        self.data["key"] = body["key"]
        self.save()

    async def on_leave(self, sender: str, body: Dict[str, Any], request: web.Request) -> web.Response:
        if sender != self.main:
            raise ClusterError("not_main", status=409)
        self.log(f"SERVERS this server was removed by {self.name(sender)}")
        asyncio.get_running_loop().call_later(0.2, lambda: asyncio.ensure_future(self.leave()))
        return web.json_response({"cluster": 1})

    async def on_probe(self, sender: str, body: Dict[str, Any], request: web.Request) -> Dict[str, Any]:
        token = secrets.token_hex(16)
        return {"token": token, **await self.hooks.probe(token)}


ACME_DIR = os.getenv("ACME_DIR", "/var/lib/tunneler-acme")


def read_challenge(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]{5,128}", name):
        return ""
    try:
        with open(os.path.join(ACME_DIR, ".well-known/acme-challenge", name), encoding="ascii") as f:
            return f.read(1000)
    except (OSError, ValueError):
        return ""


# ===== 새 서버에서 실행하는 참가 명령 =====
async def join(data_dir: str, code: str, extra: Dict[str, str]) -> Dict[str, str]:
    """참가 코드로 메인 서버에서 설정을 받아 저장하고, 설정 파일에 쓸 값을 돌려준다."""
    found = decode_code(code.strip())
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=40)) as http:
        try:
            async with http.post(found["url"] + "/_cluster/join", allow_redirects=False,
                                 json={"id": found["id"], "secret": found["secret"], **extra}) as r:
                data = json.loads(await r.content.read(MAX_BODY))
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError, ValueError) as exc:
            raise ClusterError("unreachable", f"{found['url']}: {exc or type(exc).__name__}") from None
    if not isinstance(data, dict) or not data.get("ok"):
        raise ClusterError(str((data or {}).get("reason") or "error"), str((data or {}).get("detail") or ""))
    env, host = data["env"], str(data["host"])
    if not HOSTNAME.fullmatch(env["BASE_DOMAIN"]) or not HOSTNAME.fullmatch(host) or not all(
            re.fullmatch(r"\d{1,5}-\d{1,5}", env[k]) for k in ("TCP_PORT_RANGE", "UDP_PORT_RANGE")):
        raise ClusterError("bad_reply")
    zone = zone_of(env["BASE_DOMAIN"], data["cloudflare"].get("zones") or [])
    try:  # 여기서 멈추면 코드를 아직 쓰지 않은 것이라, 고친 뒤 같은 명령을 다시 실행할 수 있다
        if zone:
            await check_token(data["cloudflare"]["token"], zone)
    except CloudflareError as exc:
        if exc.code == "cf_forbidden":
            raise ClusterError("token_refused", " ".join(await my_addresses())) from None
        raise ClusterError(exc.code, exc.detail) from None
    os.makedirs(data_dir, exist_ok=True)
    for name, content in (("cloudflare.json", data["cloudflare"]), ("cluster.json", data["cluster"])):
        path = os.path.join(data_dir, name)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path + ".new")
        with os.fdopen(os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
            json.dump(content, f, ensure_ascii=False)
        os.replace(path + ".new", path)
    return {"BASE_DOMAIN": env["BASE_DOMAIN"], "TCP_PORT_RANGE": env["TCP_PORT_RANGE"],
            "UDP_PORT_RANGE": env["UDP_PORT_RANGE"], "NODE_HOST": host, "MAIN_VERSION": str(data.get("version") or "")[:20]}


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] != "join":
        sys.exit("usage: TUNNELER_JOIN=<code> cluster.py join <data dir>")
    try:
        for key, value in asyncio.run(join(sys.argv[2], os.environ.get("TUNNELER_JOIN", ""),
                                           json.loads(os.environ.get("TUNNELER_JOIN_EXTRA") or "{}"))).items():
            print(f"{key}={value}")
    except ClusterError as error:
        sys.exit(f"{error.code} {error.detail}".strip())

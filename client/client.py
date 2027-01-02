#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tunneler Client

  공개할 주소와 포트는 대시보드에서 등록한다. 여기서는 토큰만 쓴다
    client.py run --token TOKEN [--connections 4]

  설치된 서비스 (설정 파일 또는 환경 변수의 TUNNEL_TOKEN을 사용한다)
    client.py service [--env-file PATH] [--log-file PATH]

  비공개 네트워크 접속
    client.py access login|tcp|socks ...

--token을 생략하거나 '-'를 쓰면 환경 변수 TUNNEL_TOKEN을 사용한다 (프로세스 목록에 토큰이 보이지 않는다).
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import getpass
import json
import os
import platform
import random
import re
import signal
import socket
import ssl
import sys
import time
import uuid
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

import aiohttp
from yarl import URL

APP_NAME = "tunneler-client"

F_TCP_DATA, F_TCP_EOF, F_UDP_DATA, F_WINDOW = 1, 2, 3, 4
F_HTTP_REQ, F_HTTP_REQ_END, F_HTTP_RES, F_HTTP_RES_END = 5, 6, 7, 8
CHUNK = 64 * 1024
RECV_WINDOW = 2 * 1024 * 1024
WS_MAX_MSG = 96 * 1024 * 1024
CONNECT_TIMEOUT = 10
MAX_BACKOFF = 30.0
DRAIN_SECONDS = float(os.environ.get("GRACE_PERIOD") or 5)  # 종료할 때 진행 중인 통신을 기다리는 시간(초)
REFUSED = {  # 영어 로그에 쓴다. 한국어 설명은 서버가 보내 준다
    "bad_request": "the request was not valid",
    "bad_tunnel_token": "the tunnel token is not valid, copy it again from the dashboard",
    "too_many_replicas": "this tunnel already has as many clients as it allows",
}
HOP_BY_HOP = {"connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
              "host"}


def app_version(default: str = "dev") -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.getenv("TUNNELER_VERSION_FILE", "").strip(), os.path.join(here, "VERSION")):
        if not path:
            continue
        with contextlib.suppress(OSError):
            with open(path, "r", encoding="utf-8") as f:
                value = f.read().strip()
            if value:
                return value
    return default


APP_VERSION = app_version()


def T(ko: str, en: str) -> str:
    """화면과 로그의 언어. 서비스에는 로캘이 없을 수 있어 설치할 때 정한 TUNNELER_LANG을 먼저 본다."""
    env = os.environ
    chosen = env.get("TUNNELER_LANG") or env.get("LC_ALL") or env.get("LC_MESSAGES") or env.get("LANG") or ""
    return ko if chosen.lower().startswith("ko") else en


def log(message: str) -> None:
    # journald는 시각을 스스로 남긴다
    stamp = "" if os.environ.get("JOURNAL_STREAM") else time.strftime("%Y-%m-%d %H:%M:%S ")
    print(stamp + message, flush=True)


def notify(event: str, link: int, text: str) -> None:
    """연결 상태가 바뀔 때마다 부른다. on(터널 이름), off(이유), refused(이유 코드). Windows와 macOS 프로그램이 바꿔 쓴다."""


def raise_file_limit() -> int:
    """연결마다 파일 하나를 쓴다. 기본 한도(보통 1,024개)는 접속이 몰리면 모자라므로 올리고, 한도를 돌려준다. 없으면 0"""
    try:
        import resource
    except ImportError:  # Windows에는 이 한도가 없다
        return 0
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    for wanted in (10240, 65536):  # macOS는 시스템이 정한 값을 넘으면 거절하므로 되는 데까지 올린다
        wanted = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
        if soft != resource.RLIM_INFINITY and soft < wanted:
            with contextlib.suppress(ValueError, OSError):
                resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
    soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    return 0 if soft == resource.RLIM_INFINITY else soft


_tasks: Set[asyncio.Task] = set()


def spawn(coro) -> asyncio.Task:
    task = asyncio.get_running_loop().create_task(coro)
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return task


def sid_bytes(value: Any) -> bytes:
    try:
        return uuid.UUID(str(value)).bytes
    except ValueError:
        return b""


class StreamClosed(Exception):
    pass


EOF, CLOSE = object(), object()


class Inbox:
    """서버가 보낸 데이터를 로컬 서비스의 소비 속도에 맞춰 넘겨주는 버퍼."""

    def __init__(self) -> None:
        self.items: Deque[Any] = deque()
        self._ready = asyncio.Event()

    def put(self, item: Any) -> None:
        self.items.append(item)
        self._ready.set()

    async def get(self) -> Any:
        while not self.items:
            self._ready.clear()
            await self._ready.wait()
        return self.items.popleft()

class RawFeed:
    """업그레이드된 HTTP 연결의 원시 바이트. aiohttp가 파서 대신 이 객체에 데이터를 넘긴다."""

    HIGH = 256 * 1024

    def __init__(self, protocol: Any):
        self.protocol, self.paused, self.ended = protocol, False, False
        self.buffer = bytearray()
        self._ready = asyncio.Event()

    def feed_data(self, data: bytes) -> Tuple[bool, bytes]:
        self.buffer += data
        self._ready.set()
        if len(self.buffer) > self.HIGH and not self.paused:
            self.paused = True
            self.protocol.pause_reading()
        return False, b""

    def feed_eof(self, *_: Any) -> None:
        self.ended = True
        self._ready.set()

    set_exception = feed_eof

    async def read(self, limit: int) -> bytes:
        while not self.buffer:
            if self.ended:
                return b""
            self._ready.clear()
            await self._ready.wait()
        chunk = bytes(self.buffer[:limit])
        del self.buffer[:limit]
        if self.paused and len(self.buffer) < self.HIGH // 2:
            self.paused = False
            self.protocol.resume_reading()
        return chunk


class SendWindow:
    def __init__(self, size: int):
        self.available = size
        self._event = asyncio.Event()

    def credit(self, amount: int) -> None:
        self.available += amount
        self._event.set()

    async def wait(self) -> int:
        while self.available <= 0:
            self._event.clear()
            await self._event.wait()
        return min(CHUNK, self.available)


class Target:
    """연결할 서비스의 주소."""

    def __init__(self, name: str, host: str, port: int):
        self.name, self.host, self.port = name, host, port

    def __str__(self) -> str:
        return f"{self.host}:{self.port}"


class TcpStream:
    def __init__(self, session: "Session", sid: bytes, target: Target):
        self.session, self.id, self.target = session, sid, target
        self.inbox = Inbox()
        self.window = SendWindow(session.peer_window)
        self.server_closed = False
        self.eof_done = False
        self.task: Optional[asyncio.Task] = None

    async def run(self) -> None:
        session, writer = self.session, None
        jobs: Set[asyncio.Task] = set()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.target.host, self.target.port, limit=256 * 1024), CONNECT_TIMEOUT)
            jobs = {asyncio.create_task(self._to_server(reader)), asyncio.create_task(self._to_local(writer))}
            pending = set(jobs)
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                if any(t.exception() for t in done):
                    break
        except (OSError, asyncio.TimeoutError) as exc:
            log(T(f"[WARN] {self.target.name}: 로컬 서비스 {self.target} 연결 실패 ({exc or 'timeout'})",
                  f"[WARN] {self.target.name}: could not reach the local service {self.target} ({exc or 'timeout'})"))
        except (asyncio.CancelledError, StreamClosed, RuntimeError):
            pass
        finally:
            for job in jobs:
                job.cancel()
            session.streams.pop(self.id, None)
            if writer:
                with contextlib.suppress(Exception):
                    writer.close()
            if not self.server_closed:
                session.post_json({"type": "tcp_close", "stream_id": str(uuid.UUID(bytes=self.id)), "who": "client"})

    def close_from_server(self) -> None:
        self.server_closed = True
        if self.eof_done and self.task:  # 받을 데이터가 더 없으므로 바로 끝낸다
            self.task.cancel()
        else:
            self.inbox.put(CLOSE)

    async def _to_server(self, reader: asyncio.StreamReader) -> None:
        session = self.session
        while True:
            chunk = await reader.read(await self.window.wait())
            if not chunk:
                await session.send_frame(F_TCP_EOF, self.id)
                return
            self.window.available -= len(chunk)
            await session.send_frame(F_TCP_DATA, self.id, chunk)

    async def _to_local(self, writer: asyncio.StreamWriter) -> None:
        credit = 0
        while True:
            item = await self.inbox.get()
            if item is CLOSE:
                await writer.drain()
                raise StreamClosed
            if item is EOF:
                self.eof_done = True
                if writer.can_write_eof():
                    writer.write_eof()
                return
            writer.write(item)
            await writer.drain()
            credit += len(item)
            if credit >= RECV_WINDOW // 4:
                await self.session.send_frame(F_WINDOW, self.id, credit.to_bytes(4, "big"))
                credit = 0


class UdpFlow(asyncio.DatagramProtocol):
    def __init__(self, session: "Session", fid: bytes):
        self.session, self.id = session, fid
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.early: List[bytes] = []  # 소켓이 열리기 전에 도착한 데이터

    async def open(self, target: Target) -> None:
        try:
            await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: self, remote_addr=(target.host, target.port))
        except OSError as exc:
            log(T(f"[WARN] {target.name}: UDP {target} 연결 실패 ({exc})", f"[WARN] {target.name}: could not reach UDP {target} ({exc})"))
            self.session.flows.pop(self.id, None)
            self.session.post_json({"type": "udp_close", "flow_id": str(uuid.UUID(bytes=self.id)), "who": "client"})

    def connection_made(self, transport) -> None:
        self.transport = transport
        if self.session.flows.get(self.id) is not self:
            transport.close()
            return
        for data in self.early:
            transport.sendto(data)
        self.early.clear()

    def datagram_received(self, data: bytes, addr) -> None:
        self.session.post(bytes((F_UDP_DATA,)) + self.id + data)

    def error_received(self, exc) -> None:
        pass

    def send(self, data: bytes) -> None:
        if self.transport:
            self.transport.sendto(data)
        elif len(self.early) < 64:
            self.early.append(data)

    def close(self) -> None:
        if self.transport:
            self.transport.close()


class HttpExchange:
    def __init__(self, session: "Session", rid: bytes, request: Dict[str, Any]):
        self.session, self.id, self.request = session, rid, request
        self.inbox = Inbox()
        self.window = SendWindow(session.peer_window)
        self.task: Optional[asyncio.Task] = None

    async def _body(self):
        credit = 0
        while True:
            item = await self.inbox.get()
            if item is EOF:
                return
            yield item
            credit += len(item)
            if credit >= RECV_WINDOW // 4:
                await self.session.send_frame(F_WINDOW, self.id, credit.to_bytes(4, "big"))
                credit = 0

    async def _relay(self, resp: aiohttp.ClientResponse) -> None:
        """101 이후의 바이트를 양방향으로 그대로 옮긴다."""
        conn = resp.connection
        protocol, transport = conn.protocol, conn.transport
        feed = RawFeed(protocol)
        protocol.set_parser(feed, feed)

        async def to_app() -> None:
            async for data in self._body():
                transport.write(data)
                await protocol._drain_helper()

        sender = asyncio.create_task(to_app())
        sender.add_done_callback(lambda t: (t.cancelled() or t.exception(), feed.feed_eof()))
        try:
            await self._send_body(feed.read)
        finally:
            sender.cancel()
            transport.close()

    async def _send_body(self, read) -> None:
        while True:
            chunk = await read(await self.window.wait())
            if not chunk:
                break
            self.window.available -= len(chunk)
            await self.session.send_frame(F_HTTP_RES, self.id, chunk)
        await self.session.send_frame(F_HTTP_RES_END, self.id)

    async def run(self) -> None:
        session, rid = self.session, str(uuid.UUID(bytes=self.id))
        try:
            async with session.local_request(self.request, self._body() if self.request.get("body") else None) as resp:
                await session.send_json({"type": "http_head", "id": rid, "status": resp.status, "reason": resp.reason,
                                         "headers": [[k, v] for k, v in resp.headers.items()]})
                if resp.status == 101:
                    await self._relay(resp)
                else:
                    await self._send_body(resp.content.read)
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError, ValueError) as exc:
            reason = describe_error(exc)
            log(f"[WARN] HTTP {self.request.get('method')} {self.request.get('service') or ''} {T('실패', 'failed')}: {reason}")
            session.post_json({"type": "http_error", "id": rid, "reason": reason})
        except (asyncio.CancelledError, RuntimeError):
            pass
        finally:
            session.http.pop(self.id, None)


def describe_error(exc: BaseException) -> str:
    """대시보드에 그대로 보여 줄 짧은 원인."""
    if isinstance(exc, aiohttp.ClientConnectorCertificateError):
        return "certificate_invalid"
    if isinstance(exc, aiohttp.ClientConnectorError):
        cause = exc.os_error
        if isinstance(cause, ConnectionRefusedError):
            return "connection_refused"
        return "dns_failed" if isinstance(cause, socket.gaierror) else f"connect_failed: {cause.strerror or cause}"
    if isinstance(exc, (asyncio.TimeoutError, aiohttp.ServerTimeoutError)):
        return "connect_timeout"
    if isinstance(exc, aiohttp.ServerDisconnectedError):
        return "app_closed_connection"
    return f"{type(exc).__name__}: {exc}"[:150]


class Config:
    """토큰에 들어 있는 접속 정보. 경로는 요청마다 서버가 알려 준다."""

    def __init__(self, token: str, connections: int):
        try:
            data = json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))
            self.ws_url, self.tunnel, self.secret = str(data["u"]), str(data["t"]), str(data["s"])
            if URL(self.ws_url).scheme not in ("ws", "wss"):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            usage(T("토큰이 올바르지 않습니다. 대시보드에서 토큰 전체를 다시 복사하세요.", "That token is not valid. Copy all of it from the dashboard again."))
        self.connections = connections
        self.sessions: Set["Session"] = set()
        self.servers: Dict[str, str] = {}  # 서버가 여러 대일 때 모두의 주소. 한 대뿐이면 비어 있다
        self.stamp = [0, 0]
        self.news: Any = None  # 이벤트 루프 안에서 만든다
        files = raise_file_limit()
        # 한쪽에 접속이 몰려도 다른 쪽은 계속 쓸 수 있게 절반씩 나눈다. 128개는 서버 연결과 로그 몫이다
        self.room = files // 2 if files else sys.maxsize  # TCP와 UDP
        self.web_room = max(64, files // 2 - 128) if files else 0  # 웹 요청과 웹소켓. 0은 제한 없음
        self.connector = str(uuid.uuid4())
        self.private_ip = ""

    def learn(self, data: Dict[str, Any]) -> None:
        """서버가 알려 준 서버 목록. 먼저 만들어진 목록이 늦게 오면 쓰지 않는다."""
        listed, stamp = data.get("servers"), data.get("stamp")
        if not isinstance(listed, list) or not isinstance(stamp, list):
            return
        if stamp < self.stamp and any(s.registered and s.server in self.servers for s in self.sessions):
            return
        secure = URL(self.ws_url).scheme == "wss"  # 토큰을 암호화하지 않은 연결로 보내지 않는다
        found = {str(s["id"]): str(s["url"]) for s in listed[:10] if isinstance(s, dict) and "id" in s and "url" in s}
        if any(URL(url).scheme != "wss" for url in found.values()) and secure:
            return
        self.stamp = stamp
        if found != self.servers:
            self.servers = found
            if found:
                log(T(f"[INFO] 서버 {len(found)}대에 모두 연결합니다", f"[INFO] Connecting to all {len(found)} servers"))
        self.news.set()

    def hello(self, index: int) -> Dict[str, Any]:
        return {"type": "connect", "tunnel": self.tunnel, "secret": self.secret, "connector": self.connector,
                "index": index, "links": self.connections, "window": RECV_WINDOW, "version": APP_VERSION,
                "hostname": platform.node(), "private_ip": self.private_ip,
                "arch": f"{platform.system().lower()}_{platform.machine().lower()}"}


class Pacer:
    """작은 메시지가 큰 전송 뒤에서 기다리지 않게 하는 송신 순서 조절.

    큰 데이터는 연결마다 한 덩어리씩만 내보내고 커널이 다 가져간 뒤 다음 것을 보낸다. 그사이 작은 메시지는 바로 나간다.
    느린 회선에서는 덩어리를 줄여 기다리는 시간을 짧게 한다.
    """
    SMALL = 4096

    def __init__(self, ws: Any):
        self.ws, self.lock, self.size = ws, asyncio.Lock(), CHUNK
        self.transport = getattr(getattr(ws, "_writer", None), "transport", None)
        sock = ws.get_extra_info("socket")
        if sock is not None and hasattr(socket, "TCP_NOTSENT_LOWAT"):
            with contextlib.suppress(OSError):  # 아직 보내지 못한 데이터가 커널에 많이 쌓이지 않게 한다
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NOTSENT_LOWAT, 2 * CHUNK)
        # TLS면 그 아래 소켓 쪽 버퍼도 함께 줄인다. 한도를 0으로 하면 TLS 계층이 빈 버퍼에서도 멈춘다
        self.inner = getattr(getattr(self.transport, "_ssl_protocol", None), "_transport", None)
        for transport in (self.transport, self.inner):
            if transport is not None:
                transport.set_write_buffer_limits(high=1, low=0)

    async def send(self, head: bytes, payload: bytes) -> None:
        if len(payload) <= self.SMALL or self.transport is None:
            await self.ws.send_bytes(head + payload)
            return
        view, at, clock = memoryview(payload), 0, asyncio.get_running_loop().time
        while at < len(view):
            async with self.lock:
                started, part = clock(), view[at:at + self.size]
                await self.ws.send_bytes(b"".join((head, part)))
                while self.pending() and not self.transport.is_closing():
                    await self.drained()
                took = clock() - started
            at += len(part)
            if took > 0.02:
                self.size = max(self.SMALL, self.size // 2)
            elif took < 0.005:
                self.size = min(CHUNK, self.size * 2)

    async def drained(self) -> None:
        helper = getattr(self.transport.get_protocol(), "_drain_helper", None)
        if helper is not None:
            await helper()
        if self.pending():
            await asyncio.sleep(0.001)

    def pending(self) -> int:
        size = self.transport.get_write_buffer_size()
        if self.inner is not None and self.size < CHUNK:  # 빠른 회선에서는 기다리지 않아야 속도가 나온다
            size += self.inner.get_write_buffer_size()
        return size


class Session:
    """서버와의 WebSocket 연결 하나."""

    def __init__(self, config: Config, ws: Any, origins: "Origins", index: int):
        self.config, self.ws, self.origins, self.index = config, ws, origins, index
        self.registered = False
        self.rejected = False
        self.server = ""
        self.peer_window = RECV_WINDOW
        self.streams: Dict[bytes, TcpStream] = {}
        self.flows: Dict[bytes, UdpFlow] = {}
        self.http: Dict[bytes, HttpExchange] = {}
        self.pacer = Pacer(ws)
        self._outbox: asyncio.Queue = asyncio.Queue(maxsize=4096)
        self._sender = spawn(self._send_loop())

    def crowded(self) -> bool:
        return sum(len(s.streams) + len(s.flows) for s in self.config.sessions) >= self.config.room

    # --- 전송 ---
    async def send_json(self, data: Dict[str, Any]) -> None:
        await self.ws.send_str(json.dumps(data, separators=(",", ":")))

    async def send_frame(self, kind: int, sid: bytes, payload: bytes = b"") -> None:
        await self.pacer.send(bytes((kind,)) + sid, payload)

    def post(self, item: Any) -> None:
        with contextlib.suppress(asyncio.QueueFull):
            self._outbox.put_nowait(item)

    def post_json(self, data: Dict[str, Any]) -> None:
        self.post(json.dumps(data, separators=(",", ":")))

    async def _send_loop(self) -> None:
        with contextlib.suppress(ConnectionError, RuntimeError):
            while True:
                item = await self._outbox.get()
                await (self.ws.send_bytes(item) if isinstance(item, bytes) else self.ws.send_str(item))

    # --- 수신 ---
    async def run(self) -> None:
        try:
            self.config.sessions.add(self)
            await self.send_json(self.config.hello(self.index))
            async for msg in self.ws:
                if msg.type == aiohttp.WSMsgType.BINARY:
                    self.on_frame(msg.data)
                elif msg.type == aiohttp.WSMsgType.TEXT:
                    try:
                        data = json.loads(msg.data)
                    except ValueError:
                        continue
                    if isinstance(data, dict):
                        await self.on_message(data)
                if self.rejected:
                    break
        finally:
            self.config.sessions.discard(self)
            self._sender.cancel()
            for item in [*self.streams.values(), *self.http.values()]:
                if item.task:
                    item.task.cancel()
            for flow in list(self.flows.values()):
                flow.close()
            self.flows.clear()

    def on_frame(self, frame: bytes) -> None:
        if len(frame) < 17:
            return
        kind, sid, payload = frame[0], frame[1:17], frame[17:]
        if kind in (F_TCP_DATA, F_TCP_EOF):
            stream = self.streams.get(sid)
            if stream:
                stream.inbox.put(payload if kind == F_TCP_DATA else EOF)
        elif kind == F_UDP_DATA:
            flow = self.flows.get(sid)
            if flow:
                flow.send(payload)
        elif kind == F_WINDOW:
            target = self.streams.get(sid) or self.http.get(sid)
            if target:
                target.window.credit(int.from_bytes(payload[:4], "big"))
        elif kind in (F_HTTP_REQ, F_HTTP_REQ_END):
            exchange = self.http.get(sid)
            if exchange:
                exchange.inbox.put(payload if kind == F_HTTP_REQ else EOF)

    async def on_message(self, data: Dict[str, Any]) -> None:
        kind = data.get("type")
        if kind == "register_result":
            self.on_registered(data)
        elif kind == "servers":
            self.config.learn(data)
        elif kind == "http_open":
            rid = sid_bytes(data.get("id"))
            exchange = self.http[rid] = HttpExchange(self, rid, data.get("request") or {})
            exchange.task = spawn(exchange.run())
        elif kind == "http_cancel":
            exchange = self.http.pop(sid_bytes(data.get("id")), None)
            if exchange and exchange.task:
                exchange.task.cancel()
        elif kind == "tcp_open":
            sid, target = sid_bytes(data.get("stream_id")), self.find_target(data)
            if not target or self.crowded():
                self.post_json({"type": "tcp_close", "stream_id": data.get("stream_id"), "who": "client"})
                return
            stream = self.streams[sid] = TcpStream(self, sid, target)
            stream.task = spawn(stream.run())
        elif kind == "tcp_close":
            stream = self.streams.get(sid_bytes(data.get("stream_id")))
            if stream:
                stream.close_from_server()
        elif kind == "udp_open":
            fid, target = sid_bytes(data.get("flow_id")), self.find_target(data)
            if not target or self.crowded():
                self.post_json({"type": "udp_close", "flow_id": data.get("flow_id"), "who": "client"})
                return
            flow = self.flows[fid] = UdpFlow(self, fid)
            spawn(flow.open(target))
        elif kind == "udp_close":
            flow = self.flows.pop(sid_bytes(data.get("flow_id")), None)
            if flow:
                flow.close()

    @staticmethod
    def find_target(data: Dict[str, Any]) -> Optional[Target]:
        host, _, port = str(data.get("target") or "").rpartition(":")
        return Target(str(data.get("name")), host.strip("[]"), int(port)) if host and port.isdigit() else None

    async def drain(self, seconds: float = DRAIN_SECONDS) -> None:
        """새 통신은 다른 연결로 보내게 하고, 진행 중인 통신이 끝나기를 잠시 기다린다."""
        with contextlib.suppress(ConnectionError, RuntimeError):
            await self.send_json({"type": "drain"})
            deadline = asyncio.get_running_loop().time() + seconds
            while (self.streams or self.http or (self.flows and seconds > DRAIN_SECONDS)) and asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(0.05)

    def on_registered(self, data: Dict[str, Any]) -> None:
        if not data.get("ok"):
            reason = str(data.get("reason") or "register_failed")
            log(T(f"[ERR] 연결 거부: {data.get('message') or reason} ({reason})", f"[ERR] Refused: {REFUSED.get(reason, reason)} ({reason})"))
            notify("refused", self.index, reason)
            self.rejected = True
            return
        self.registered = True
        self.peer_window = int(data.get("window") or RECV_WINDOW)
        self.server = str(data.get("server") or "")
        number = f"{self.index % HOME + 1}/{self.config.connections}"
        log(T(f"[OK] 터널 '{data.get('name')}'에 연결했습니다 (연결 {number}, 등록된 경로 {data.get('routes')}개)",
              f"[OK] Connected to tunnel '{data.get('name')}' (link {number}, routes: {data.get('routes')})"))
        notify("on", self.index, str(data.get("name") or ""))
        self.config.learn(data)
        self.config.news.set()

    # --- HTTP ---
    def local_request(self, req: Dict[str, Any], body: Any):
        service, options = str(req.get("service") or ""), req.get("options") or {}
        client, base = self.origins.client_for(service)
        path = str(req.get("path_qs") or "/")
        url = URL(base.rstrip("/") + (path if path.startswith("/") else "/" + path), encoded=True)
        headers = [(k, v) for k, v in req.get("headers") or [] if k.lower() not in HOP_BY_HOP]
        if body is None:
            headers = [(k, v) for k, v in headers if k.lower() != "content-length" or v == "0"]
        # 방문자가 연 주소를 그대로 알려 준다. 가상 호스트를 쓰는 서버에 필요하다
        headers.append(("Host", str(options.get("host_header") or req.get("host") or url.host)))
        extra: Dict[str, Any] = {}
        if req.get("upgrade"):
            headers += [("Connection", "Upgrade"), ("Upgrade", "websocket")]
            extra["read_until_eof"] = False
        if options.get("no_tls_verify"):
            extra["ssl"] = self.origins.insecure
        if options.get("server_name"):
            extra["server_hostname"] = str(options["server_name"])
        if options.get("connect_timeout"):
            extra["timeout"] = aiohttp.ClientTimeout(total=None, sock_connect=int(options["connect_timeout"]))
        return client.request(
            str(req.get("method") or "GET"), url, headers=headers, data=body, allow_redirects=False,
            skip_auto_headers=("User-Agent", "Accept", "Accept-Encoding", "Content-Type"), **extra)

class Origins:
    """로컬 웹 서비스로 가는 HTTP 연결. 모든 터널 연결이 함께 쓴다."""

    def __init__(self, room: int) -> None:
        self.default = self._session(aiohttp.TCPConnector(limit=room, keepalive_timeout=30))
        self.sockets: Dict[str, aiohttp.ClientSession] = {}
        self.insecure = ssl.create_default_context()
        self.insecure.check_hostname = False
        self.insecure.verify_mode = ssl.CERT_NONE

    @staticmethod
    def _session(connector: aiohttp.BaseConnector) -> aiohttp.ClientSession:
        # 방문자끼리 쿠키가 섞이지 않도록 저장하지 않고, 압축된 응답은 그대로 전달한다
        return aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar(), auto_decompress=False, connector=connector,
                                     timeout=aiohttp.ClientTimeout(total=None, sock_connect=CONNECT_TIMEOUT))

    def client_for(self, service: str) -> Tuple[aiohttp.ClientSession, str]:
        for prefix, base in (("unix+tls:", "https://localhost"), ("unix:", "http://localhost")):
            if service.startswith(prefix):
                path = service[len(prefix):]
                if path not in self.sockets:
                    self.sockets[path] = self._session(aiohttp.UnixConnector(path=path, limit=0))
                return self.sockets[path], base
        return self.default, service

    async def close(self) -> None:
        for session in (self.default, *self.sockets.values()):
            await session.close()


async def open_link(config: Config, remote: aiohttp.ClientSession, url: str) -> Any:
    # 서버가 여러 대면 죽은 서버를 빨리 알아채야 한다
    ws = await remote.ws_connect(url, heartbeat=10 if config.servers else 20, max_msg_size=WS_MAX_MSG)
    if not config.private_ip:
        name = ws.get_extra_info("sockname")
        config.private_ip = str(name[0]) if name else ""
    return ws


class Group:
    """서버 하나와 맺는 연결들."""

    def __init__(self, url: str, name: str):
        self.url, self.name = url, name
        self.stop = asyncio.Event()
        self.linger = DRAIN_SECONDS  # 그만둘 때 진행 중인 통신을 기다려 주는 시간
        self.task: Any = None


async def maintain(config: Config, index: int, origins: Origins, remote: aiohttp.ClientSession, group: Group) -> None:
    """연결 하나를 그만두라고 할 때까지 유지한다. 끊기면 간격을 늘려 가며 다시 연결한다."""
    stopping = asyncio.ensure_future(group.stop.wait())

    async def pause(seconds: float) -> None:
        await asyncio.wait({stopping}, timeout=seconds)

    backoff = 1.0
    await pause(index % HOME * 0.1)  # 여러 연결이 한꺼번에 몰리지 않게 한다
    while not stopping.done():
        session, error = None, None
        try:
            ws = await open_link(config, remote, group.url)
            try:
                session = Session(config, ws, origins, index)
                running = asyncio.create_task(session.run())
                await asyncio.wait({running, stopping}, return_when=asyncio.FIRST_COMPLETED)
                if not running.done():
                    if session.registered:
                        await session.drain(group.linger)
                    running.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await running
            finally:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(ws.close(), 3)
        except (aiohttp.ClientError, OSError, asyncio.TimeoutError, RuntimeError) as exc:
            error = exc
        config.news.set()
        if stopping.done():
            break
        if session and session.registered:
            backoff = 1.0
        elif session and session.rejected:
            backoff = MAX_BACKOFF  # 토큰이 틀렸다. 자주 시도해도 달라지지 않는다
        delay = backoff * random.uniform(0.8, 1.2)
        why = f"{T('연결 실패', 'Could not connect')}: {error or type(error).__name__}" if error else T("연결이 끊어졌습니다", "Disconnected")
        log(f"[WARN] {why} " + T(f"({group.name}연결 {index % HOME + 1}) - {delay:.0f}초 후 재시도합니다.",
                                 f"({group.name}link {index % HOME + 1}) - retrying in {delay:.0f}s"))
        notify("off", index, why)
        await pause(delay)
        backoff = min(backoff * 2, MAX_BACKOFF)
    stopping.cancel()


HOME = 100  # 토큰에 적힌 주소로 맺은 연결은 번호를 0부터, 서버마다의 주소로 맺은 연결은 100부터 쓴다


async def run_client(config: Config, stop: Optional[asyncio.Event] = None) -> None:
    """종료 신호를 받거나 stop이 켜질 때까지 연결을 유지한다.

    처음에는 토큰에 적힌 주소로 연결한다. 서버가 여러 대라고 하면 모든 서버에 따로 연결하고 처음 연결은 정리한다.
    어느 서버에도 연결할 수 없게 되면 토큰에 적힌 주소로 다시 시도한다.
    """
    stop, config.news = stop or asyncio.Event(), asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    stopping = asyncio.create_task(stop.wait())
    origins = Origins(config.web_room)
    groups: Dict[str, Group] = {}
    leaving: Set["asyncio.Task[Any]"] = set()
    reported, alone_since = 0.0, loop.time()

    def start(key: str, url: str, remote: aiohttp.ClientSession) -> None:
        group = groups[key] = Group(url, (URL(url).host or "") + " " if key else "")
        base = HOME if key else 0
        group.task = asyncio.ensure_future(asyncio.gather(*(
            maintain(config, base + i, origins, remote, group) for i in range(config.connections))))

    def leave(key: str, linger: float) -> None:
        group = groups.pop(key)
        group.linger = linger
        group.stop.set()
        leaving.add(group.task)
        group.task.add_done_callback(leaving.discard)

    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=None, sock_connect=30)) as remote:
            while not stopping.done():
                config.news.clear()
                up = {s.server for s in config.sessions if s.registered}
                direct = any(s.registered and s.index >= HOME for s in config.sessions)
                if direct or not config.servers:
                    alone_since = loop.time()
                for key, url in config.servers.items():
                    if key in groups and groups[key].url != url:
                        leave(key, DRAIN_SECONDS)
                    if key not in groups:
                        start(key, url, remote)
                if "" not in groups and (not config.servers or loop.time() - alone_since > 15):
                    start("", config.ws_url, remote)
                home = any(s.registered and s.index < HOME for s in config.sessions)
                if config.servers and direct and "" in groups:
                    leave("", 600)
                for key in [k for k in groups if k and k not in config.servers]:
                    if home or direct and config.servers:
                        leave(key, DRAIN_SECONDS)
                if config.servers and loop.time() - reported > 9:  # 어느 서버가 죽었는지 서버들이 판단할 때 쓴다
                    reported = loop.time()
                    for session in [s for s in config.sessions if s.registered]:
                        session.post_json({"type": "servers_up", "up": {key: key in up for key in config.servers}})
                news = asyncio.ensure_future(config.news.wait())
                await asyncio.wait({stopping, news}, timeout=3 if config.servers else 30, return_when=asyncio.FIRST_COMPLETED)
                news.cancel()
            for key in list(groups):
                leave(key, DRAIN_SECONDS)
            if leaving:
                await asyncio.wait(leaving, timeout=DRAIN_SECONDS + 5)
                for task in list(leaving):
                    task.cancel()
                await asyncio.gather(*leaving, return_exceptions=True)
    finally:
        await origins.close()


def usage(message: str = "") -> None:
    if message:
        print(f"[ERR] {message}", file=sys.stderr)
    print("Usage: client.py run --token TOKEN [--connections N]", file=sys.stderr)
    sys.exit(2)


def parse_run(argv: List[str]) -> Config:
    values = {"--token": "-", "--connections": os.getenv("CONNECTIONS") or "4"}
    while argv:
        option, _, value = argv.pop(0).partition("=")
        if option not in values or not (value or argv):
            usage(f"{T('알 수 없거나 값이 빠진 옵션입니다', 'Unknown option or missing value')}: {option}")
        values[option] = value or argv.pop(0)
    token = values["--token"].strip()
    if token == "-":
        token = os.environ.get("TUNNEL_TOKEN", "").strip()
    if not token:
        usage(T("토큰이 없습니다. --token 또는 환경 변수 TUNNEL_TOKEN으로 지정하세요.", "No token. Set it with --token or the TUNNEL_TOKEN environment variable."))
    if not values["--connections"].isdigit() or not 1 <= int(values["--connections"]) <= 8:
        usage(T("--connections는 1에서 8 사이여야 합니다.", "--connections must be between 1 and 8."))
    return Config(token, int(values["--connections"]))


def parse_service(argv: List[str]) -> Config:
    values = {"--env-file": "", "--log-file": ""}
    while len(argv) >= 2 and argv[0] in values:
        values[argv[0]] = argv[1]
        argv = argv[2:]
    if argv:
        usage(f"{T('알 수 없거나 값이 빠진 옵션입니다', 'Unknown option or missing value')}: {argv[0]}")
    if values["--log-file"]:
        sys.stdout = sys.stderr = open(values["--log-file"], "a", encoding="utf-8", buffering=1)
    if values["--env-file"]:
        with open(values["--env-file"], encoding="utf-8") as f:
            for line in f:
                key, _, value = line.strip().partition("=")
                if key.isidentifier():
                    if len(value) > 1 and value[0] == value[-1] == '"':
                        value = re.sub(r'\\(["\\$`])', r"\1", value[1:-1])
                    os.environ[key] = value
    return parse_run([])


# ===== 비공개 네트워크 접속 =====
ACCESS_FILE = os.path.join(os.path.expanduser("~"), ".config", "tunneler", "access.json")
ACCESS_ERRORS = {
    "login_required": ("로그인이 필요합니다. 먼저 실행하세요: tunneler-client access login 서버주소", "Sign in first: tunneler-client access login SERVER"),
    "not_allowed": ("등록되지 않았거나 권한이 없는 주소입니다.", "That address is not registered, or you may not use it."),
    "too_many_attempts": ("인증에 여러 번 실패했습니다. 잠시 뒤 다시 시도하세요.", "Too many failed sign-ins. Try again later."),
    "invalid_credentials": ("아이디 또는 비밀번호가 맞지 않습니다.", "Wrong user name or password."),
    "tunnel_offline": ("그 네트워크의 클라이언트가 지금 연결되어 있지 않습니다.", "The client on that network is not connected right now."),
    "quota_exceeded": ("대역폭 한도를 넘었습니다.", "The bandwidth limit was exceeded."),
    "bad_target": ("주소는 호스트:포트 형식이어야 합니다.", "The address must look like host:port."),
}


class AccessRefused(Exception):
    pass


def access_error(reason: str, status: int) -> str:
    return T(*ACCESS_ERRORS.get(reason, (f"서버가 {status}로 응답했습니다", f"The server answered {status}")))


class PrivateAccess:
    """이 컴퓨터에서 비공개 경로로 들어간다. TCP 연결마다 WebSocket 하나를 쓴다."""

    def __init__(self, server: str):
        url = URL(server if "://" in server else "https://" + server)
        if url.scheme not in ("http", "https") or not url.host:
            usage(f"{T('서버 주소가 잘못되었습니다', 'That server address is not valid')}: {server!r}")
        self.origin = url.origin()
        self.http: Any = None

    def saved(self) -> Dict[str, str]:
        with contextlib.suppress(OSError, ValueError):
            with open(ACCESS_FILE, encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        return {}

    def headers(self) -> Dict[str, str]:
        token, secret = (os.environ.get(f"TUNNELER_ACCESS_{k}", "").strip() for k in ("ID", "SECRET"))
        if token and secret:
            return {"X-Tunneler-Client-Id": token, "X-Tunneler-Client-Secret": secret}
        session = self.saved().get(str(self.origin))
        if not session:
            raise AccessRefused(ACCESS_ERRORS["login_required"])
        return {"Authorization": "Bearer " + session}

    async def login(self) -> None:
        name = input(T("아이디: ", "User name: ")).strip()
        password = getpass.getpass(T("비밀번호: ", "Password: "))
        async with self.http.post(self.origin / "access/cli-login", json={"username": name, "password": password}) as r:
            data = await r.json()
        if not data.get("ok"):
            raise AccessRefused(ACCESS_ERRORS.get(data.get("reason"), str(data.get("reason"))))
        saved = {**self.saved(), str(self.origin): data["session"]}
        os.makedirs(os.path.dirname(ACCESS_FILE), mode=0o700, exist_ok=True)
        fd = os.open(ACCESS_FILE + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(saved, f)
        os.replace(ACCESS_FILE + ".tmp", ACCESS_FILE)
        log(T("[OK] 로그인했습니다", "[OK] Signed in"))

    async def check(self, target: str) -> None:
        """포트를 열기 전에 권한을 확인해 바로 알려 준다."""
        async with self.http.get(self.origin / "access/private", params={"to": target}, headers=self.headers()) as r:
            await self.explain(r)

    @staticmethod
    async def explain(response: aiohttp.ClientResponse) -> None:
        if response.status != 200:
            reason = ""
            with contextlib.suppress(Exception):
                reason = (await response.json()).get("reason")
            raise AccessRefused(access_error(reason, response.status))

    async def dial(self, target: str) -> aiohttp.ClientWebSocketResponse:
        try:
            return await self.http.ws_connect(self.origin.with_path("/access/private").with_query(to=target),
                                              headers=self.headers(), heartbeat=20, max_msg_size=WS_MAX_MSG)
        except aiohttp.WSServerHandshakeError as exc:
            reason = {401: "login_required", 403: "not_allowed", 429: "too_many_attempts", 503: "tunnel_offline"}.get(exc.status)
            raise AccessRefused(access_error(reason or "", exc.status)) from None

    @staticmethod
    async def relay(ws: aiohttp.ClientWebSocketResponse, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        async def up() -> None:
            while True:
                data = await reader.read(CHUNK)
                if not data:
                    await ws.send_str("eof")
                    return
                await ws.send_bytes(data)
        sending = asyncio.create_task(up())
        try:
            async for msg in ws:
                if msg.type == aiohttp.WSMsgType.BINARY:
                    writer.write(msg.data)
                    await writer.drain()
                elif msg.type == aiohttp.WSMsgType.TEXT and writer.can_write_eof():
                    writer.write_eof()
        finally:
            sending.cancel()
            await asyncio.gather(sending, return_exceptions=True)
            await ws.close()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, target: str = "") -> None:
        socks = not target
        try:
            if socks:
                target = await self.socks_target(reader, writer)
            ws = await self.dial(target)
            if socks:
                writer.write(b"\x05\x00\x00\x01" + bytes(6))
            await self.relay(ws, reader, writer)
        except AccessRefused as exc:
            log(f"[WARN] {target}: {exc}")
            if socks:
                writer.write(b"\x05\x02\x00\x01" + bytes(6))
        except (OSError, aiohttp.ClientError, asyncio.IncompleteReadError, asyncio.TimeoutError, ValueError) as exc:
            log(f"[WARN] {target or T('연결', 'Connection')}: {exc or type(exc).__name__}")
        finally:
            with contextlib.suppress(OSError):
                await writer.drain()
            writer.close()

    @staticmethod
    async def socks_target(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> str:
        """SOCKS5 CONNECT 요청을 읽어 호스트:포트를 돌려준다."""
        async def read(size: int) -> bytes:
            return await asyncio.wait_for(reader.readexactly(size), 15)
        version, methods = await read(2)
        if version != 5 or 0 not in await read(methods):
            raise ValueError(T("SOCKS5(인증 없음)만 지원합니다", "Only SOCKS5 without authentication is supported"))
        writer.write(b"\x05\x00")
        _, command, _, kind = await read(4)
        if command != 1:
            writer.write(b"\x05\x07\x00\x01" + bytes(6))
            raise ValueError(T("TCP 연결만 지원합니다", "Only TCP connections are supported"))
        if kind == 1:
            host = socket.inet_ntop(socket.AF_INET, await read(4))
        elif kind == 4:
            host = f"[{socket.inet_ntop(socket.AF_INET6, await read(16))}]"
        else:
            host = (await read((await read(1))[0])).decode("idna")
        return f"{host}:{int.from_bytes(await read(2), 'big')}"


async def run_access(action: str, server: str, target: str, listen: Tuple[str, int]) -> int:
    access = PrivateAccess(server)
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=None, sock_connect=30)) as access.http:
        try:
            if action == "login":
                await access.login()
                return 0
            if target:
                await access.check(target)
            else:
                access.headers()
            opened = await asyncio.start_server(lambda r, w: access.handle(r, w, target), *listen)
        except (AccessRefused, aiohttp.ClientError, OSError) as exc:
            log(f"[ERR] {exc}")
            return 1
        where = "%s:%d" % opened.sockets[0].getsockname()[:2]
        log(f"[OK] {where} -> {target}" if target else f"[OK] SOCKS5 {T('프록시', 'proxy')}: {where}")
        async with opened:
            await opened.serve_forever()
    return 0


def main_access(argv: List[str]) -> int:
    help_text = ("Usage: client.py access login SERVER\n"
                 "       client.py access tcp SERVER HOST:PORT [--listen 127.0.0.1:PORT]\n"
                 "       client.py access socks SERVER [--listen 127.0.0.1:1080]\n"
                 + T("환경 변수 TUNNELER_ACCESS_ID, TUNNELER_ACCESS_SECRET이 있으면 로그인 대신 서비스 토큰을 씁니다.",
                     "With TUNNELER_ACCESS_ID and TUNNELER_ACCESS_SECRET set, the service token is used instead of signing in."))
    words, listen = [], ""
    while argv:
        word = argv.pop(0)
        if word == "--listen" and argv:
            listen = argv.pop(0)
        else:
            words.append(word)
    action = words[0] if words else ""
    if len(words) != {"login": 2, "tcp": 3, "socks": 2}.get(action, 0) or any(w.startswith("-") for w in words):
        print(help_text, file=sys.stderr)
        return 2
    target = words[2] if action == "tcp" else ""
    host, _, port = (listen or ("127.0.0.1:1080" if action == "socks" else "127.0.0.1:0")).rpartition(":")
    if not port.isdigit():
        print(help_text, file=sys.stderr)
        return 2
    try:
        return asyncio.run(run_access(action, words[1], target, (host.strip("[]") or "127.0.0.1", int(port))))
    except KeyboardInterrupt:
        return 0


def parse_args(argv: List[str]) -> Config:
    command, rest = (argv[0], argv[1:]) if argv else ("", [])
    if command in ("-v", "--version"):
        print(f"{APP_NAME} {APP_VERSION}")
        sys.exit(0)
    if command == "run":
        return parse_run(rest)
    if command == "service":
        return parse_service(rest)
    usage(f"{T('알 수 없는 명령입니다', 'Unknown command')}: {command}" if command else "")


def main() -> None:
    if sys.argv[1:2] == ["access"]:
        sys.exit(main_access(sys.argv[2:]))
    config = parse_args(sys.argv[1:])
    with contextlib.suppress(ImportError):
        import uvloop  # 설치되어 있으면 사용한다
        uvloop.install()
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run_client(config))
    log(T("[EXIT] 종료했습니다", "[EXIT] Stopped"))


if __name__ == "__main__":
    main()

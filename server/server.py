#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tunneler Server

- 제어/데이터 채널: /_ws (WebSocket)
- 데이터는 바이너리 프레임, HTTP는 스트리밍, 스트림별 흐름 제어

바이너리 프레임 = 종류(1바이트) + 스트림 ID(16바이트) + 내용
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime
import functools
import hashlib
import hmac
import html
import io
import ipaddress
import json
import logging
import os
import re
import resource
import secrets
import signal
import socket
import sys
import tarfile
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from logging.handlers import TimedRotatingFileHandler
from typing import Any, Deque, Dict, Iterable, Iterator, List, Optional, Set, Tuple
from urllib.parse import quote, urlsplit
from weakref import WeakValueDictionary

from aiohttp import WSCloseCode, WSMsgType, web

import access
from access import AccessControl, AccessError, network_of
from history import History
from routes import host_matches, RouteError, RouteTable, clean_route
from cloudflare import Cloudflare, CloudflareError
from geo import CODES as COUNTRY_CODES, GeoDB, GeoError
from turn import TurnError, TurnService
from twofactor import TwoFactor
from update import UpdateCheck

APP_NAME = "tunneler-server"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(BASE_DIR, "web")


def env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.getenv(name, "") or default)
    except ValueError:
        value = default
    return max(low, min(high, value))


def app_version(default: str = "dev") -> str:
    for path in (os.getenv("TUNNELER_VERSION_FILE", "").strip(), os.path.join(BASE_DIR, "VERSION")):
        if not path:
            continue
        with contextlib.suppress(OSError):
            with open(path, "r", encoding="utf-8") as f:
                value = f.read().strip()
            if value:
                return value
    return default


APP_VERSION = app_version()

# ===== 설정 =====
DATA_DIR = os.getenv("DATA_DIR", "/opt/tunneler")
LOG_DIR = os.getenv("LOG_DIR", "/var/log/tunneler")
STATE_FILE = os.getenv("ADMIN_STATE_FILE", os.path.join(DATA_DIR, "admin_state.json"))
USAGE_FILE = os.getenv("USAGE_FILE", os.path.join(DATA_DIR, "usage.json"))
HISTORY_FILE = os.getenv("HISTORY_FILE", os.path.join(DATA_DIR, "history.db"))

ADMIN_USER = os.getenv("ADMIN_USERNAME", "")
ADMIN_PASS = os.getenv("ADMIN_PASSWORD", "")
ADMIN_SESSION_COOKIE = "tunneler_admin_session"
ADMIN_WS_PROTOCOL = "tunneler-admin"
ADMIN_SESSION_TTL = env_int("ADMIN_SESSION_TTL_SECONDS", 43200, 300, 30 * 86400)

BASE_DOMAIN = os.getenv("BASE_DOMAIN", "").strip().strip(".").lower()
PUBLIC_URL = os.getenv("PUBLIC_URL", "").strip().rstrip("/")  # 비워 두면 대시보드를 연 주소를 쓴다
if PUBLIC_URL and not re.fullmatch(r"https?://[A-Za-z0-9.\[\]:_-]+", PUBLIC_URL):
    raise SystemExit(f"PUBLIC_URL 형식이 잘못되었습니다 (예: https://example.com): {PUBLIC_URL!r}")

REQUEST_TIMEOUT = env_int("REQUEST_TIMEOUT", 60, 1, 3600)
WS_MAX_MSG = env_int("WS_MAX_MSG_MB", 16, 4, 256) * 1024 * 1024
HISTORY_DAYS = env_int("HISTORY_RETENTION_DAYS", 90, 1, 3650)
MAX_REQUESTS_PER_IP = env_int("MAX_REQUESTS_PER_IP", 256, 16, 100000)
SCAN_THRESHOLD = env_int("BOT_SCAN_THRESHOLD", 20, 5, 10000)
PORT_SCAN_THRESHOLD = env_int("BOT_PORT_SCAN_THRESHOLD", 10, 3, 10000)
BOT_BLOCK_SECONDS = env_int("BOT_BLOCK_SECONDS", 3600, 60, 30 * 86400)
REGISTRATION_ALERT_LIMIT = env_int("REGISTRATION_ALERT_LIMIT", 40, 10, 1000)
REGISTRATION_ALERT_DEDUPE_SECONDS = env_int("REGISTRATION_ALERT_DEDUPE_SECONDS", 90, 15, 86400)


def parse_port_range(raw: str) -> Tuple[int, int]:
    match = re.fullmatch(r"\s*(\d+)\s*-\s*(\d+)\s*", raw or "")
    if not match:
        raise SystemExit(f"포트 범위 형식이 잘못되었습니다 (예: 20000-20100): {raw!r}")
    start, end = int(match.group(1)), int(match.group(2))
    if not 1 <= start <= end <= 65535:
        raise SystemExit(f"포트 범위 값이 잘못되었습니다: {raw!r}")
    return start, end


TCP_START, TCP_END = parse_port_range(os.getenv("TCP_PORT_RANGE", "20000-20100"))
UDP_START, UDP_END = parse_port_range(os.getenv("UDP_PORT_RANGE", "21000-21100"))

# 경로로 등록할 수 없고, 와일드카드 경로에도 걸리지 않는 주소
DASHBOARD_HOSTS = {h for h in (BASE_DOMAIN, (urlsplit(PUBLIC_URL).hostname or "").rstrip(".")) if h}

# ===== 터널 프로토콜 =====
F_TCP_DATA, F_TCP_EOF, F_UDP_DATA, F_WINDOW = 1, 2, 3, 4
F_HTTP_REQ, F_HTTP_REQ_END, F_HTTP_RES, F_HTTP_RES_END = 5, 6, 7, 8
CHUNK = 64 * 1024
RECV_WINDOW = 2 * 1024 * 1024
HALF_CLOSE_IDLE = 300.0
UDP_IDLE = 60.0

# Cloudflare 공개 대역: https://www.cloudflare.com/ips/
CLOUDFLARE_RANGES = tuple((
    "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 "
    "190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 "
    "104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 "
    "2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32"
).split())

HOP_BY_HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection",
    "te", "trailer", "trailers", "transfer-encoding", "upgrade",
}
FORWARDING_HEADERS = {
    "x-forwarded-for", "x-real-ip", "x-forwarded-proto", "x-forwarded-host", "forwarded",
}

DEFAULT_BOT_RULES = [
    "bot", "crawl", "spider", "slurp", "archiver", "facebookexternalhit", "preview", "headless",
    "phantom", "selenium", "scrapy", "python-requests", "wget",
]

# ===== 로깅 =====
os.makedirs(LOG_DIR, exist_ok=True)
_fmt = logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")
_file_handler = TimedRotatingFileHandler(
    os.path.join(LOG_DIR, "server.log"), when="midnight", interval=1, backupCount=30, encoding="utf-8")
_stream_handler = logging.StreamHandler()
for _handler in (_file_handler, _stream_handler):
    _handler.setFormatter(_fmt)
logging.getLogger().setLevel(os.getenv("LOG_LEVEL", "INFO").upper())
logging.getLogger().handlers = [_file_handler, _stream_handler]
logging.getLogger("aiohttp.access").setLevel(logging.WARNING)
logger = logging.getLogger("tunnel-server")

LOG_RING: Deque[str] = deque(maxlen=500)


def now_iso() -> str:
    return datetime.datetime.now().astimezone().replace(microsecond=0).isoformat()


CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def ring_log(line: str) -> None:
    line = CONTROL_CHARS.sub(lambda m: f"\\x{ord(m[0]):02x}", line)  # 방문자가 보낸 값으로 가짜 줄을 만들지 못하게 한다
    line = f"{datetime.datetime.now():%H:%M:%S} {line}"
    LOG_RING.append(line)
    logger.info(line[9:])
    broadcast({"kind": "log", "line": line})


_background: Set[asyncio.Task] = set()


def spawn(coro) -> asyncio.Task:
    """참조를 보관해 실행 중인 태스크가 수거되지 않게 한다."""
    task = asyncio.get_running_loop().create_task(coro)
    _background.add(task)
    task.add_done_callback(_background.discard)
    return task


# ===== 파일 저장 =====
def atomic_write(path: str, payload: bytes, backup: bool = False) -> None:
    """임시 파일에 쓴 뒤 교체한다. 중간에 중단되어도 기존 파일이 깨지지 않는다."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        if backup and os.path.exists(path):
            with contextlib.suppress(OSError):
                os.replace(path, path + ".bak")
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def dump_json(data: Any) -> bytes:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class JsonStore:
    """기록성 데이터 저장소. 직렬화가 오래 걸릴수록 저장 간격을 늘린다."""

    def __init__(self, path: str, interval: float):
        self.path = path
        self.interval = interval
        self.dirty = False
        self.saved_at = time.monotonic()
        self.cost = 0.0
        self.busy = False
        self.data: Dict[str, Any] = {}
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    self.data = loaded
            except (OSError, ValueError) as exc:
                keep = f"{path}.corrupt-{int(time.time())}"
                with contextlib.suppress(OSError):
                    os.replace(path, keep)
                logger.error("기록 파일이 손상되어 새로 시작합니다: %s (보관: %s, %s)", path, keep, exc)

    async def maybe_save(self) -> None:
        if not self.dirty or self.busy:
            return
        if time.monotonic() - self.saved_at < max(self.interval, self.cost * 50):
            return
        self.busy = True
        started = time.monotonic()
        payload = dump_json(self.data)
        self.cost = time.monotonic() - started
        self.dirty = False
        try:
            await asyncio.get_running_loop().run_in_executor(None, atomic_write, self.path, payload)
        except OSError as exc:
            self.dirty = True
            logger.warning("저장 실패 %s: %s", self.path, exc)
        finally:
            self.saved_at = time.monotonic()
            self.busy = False

    def save_now(self) -> None:
        if self.dirty:
            try:
                atomic_write(self.path, dump_json(self.data))
                self.dirty = False
            except OSError as exc:
                logger.warning("저장 실패 %s: %s", self.path, exc)


# ===== 관리 상태 =====
STATE_DEFAULTS: Dict[str, Any] = {
    "admin_ip_allow": [], "access_schedules": [], "per_tunnel_schedules": {}, "per_tunnel_ip_deny": {},
    "registration_alerts": [], "tunnel_ip_deny": [], "per_tunnel_limits": {}, "managed_tunnels": {},
    "turn": {}, "access": {}, "country_rule": {}, "per_tunnel_countries": {},
    "deny_notes": {}, "login_blocks": {}, "two_factor": {},
}


def load_state() -> Dict[str, Any]:
    """정책 파일을 읽는다. 손상되면 제한이 풀린 채로 뜨지 않도록 백업을 쓰거나 시작을 중단한다."""
    state = None
    for path in (STATE_FILE, STATE_FILE + ".bak"):
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if not isinstance(loaded, dict):
                raise ValueError("JSON object가 아닙니다")
            state = loaded
            if path != STATE_FILE:
                logger.error("정책 파일이 손상되어 백업(%s)으로 복구했습니다.", path)
            break
        except (OSError, ValueError) as exc:
            logger.error("정책 파일을 읽을 수 없습니다: %s (%s)", path, exc)
    else:
        if os.path.exists(STATE_FILE):
            raise SystemExit(
                f"정책 파일이 손상되어 시작을 중단합니다: {STATE_FILE}\n"
                "IP 제한과 터널 설정이 사라지는 것을 막기 위한 조치입니다. 파일을 고치거나, "
                "초기화해도 된다면 삭제한 뒤 다시 시작하세요.")
    state = state or {}
    for key, default in STATE_DEFAULTS.items():
        if not isinstance(state.get(key), type(default)):
            state[key] = json.loads(json.dumps(default))
    return state


STATE = load_state()
_state_dirty = False


def save_state(now: bool = True) -> None:
    """정책 변경은 즉시, 사용 기록 같은 부수 정보는 다음 저장 주기에 기록한다."""
    global _state_dirty
    _state_dirty = True
    if now:
        atomic_write(STATE_FILE, dump_json(STATE), backup=True)
        _state_dirty = False


# ===== 기록 =====
USAGE = JsonStore(USAGE_FILE, 10.0)
STORES = (USAGE,)
HISTORY = History(HISTORY_FILE, HISTORY_DAYS, logger.warning, lambda ip: country_of(ip))
HISTORY.import_json(*(os.path.join(DATA_DIR, name) for name in
                      ("ip_history_times.json", "ip_sessions.json", "ip_history.json")))


def _date_keys(now: Optional[datetime.datetime] = None) -> Tuple[str, str, str]:
    now = now or datetime.datetime.now()
    return now.strftime("%Y-%m-%d"), now.strftime("%G-W%V"), now.strftime("%Y-%m")


def add_usage(sub: str, tx: int, rx: int) -> None:
    usage = USAGE.data.setdefault(sub, {})
    for period, key in zip(("daily", "weekly", "monthly"), _date_keys()):
        item = usage.setdefault(period, {}).setdefault(key, {"tx": 0, "rx": 0})
        item["tx"] += tx
        item["rx"] += rx
    USAGE.dirty = True


def usage_slice(sub: str, period: str, limit: int) -> List[Dict[str, Any]]:
    bucket = USAGE.data.get(sub, {}).get(period, {})
    keys = sorted(bucket)[-limit:] if limit > 0 else sorted(bucket)
    return [{"key": k, "tx": bucket[k]["tx"], "rx": bucket[k]["rx"],
             "total": bucket[k]["tx"] + bucket[k]["rx"]} for k in keys]


def current_usage(sub: str) -> Dict[str, int]:
    usage = USAGE.data.get(sub, {})
    result = {}
    for period, key in zip(("daily", "weekly", "monthly"), _date_keys()):
        item = usage.get(period, {}).get(key) or {"tx": 0, "rx": 0}
        result[period] = item["tx"] + item["rx"]
    return result


def prune_usage() -> None:
    for usage in USAGE.data.values():
        for period, keep in (("daily", 400), ("weekly", 120)):
            bucket = usage.get(period) or {}
            for key in sorted(bucket)[:-keep]:
                del bucket[key]


# ===== IP 규칙 =====
def normalize_ip(value: str) -> Optional[str]:
    raw = (value or "").strip().strip("\"'")
    if raw.startswith("[") and "]" in raw:
        raw = raw[1:raw.index("]")]
    elif raw.count(":") == 1:
        raw = raw.rsplit(":", 1)[0]
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip)


@functools.lru_cache(maxsize=256)
def compile_rules(rules: Tuple[str, ...]) -> Tuple[frozenset, tuple]:
    exact, networks = set(), []
    for rule in rules:
        with contextlib.suppress(ValueError):
            if "/" in rule:
                networks.append(ipaddress.ip_network(rule, strict=False))
            else:
                exact.add(str(ipaddress.ip_address(rule)))
    return frozenset(exact), tuple(networks)


@functools.lru_cache(maxsize=8192)
def _ip_matches(ip: str, rules: Tuple[str, ...]) -> bool:
    exact, networks = compile_rules(rules)
    if ip in exact:
        return True
    try:
        obj = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(obj.version == net.version and obj in net for net in networks)


def ip_matches(ip: str, rules: Iterable[str]) -> bool:
    rules = tuple(rules)
    return bool(rules) and _ip_matches(ip, rules)


def split_rules(values: Any) -> Tuple[List[str], List[str]]:
    """입력한 규칙을 (정상, 오류)로 나눈다."""
    good, bad = [], []
    for raw in values if isinstance(values, list) else []:
        text = str(raw).strip()
        if not text:
            continue
        try:
            if "/" in text:
                good.append(str(ipaddress.ip_network(text, strict=False)))
            else:
                good.append(str(ipaddress.ip_address(text)))
        except ValueError:
            bad.append(text)
    return sorted(set(good)), bad


def _trusted_proxies() -> Tuple[str, ...]:
    out: List[str] = []
    for item in re.split(r"[,\s]+", os.getenv("TRUSTED_PROXIES", "loopback")):
        name = item.strip().lower()
        if name == "loopback":
            out += ["127.0.0.0/8", "::1/128"]
        elif name == "cloudflare":
            out += CLOUDFLARE_RANGES
        elif name and name != "none":
            good, bad = split_rules([item])
            if bad:
                raise SystemExit(f"TRUSTED_PROXIES 값이 잘못되었습니다: {item}")
            out += good
    return tuple(out)


TRUSTED_PROXIES = _trusted_proxies()
# 누구나 Cloudflare Workers로 Cloudflare 주소에서 요청을 보낼 수 있다. 따로 정하지 않았으면 DNS가 Cloudflare를
# 가리키는(프록시를 켠) 호스트명으로 온 요청에서만 Cloudflare가 알려 준 IP를 믿는다
CLOUDFLARE_AUTO = os.getenv("TRUSTED_PROXIES") is None
PROXIED_HOSTS: Dict[str, bool] = {}
_proxied_due: Dict[str, float] = {}
_proxied_busy = False


def behind_cloudflare(host: str) -> bool:
    found = PROXIED_HOSTS.get(host)
    while found is None and "." in host:
        host = host.partition(".")[2]
        found = PROXIED_HOSTS.get("*." + host)
    return bool(found)


async def check_proxied() -> None:
    """대시보드와 등록된 호스트명의 DNS가 Cloudflare를 가리키는지 본다."""
    global _proxied_busy
    if not CLOUDFLARE_AUTO or _proxied_busy:
        return
    _proxied_busy = True
    try:
        names, now = DASHBOARD_HOSTS | public_hosts(), time.monotonic()
        for table in (PROXIED_HOSTS, _proxied_due):
            for name in set(table) - names:
                del table[name]
        due = [n for n in sorted(names) if _proxied_due.get(n, 0) <= now and not is_ip_literal(n)]
        gate = asyncio.Semaphore(4)

        async def look(name: str) -> None:
            async with gate:
                try:
                    found = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(
                        name.replace("*", "tunneler-check", 1), None, type=socket.SOCK_STREAM), 10)
                except (OSError, UnicodeError, asyncio.TimeoutError):
                    _proxied_due[name] = now + 30  # 아직 등록되지 않았을 수 있다. 전에 알던 값은 그대로 둔다
                    return
                PROXIED_HOSTS[name] = any(ip_matches(info[4][0], CLOUDFLARE_RANGES) for info in found)
                _proxied_due[name] = now + 300
        await asyncio.gather(*(look(name) for name in due))
    finally:
        _proxied_busy = False


def trusted_proxy(ip: str, request: web.Request) -> bool:
    return ip_matches(ip, TRUSTED_PROXIES) or (
        CLOUDFLARE_AUTO and ip_matches(ip, CLOUDFLARE_RANGES) and behind_cloudflare(request_hostname(request)))


def peer_ip(request: web.Request) -> str:
    peer = request.transport.get_extra_info("peername") if request.transport else None
    raw = peer[0] if isinstance(peer, tuple) and peer else (request.remote or "")
    return normalize_ip(str(raw)) or "127.0.0.1"


def client_ip(request: web.Request) -> str:
    """신뢰하는 프록시가 덧붙인 X-Forwarded-For만 오른쪽부터 따라간다. 방문자가 보낸 값은 쓰지 않는다."""
    cached = request.get("client_ip")
    if cached:
        return cached
    ip = peer_ip(request)
    if trusted_proxy(ip, request):
        hops = ",".join(request.headers.getall("X-Forwarded-For", [])).split(",")
        for hop in reversed(hops):
            candidate = normalize_ip(hop)
            if not candidate:
                break
            ip = candidate
            if not trusted_proxy(ip, request):
                break
    request["client_ip"] = ip
    return ip


def request_is_https(request: web.Request) -> bool:
    if trusted_proxy(peer_ip(request), request):
        proto = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower()
        if proto:
            return proto == "https"
    return request.secure


def admin_ip_ok(ip: str) -> bool:
    allow = STATE["admin_ip_allow"]
    return not allow or ip_matches(ip, allow)


def country_rule(sub: str) -> Dict[str, Any]:
    """이 터널에 적용되는 국가 규칙. 터널에 따로 정한 것이 있으면 전체 규칙 대신 쓴다."""
    return STATE["per_tunnel_countries"].get(sub) or STATE["country_rule"]


def country_blocked(ip: str, sub: str) -> bool:
    rule = country_rule(sub)
    mode = rule.get("mode")
    if mode not in ("deny", "allow"):
        return False
    country = GEO.country(ip)
    if country is None:  # 사설망
        return False
    # 나라를 알 수 없는 주소는 '허용한 국가만'일 때 막는다
    return (country in rule["countries"]) == (mode == "deny")


def tunnel_ip_blocked(ip: str, sub: str) -> bool:
    return (ip_matches(ip, STATE["tunnel_ip_deny"]) or ip_matches(ip, STATE["per_tunnel_ip_deny"].get(sub) or ())
            or country_blocked(ip, sub))


def geo_changed() -> None:
    drop_blocked_ips()
    broadcast_refresh()


GEO = GeoDB(os.path.join(DATA_DIR, "countries.bin"), geo_changed, lambda line: ring_log(line),
            os.getenv("GEO_SOURCE", ""))


def country_of(ip: str) -> str:
    """화면에 보여 줄 국가 코드. 사설망은 "LAN", 알 수 없으면 빈 문자열. 대역이면 첫 주소로 본다."""
    found = GEO.country(ip.split("/")[0])
    return "LAN" if found is None else found


# ===== 봇 차단 =====
BOT_IP_FLAGS: Dict[str, Dict[str, Any]] = {}
BOT_ACCESS_RECENT: Dict[str, Deque[Tuple[float, str]]] = {}
SCAN_WINDOW = 30.0


def normalized_bot_blocking(raw: Any, fill_defaults: bool = False) -> Dict[str, Any]:
    src = raw if isinstance(raw, dict) else {}
    rules = [str(r).strip().lower() for r in (src.get("rules") or []) if str(r).strip()]
    if fill_defaults and not rules:
        rules = list(DEFAULT_BOT_RULES)
    return {"enabled": bool(src.get("enabled", True)),
            "block_empty_ua": bool(src.get("block_empty_ua", True)),
            "rules": sorted(set(rules))}


STATE["bot_blocking"] = normalized_bot_blocking(STATE.get("bot_blocking"), fill_defaults=True)


def bot_ip_blocked(ip: str) -> bool:
    if not BOT_IP_FLAGS or not STATE["bot_blocking"]["enabled"]:
        return False
    meta = BOT_IP_FLAGS.get(ip)
    return bool(meta and meta["expires_at"] > time.time())


def note_suspicious(ip: str, signature: str, threshold: int) -> None:
    """짧은 시간에 서로 다른 의심 요청이 쌓인 IP만 차단한다. 정상 응답은 세지 않는다."""
    if not STATE["bot_blocking"]["enabled"]:
        return
    now = time.monotonic()
    entries = BOT_ACCESS_RECENT.setdefault(ip, deque(maxlen=threshold * 4))
    while entries and now - entries[0][0] > SCAN_WINDOW:
        entries.popleft()
    entries.append((now, signature))
    distinct = len({sig for _, sig in entries})
    if distinct >= threshold:
        BOT_IP_FLAGS[ip] = {"reason": f"scan:{distinct}", "expires_at": time.time() + BOT_BLOCK_SECONDS}
        BOT_ACCESS_RECENT.pop(ip, None)
        ring_log(f"BOT FLAG {ip} scan:{distinct}")
        broadcast_refresh()


def ua_blocked(user_agent: str) -> bool:
    cfg = STATE["bot_blocking"]
    if not cfg["enabled"]:
        return False
    ua = user_agent.strip().lower()
    return cfg["block_empty_ua"] if not ua else any(rule in ua for rule in cfg["rules"])


def prune_bot_state() -> None:
    now, mono = time.time(), time.monotonic()
    for ip in [ip for ip, meta in BOT_IP_FLAGS.items() if meta["expires_at"] <= now]:
        del BOT_IP_FLAGS[ip]
    for ip in [ip for ip, e in BOT_ACCESS_RECENT.items() if not e or mono - e[-1][0] > SCAN_WINDOW]:
        del BOT_ACCESS_RECENT[ip]


# ===== 접속 허용 시간대 =====
DAY_INDEX = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}


@functools.lru_cache(maxsize=256)
def parse_days(spec: str) -> Optional[frozenset]:
    """'all', 'mon-fri', 'fri-mon', 'mon,wed,sat-sun' 형식을 요일 집합으로 바꾼다. 잘못된 값이면 None."""
    spec = (spec or "all").strip().lower()
    if spec == "all":
        return frozenset(range(7))
    days: Set[int] = set()
    for part in spec.split(","):
        ends = [DAY_INDEX.get(p.strip()) for p in part.split("-")]
        if None in ends or len(ends) > 2:
            return None
        first, last = ends[0], ends[-1]
        days.update((first + i) % 7 for i in range((last - first) % 7 + 1))
    return frozenset(days)


def parse_hm(text: str) -> Optional[int]:
    match = re.fullmatch(r"(\d{1,2}):(\d{2})", (text or "").strip())
    if not match:
        return None
    hour, minute = int(match.group(1)), int(match.group(2))
    return hour * 60 + minute if hour < 24 and minute < 60 else None


def time_in_ranges(rules: List[Dict[str, Any]], now: Optional[datetime.datetime] = None) -> bool:
    if not rules:
        return True
    now = now or datetime.datetime.now()
    weekday, cur = now.weekday(), now.hour * 60 + now.minute
    for rule in rules:
        days = parse_days(str(rule.get("days") or "all"))
        if days is None:
            days = frozenset(range(7))  # 이전 버전이 저장한 잘못된 요일 값은 예전처럼 매일로 본다
        start, end = parse_hm(rule.get("start", "00:00")), parse_hm(rule.get("end", "23:59"))
        if start is None or end is None:
            continue
        if start <= end:
            if weekday in days and start <= cur <= end:
                return True
        elif (weekday in days and cur >= start) or ((weekday - 1) % 7 in days and cur <= end):
            return True  # 자정을 넘기는 구간의 새벽 부분은 전날 규칙에 속한다
    return False


def normalize_schedules(body: Any) -> Tuple[List[Dict[str, str]], List[str]]:
    items = body if isinstance(body, list) else (body or {}).get("items") or (body or {}).get("schedules") or []
    good, bad = [], []
    for item in items:
        days = str((item or {}).get("days") or "all").strip().lower()
        start = str(item.get("start") or "00:00").strip()
        end = str(item.get("end") or "23:59").strip()
        if parse_days(days) is None or parse_hm(start) is None or parse_hm(end) is None:
            bad.append(f"{days} {start}~{end}")
        else:
            good.append({"days": days, "start": start, "end": end})
    return good, bad


def access_allowed(sub: str) -> bool:
    return time_in_ranges(STATE["per_tunnel_schedules"].get(sub) or STATE["access_schedules"])


def within_limit(sub: str) -> bool:
    limits = STATE["per_tunnel_limits"].get(sub)
    if not limits:
        return True
    used = current_usage(sub)
    return not any(int(limits.get(p) or 0) and used[p] >= int(limits[p]) for p in used)


# ===== 스트림 =====
class StreamClosed(Exception):
    pass


class ConnectionLost(StreamClosed):
    """응답을 받기 전에 클라이언트 연결이 끊겼다."""


EOF, CLOSE = object(), object()


class Inbox:
    """상대가 보낸 데이터를 소비 속도에 맞춰 넘겨주는 버퍼."""

    def __init__(self, limit: int):
        self.items: Deque[Any] = deque()
        self.size = 0
        self.limit = limit
        self._ready = asyncio.Event()
        self._room = asyncio.Event()

    def put(self, item: Any) -> None:
        if isinstance(item, (bytes, bytearray, memoryview)):
            self.size += len(item)
            if self.size > self.limit:
                raise StreamClosed("receive window exceeded")
        self.items.append(item)
        self._ready.set()

    async def get(self) -> Any:
        while not self.items:
            self._ready.clear()
            await self._ready.wait()
        item = self.items.popleft()
        if isinstance(item, (bytes, bytearray, memoryview)):
            self.size -= len(item)
            self._room.set()
        return item

    def finish(self) -> None:
        self.items.append(EOF)
        self._ready.set()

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
    """상대가 허용한 만큼만 보내게 한다. 느린 연결 하나가 터널 전체를 막지 않는다."""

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


class Mapping:
    """공개 포트 하나와 연결할 서비스."""

    __slots__ = ("key", "name", "port", "target", "server", "transport", "flows", "allowed", "proxy_protocol")

    def __init__(self, key: str, name: str, port: int, target: str):
        self.key, self.name, self.port, self.target = key, name, port, target
        self.server: Optional[asyncio.AbstractServer] = None
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.flows: Dict[Any, "UdpFlow"] = {}
        self.allowed: Any = None  # 비공개 경로: 아직 접속 권한이 있는지 확인하는 함수
        self.proxy_protocol = False  # 앱에 방문자의 IP를 PROXY protocol로 먼저 알린다

    def close(self) -> None:
        if self.server:
            self.server.close()
        if self.transport:
            self.transport.close()


class UdpFlow:
    __slots__ = ("id", "link", "mapping", "addr", "ip", "last", "rec", "seen")

    def __init__(self, link: "Link", mapping: Mapping, addr: Any, ip: str, rec: Dict[str, Any], now: float):
        self.id = uuid.uuid4().bytes
        self.link = link
        self.mapping, self.addr, self.ip, self.rec, self.last = mapping, addr, ip, rec, now


class HttpExchange:
    def __init__(self, link: "Link", ip: str):
        self.ip = ip
        self.switched = False  # 웹소켓
        self.id = uuid.uuid4().bytes
        self.link = link
        self.head: asyncio.Future = asyncio.get_running_loop().create_future()
        self.inbox = Inbox(RECV_WINDOW + CHUNK)
        self.window = SendWindow(link.peer_window)
        self.upload_at = 0.0

    def fail(self, reason: str, lost: bool = False) -> None:
        if not self.head.done():
            self.head.set_exception(ConnectionLost(reason) if lost else StreamClosed(reason))
            self.head.exception()  # 기다리는 쪽이 이미 떠났어도 경고가 남지 않게 한다
        self.inbox.items.append(CLOSE)
        self.inbox._ready.set()


def proxy_header(writer: Any) -> bytes:
    """PROXY protocol v1의 첫 줄. 앱은 이 줄에서 방문자의 IP를 읽는다."""
    try:
        (peer, peer_port), (local, local_port) = (writer.get_extra_info(k)[:2] for k in ("peername", "sockname"))
        ips = [ipaddress.ip_address(normalize_ip(ip.split("%")[0]) or "") for ip in (peer, local)]
        if ips[0].version == ips[1].version:
            return f"PROXY TCP{ips[0].version} {ips[0]} {ips[1]} {peer_port} {local_port}\r\n".encode()
    except (TypeError, ValueError):
        pass
    return b"PROXY UNKNOWN\r\n"


class Presence:
    """지금 접속 중인 방문자. (IP, 종류, 접속한 곳)마다 하나."""
    __slots__ = ("since", "last", "open", "sockets")

    def __init__(self) -> None:
        self.since, self.last, self.open, self.sockets = now_iso(), time.monotonic(), 0, 0


PRESENCE_SECONDS = 60.0  # 웹 방문자는 연결을 계속 열어 두지 않으므로 마지막 요청 뒤 이만큼 접속 중으로 본다
MAX_PRESENT = 5000
MAX_LISTED = 500  # 대시보드에 보내는 수


class TcpStream:
    """외부 TCP 연결 하나."""

    def __init__(self, tunnel: "Tunnel", link: "Link", mapping: Mapping, reader, writer, ip: str):
        self.id = uuid.uuid4().bytes
        self.tunnel, self.link, self.mapping, self.ip = tunnel, link, mapping, ip
        self.reader, self.writer = reader, writer
        self.inbox = Inbox(RECV_WINDOW + CHUNK)
        self.window = SendWindow(link.peer_window)
        self.rec = HISTORY.start(tunnel.sub, ip, "tcp", mapping.name, mapping.port)
        self.last = time.monotonic()
        self.peer_closed = False
        self.eof_done = False
        self.task: Optional[asyncio.Task] = None

    async def run(self) -> None:
        tunnel, link, sid = self.tunnel, self.link, str(uuid.UUID(bytes=self.id))
        self.task = asyncio.current_task()
        tunnel.streams[self.id] = self
        link.load += 1
        place = (self.ip, "private" if self.mapping.allowed else "tcp",
                 self.mapping.target if self.mapping.allowed else str(self.mapping.port))
        seen = tunnel.enter(*place)
        HISTORY.seen(tunnel.sub, self.ip)
        ring_log(f"TCP OPEN {tunnel.label}/{self.mapping.name} from {self.ip}")
        tunnel.event("tcp", ip=self.ip, name=self.mapping.name, port=self.mapping.port, link=link)
        jobs: Set[asyncio.Task] = set()
        try:
            await link.send_json({"type": "tcp_open", "name": self.mapping.name, "stream_id": sid,
                                  "target": self.mapping.target})
            jobs = {asyncio.create_task(self._to_client()), asyncio.create_task(self._to_visitor())}
            pending = set(jobs)
            while pending:
                done, pending = await asyncio.wait(
                    pending, timeout=HALF_CLOSE_IDLE if len(pending) == 1 else None,
                    return_when=asyncio.FIRST_COMPLETED)
                if any(t.exception() for t in done):
                    break
                if not done and time.monotonic() - self.last > HALF_CLOSE_IDLE:
                    break
        except (asyncio.CancelledError, ConnectionError, StreamClosed, RuntimeError):
            pass
        finally:
            for job in jobs:
                job.cancel()
            tunnel.streams.pop(self.id, None)
            link.load -= 1
            tunnel.leave(*place, seen)
            HISTORY.end(self.rec)
            with contextlib.suppress(Exception):
                self.writer.close()
            if not self.peer_closed:
                link.post_json({"type": "tcp_close", "stream_id": sid, "who": "server"})

    async def _to_client(self) -> None:
        tunnel, link = self.tunnel, self.link
        if self.mapping.proxy_protocol:
            header = proxy_header(self.writer)
            self.window.available -= len(header)
            await link.send_frame(F_TCP_DATA, self.id, header)
        while True:
            chunk = await self.reader.read(await self.window.wait())
            self.last = time.monotonic()
            if not chunk:
                await link.send_frame(F_TCP_EOF, self.id)
                return
            if not tunnel.policy_ok():
                raise StreamClosed("policy")
            tunnel.count(rx=len(chunk))
            self.window.available -= len(chunk)
            await link.send_frame(F_TCP_DATA, self.id, chunk)

    async def _to_visitor(self) -> None:
        link, credit = self.link, 0
        while True:
            item = await self.inbox.get()
            if item is CLOSE:
                await self.writer.drain()
                raise StreamClosed("closed by client")
            if item is EOF:
                self.eof_done = True
                if self.writer.can_write_eof():
                    self.writer.write_eof()
                return
            self.writer.write(item)
            await self.writer.drain()
            self.last = time.monotonic()
            credit += len(item)
            if credit >= RECV_WINDOW // 4:
                await link.send_frame(F_WINDOW, self.id, credit.to_bytes(4, "big"))
                credit = 0

    def close_from_client(self) -> None:
        self.peer_closed = True
        if self.eof_done:  # 받을 데이터가 더 없으므로 바로 끝낸다
            if self.task:
                self.task.cancel()
        else:
            self.inbox.put(CLOSE)

    def abort(self) -> None:
        with contextlib.suppress(Exception):
            self.writer.transport.abort()
        if self.task:
            self.task.cancel()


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


class Link:
    """클라이언트와 맺은 연결 하나. 터널은 여러 연결을 동시에 쓸 수 있다."""

    def __init__(self, ws: Any, peer: str, window: int, info: Dict[str, Any]):
        self.ws, self.peer = ws, peer
        self.peer_window = max(CHUNK, min(64 * 1024 * 1024, window))
        self.connected_at = now_iso()
        self.info = info  # connector, index, hostname, private_ip, version, arch, transport
        self.tunnel: Optional["Tunnel"] = None
        self.load = 0
        self.draining = False
        # UDP는 콜백에서 바로 보낼 수 없으므로 순서를 지키는 송신 큐를 둔다. 밀리면 버린다.
        self.pacer = Pacer(ws)
        self._outbox: asyncio.Queue = asyncio.Queue(maxsize=4096)
        self._sender = spawn(self._send_loop())

    async def send_json(self, data: Dict[str, Any]) -> None:
        with self._noticing_loss():
            await self.ws.send_str(json.dumps(data, separators=(",", ":")))

    async def send_frame(self, kind: int, sid: bytes, payload: bytes = b"") -> None:
        with self._noticing_loss():
            await self.pacer.send(bytes((kind,)) + sid, payload)

    @contextlib.contextmanager
    def _noticing_loss(self) -> Iterator[None]:
        """끊긴 연결은 정리되기 전까지 가장 한가해 보인다. 보내다 실패하면 바로 선택에서 뺀다."""
        try:
            yield
        except (ConnectionError, RuntimeError):
            self.draining = True
            if self.tunnel:
                self.tunnel.lost_at = time.monotonic()
            raise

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

    def stop(self) -> None:
        self._sender.cancel()


class Tunnel:
    """대시보드에서 만든 터널. 클라이언트가 끊겨도 포트를 유지하고 여러 연결을 함께 쓴다."""

    def __init__(self, sub: str, record: Dict[str, Any]):
        self.sub, self.record = sub, record
        self.links: List[Link] = []
        self.tcp: Dict[str, Mapping] = {}
        self.udp: Dict[str, Mapping] = {}
        self.streams: Dict[bytes, TcpStream] = {}
        self.flows: Dict[bytes, UdpFlow] = {}
        self.http: Dict[bytes, HttpExchange] = {}
        self.present: Dict[Tuple[str, str, str], Presence] = {}
        self.requests: Dict[int, int] = {}  # 상태 코드 백의 자리 -> 응답 수
        self.total_tx = self.total_rx = self.total_connections = 0
        self.arrived = asyncio.Event()
        self.lost_at, self.waiting = float("-inf"), 0
        self.port_errors: Dict[str, str] = {}
        self.route_errors: Dict[str, Dict[str, str]] = {}
        self.events: Deque[Dict[str, Any]] = deque(maxlen=200)
        self.tx = self.rx = 0
        self.closed = False
        self.full_at = float("-inf")
        self._policy = True
        self._policy_at = 0.0

    @property
    def label(self) -> str:
        return self.record["name"]

    # --- 연결 ---
    def add_link(self, link: Link) -> None:
        link.tunnel = self
        self.links.append(link)
        self.arrived.set()

    async def ready_link(self, avoid: Optional[Link] = None) -> Optional[Link]:
        """쓸 수 있는 연결. 클라이언트가 막 재시작하는 중이면 방문자에게 오류를 보이지 않고 잠깐 기다린다."""
        link = self.pick(avoid)
        while link is None and self.waiting < 1000:
            left = self.lost_at + RESTART_GRACE - time.monotonic()  # 기다리는 사이에 다른 연결이 끊기면 늘어난다
            if left <= 0:
                break
            self.arrived.clear()
            self.waiting += 1
            try:
                await asyncio.wait_for(self.arrived.wait(), left)
            except asyncio.TimeoutError:
                pass
            finally:
                self.waiting -= 1
            link = self.pick(avoid)
        return link

    def drop_link(self, link: Link) -> None:
        """이 연결을 쓰던 스트림만 정리한다. 다른 연결의 통신은 계속된다."""
        if link not in self.links:
            return
        self.links.remove(link)
        self.lost_at = time.monotonic()
        for stream in [s for s in self.streams.values() if s.link is link]:
            stream.abort()
        for flow in [f for f in self.flows.values() if f.link is link]:
            self.close_flow(flow, notify=False)
        for exchange in [e for e in self.http.values() if e.link is link]:
            exchange.fail("connection lost", lost=True)
        link.stop()

    def pick(self, avoid: Optional[Link] = None) -> Optional[Link]:
        """가장 한가한 연결을 고른다. 종료 중인 연결에는 새 통신을 맡기지 않는다."""
        ready = [k for k in self.links if not k.draining and k is not avoid]
        return min(ready, key=lambda k: k.load) if ready else None

    def event(self, kind: str, link: Optional[Link] = None, **data: Any) -> None:
        """실시간 로그. 접속·요청 기록은 화면을 보고 있을 때만 만든다."""
        if kind in ("tcp", "udp", "http") and self.sub not in WATCHED:
            return
        entry = {"at": now_iso(), "kind": kind, **data}
        if "ip" in data:
            entry["country"] = country_of(data["ip"])
        if link:
            entry["replica"] = link.info.get("hostname") or link.peer
        if kind not in ("tcp", "udp", "http"):
            self.events.append(entry)
        for feed in ADMIN_FEEDS:
            if feed.watch == self.sub:
                feed.put(json.dumps({"kind": "event", "tunnel": self.sub, "event": entry},
                                    ensure_ascii=False, separators=(",", ":")))

    # --- 집계와 정책 ---
    def count(self, tx: int = 0, rx: int = 0) -> None:
        self.tx += tx
        self.rx += rx
        self.total_tx += tx
        self.total_rx += rx

    def enter(self, ip: str, kind: str, place: str) -> Presence:
        key = (ip, kind, place)
        seen = self.present.get(key)
        if seen is None:
            seen = Presence()
            if len(self.present) < MAX_PRESENT:
                self.present[key] = seen
        seen.open += 1
        return seen

    def leave(self, ip: str, kind: str, place: str, seen: Presence) -> None:
        seen.open -= 1
        seen.last = time.monotonic()
        if not seen.open and kind != "http" and self.present.get((ip, kind, place)) is seen:
            del self.present[(ip, kind, place)]

    def visitors(self) -> List[Dict[str, Any]]:
        latest = sorted(self.present.items(), key=lambda item: item[1].since, reverse=True)[:MAX_LISTED]
        return [{"ip": ip, "country": country_of(ip), "kind": kind, "place": place, "since": seen.since,
                 "open": seen.open if kind != "http" else 0, "sockets": seen.sockets}
                for (ip, kind, place), seen in latest]

    def policy_ok(self, fresh: bool = False) -> bool:
        now = time.monotonic()
        if fresh or now - self._policy_at >= 1.0:
            self._policy = access_allowed(self.sub) and within_limit(self.sub)
            self._policy_at = now
        return self._policy

    def visitor_ok(self, ip: str, mapping: Mapping, proto: str) -> bool:
        if country_blocked(ip, self.sub):
            self.event(proto, ip=ip, port=mapping.port, name=mapping.name, error="country_blocked")
            return False
        if bot_ip_blocked(ip) or tunnel_ip_blocked(ip, self.sub) or not self.policy_ok():
            return False
        if STATE["bot_blocking"]["enabled"]:
            note_suspicious(ip, f"{proto}:{mapping.port}", PORT_SCAN_THRESHOLD)
            return not bot_ip_blocked(ip)
        return True

    # --- 포트 ---
    async def open_port(self, proto: str, mapping: Mapping) -> str:
        """포트를 연다. 실패하면 사유를 돌려준다."""
        inuse, port = INUSE[proto], mapping.port
        if port in inuse:
            return "port_unavailable"
        inuse.add(port)
        try:
            if proto == "tcp":
                async def accept(reader, writer):
                    await self._accept(mapping, reader, writer)
                mapping.server = await asyncio.start_server(
                    accept, "0.0.0.0", port, limit=256 * 1024, backlog=512)
            else:
                transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: UdpListener(self, mapping), local_addr=("0.0.0.0", port))
                mapping.transport = transport
        except OSError:
            inuse.discard(port)
            return "port_unavailable"
        if self.closed:
            mapping.close()
            inuse.discard(port)
            return "tunnel_offline"
        (self.tcp if proto == "tcp" else self.udp)[mapping.key] = mapping
        return ""

    async def apply_routes(self) -> None:
        """대시보드에 등록된 포트 경로와 실제로 열린 포트를 맞춘다."""
        wanted = {(r["type"], r["id"]): r for r in self.record["routes"] if r["type"] in ("tcp", "udp")}
        for proto, table in (("tcp", self.tcp), ("udp", self.udp)):
            for key, mapping in list(table.items()):
                route = wanted.get((proto, key))
                if route is None or route["port"] != mapping.port:
                    self.detach(proto, key)
        self.port_errors = {k: v for k, v in self.port_errors.items() if any(key == k for _, key in wanted)}
        self.route_errors = {k: v for k, v in self.route_errors.items()
                             if any(r["id"] == k for r in self.record["routes"])}
        for (proto, key), route in wanted.items():
            name = route["description"] or f"{proto}-{route['port']}"
            mapping = (self.tcp if proto == "tcp" else self.udp).get(key)
            proxy_protocol = bool((route.get("options") or {}).get("proxy_protocol"))
            if mapping:  # 이미 열린 연결은 그대로 둔다
                mapping.name, mapping.target, mapping.proxy_protocol = name, route["service"], proxy_protocol
                continue
            mapping = Mapping(key, name, route["port"], route["service"])
            mapping.proxy_protocol = proxy_protocol
            reason = await self.open_port(proto, mapping)
            if reason:
                self.port_errors[key] = reason
            else:
                self.port_errors.pop(key, None)

    def detach(self, proto: str, name: str) -> None:
        mapping = (self.tcp if proto == "tcp" else self.udp).pop(name, None)
        if not mapping:
            return
        mapping.close()
        INUSE[proto].discard(mapping.port)
        for stream in [s for s in self.streams.values() if s.mapping is mapping]:
            stream.abort()
        for flow in list(mapping.flows.values()):
            self.close_flow(flow, notify=True)

    def full(self, now_open: int, limit: int, proto: str) -> bool:
        if now_open < limit:
            return False
        if time.monotonic() - self.full_at > 60:
            self.full_at = time.monotonic()
            ring_log(f"LIMIT {self.label} has too many {proto} connections ({now_open})")
        return True

    async def _accept(self, mapping: Mapping, reader, writer) -> None:
        peer = writer.get_extra_info("peername")
        ip = normalize_ip(peer[0] if peer else "") or "0.0.0.0"
        if self.full(len(self.streams), MAX_TUNNEL_STREAMS, "TCP") or self.full(
                sum(len(t.streams) for t in TUNNELS.values()), MAX_STREAMS, "TCP"):
            writer.transport.abort()
            return
        if self.closed or not self.visitor_ok(ip, mapping, "tcp"):
            writer.transport.abort()
            return
        sock = writer.get_extra_info("socket")
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        link = self.pick()
        if link is None:
            writer.transport.abort()
            return
        await TcpStream(self, link, mapping, reader, writer, ip).run()

    # --- UDP ---
    def udp_from_visitor(self, mapping: Mapping, data: bytes, addr: Any) -> None:
        flow = mapping.flows.get(addr)
        now = time.monotonic()
        if flow is None:
            ip = normalize_ip(addr[0]) or "0.0.0.0"
            if self.full(len(self.flows), MAX_TUNNEL_FLOWS, "UDP"):
                return
            if self.closed or not self.visitor_ok(ip, mapping, "udp"):
                return
            link = self.pick()
            if link is None:
                return
            flow = UdpFlow(link, mapping, addr, ip,
                           HISTORY.start(self.sub, ip, "udp", mapping.name, mapping.port), now)
            link.load += 1
            mapping.flows[addr] = self.flows[flow.id] = flow
            flow.seen = self.enter(ip, "udp", str(mapping.port))
            HISTORY.seen(self.sub, ip)
            link.post_json({"type": "udp_open", "name": mapping.name, "flow_id": str(uuid.UUID(bytes=flow.id)),
                            "target": mapping.target})
            self.event("udp", ip=ip, name=mapping.name, port=mapping.port, link=link)
        elif not self.policy_ok():
            return
        flow.last = now
        self.count(rx=len(data))
        flow.link.post(bytes((F_UDP_DATA,)) + flow.id + data)

    def udp_to_visitor(self, fid: bytes, data: bytes) -> None:
        flow = self.flows.get(fid)
        if flow and self.policy_ok():
            flow.last = time.monotonic()
            self.count(tx=len(data))
            flow.mapping.transport.sendto(data, flow.addr)

    def close_flow(self, flow: UdpFlow, notify: bool) -> None:
        if self.flows.pop(flow.id, None) is None:
            return
        flow.mapping.flows.pop(flow.addr, None)
        flow.link.load -= 1
        self.leave(flow.ip, "udp", str(flow.mapping.port), flow.seen)
        HISTORY.end(flow.rec)
        if notify:
            flow.link.post_json({"type": "udp_close", "flow_id": str(uuid.UUID(bytes=flow.id)), "who": "server"})

    # --- 정리 ---
    def disconnect_ip(self, ip: str) -> int:
        streams = [s for s in self.streams.values() if s.ip == ip]
        flows = [f for f in self.flows.values() if f.ip == ip]
        requests = [x for x in self.http.values() if x.ip == ip]
        for stream in streams:
            stream.abort()
        for flow in flows:
            self.close_flow(flow, notify=True)
        for exchange in requests:
            exchange.fail("blocked")
        return len(streams) + len(flows) + len(requests)

    def visitor_ips(self) -> Set[str]:
        return {*(s.ip for s in self.streams.values()), *(f.ip for f in self.flows.values()),
                *(x.ip for x in self.http.values())}

    def drop_all(self) -> None:
        for stream in list(self.streams.values()):
            stream.abort()
        for flow in list(self.flows.values()):
            self.close_flow(flow, notify=True)
        for exchange in [x for x in self.http.values() if x.switched]:
            exchange.fail("policy")

    def tick(self) -> None:
        """1초마다: 정책이 바뀌면 기존 연결도 끊고, 오래된 UDP 흐름을 정리한다."""
        if (self.streams or self.flows or self.http) and not self.policy_ok(fresh=True):
            self.drop_all()
        gone = time.monotonic() - PRESENCE_SECONDS
        for key in [k for k, seen in self.present.items() if not seen.open and seen.last < gone]:
            del self.present[key]
        deadline = time.monotonic() - UDP_IDLE
        for flow in [f for f in self.flows.values() if f.last < deadline]:
            self.close_flow(flow, notify=True)

    def shutdown(self) -> None:
        """포트를 즉시 반납한다."""
        if self.closed:
            return
        for name in list(self.tcp):
            self.detach("tcp", name)
        for name in list(self.udp):
            self.detach("udp", name)
        for exchange in list(self.http.values()):
            exchange.fail("tunnel closed")
        self.closed = True
        for link in self.links:
            link.stop()
        if TUNNELS.get(self.sub) is self:
            del TUNNELS[self.sub]
        if self.tx or self.rx:
            add_usage(self.sub, self.tx, self.rx)
            self.tx = self.rx = 0


class UdpListener(asyncio.DatagramProtocol):
    def __init__(self, tunnel: Tunnel, mapping: Mapping):
        self.tunnel, self.mapping = tunnel, mapping

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self.tunnel.udp_from_visitor(self.mapping, data, addr)


def file_limit() -> int:
    """열 수 있는 파일 수를 되는 데까지 올리고 돌려준다."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = 65536 if hard == resource.RLIM_INFINITY else min(hard, 65536)
    if soft != resource.RLIM_INFINITY and soft < wanted:
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
            soft = wanted
    return 65536 if soft == resource.RLIM_INFINITY else soft


# 한 포트에 접속을 쏟아부어도 대시보드와 다른 터널은 계속 쓸 수 있게 한다
MAX_STREAMS = file_limit() * 3 // 4  # 모든 터널의 TCP 접속
MAX_TUNNEL_STREAMS = MAX_STREAMS // 2
MAX_TUNNEL_FLOWS = 8192  # 터널마다 UDP 방문자. 보낸 주소는 속일 수 있어 메모리가 끝없이 늘 수 있다

TUNNELS: Dict[str, Tunnel] = {}
INUSE: Dict[str, Set[int]] = {"tcp": set(), "udp": set()}


# ===== 포트 할당 =====
def port_bindable(port: int, kind: int) -> bool:
    with contextlib.closing(socket.socket(socket.AF_INET, kind)) as s:
        if kind == socket.SOCK_STREAM:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", port))
            return True
        except OSError:
            return False


def pick_port(proto: str, requested: int) -> int:
    """요청한 포트, 없으면 범위 안의 빈 포트. 쓸 수 없으면 0."""
    start, end = (TCP_START, TCP_END) if proto == "tcp" else (UDP_START, UDP_END)
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    # 아직 열지 못한 경로가 쓰기로 한 포트도 피한다
    taken = INUSE[proto] | {int(r["port"]) for record in STATE["managed_tunnels"].values()
                            for r in record["routes"] if r["type"] == proto}
    for port in [requested] if requested else range(start, end + 1):
        if port not in taken and port_bindable(port, kind):
            return port
    return 0


# ===== 등록 =====
REGISTRATION_ALERT_THROTTLE: Dict[str, float] = {}
REASONS = {
    "bad_request": "등록 요청 형식이 올바르지 않습니다.",
    "bad_tunnel_token": "터널 토큰이 올바르지 않습니다. 대시보드에서 토큰을 다시 복사하세요.",
    "too_many_replicas": "이 터널에 연결할 수 있는 클라이언트 수를 넘었습니다.",
}


def record_registration_alert(peer: str, name: str, reason: str) -> None:
    now = time.monotonic()
    signature = f"{peer}|{name}|{reason}"
    for key in [k for k, ts in REGISTRATION_ALERT_THROTTLE.items() if now - ts > REGISTRATION_ALERT_DEDUPE_SECONDS]:
        del REGISTRATION_ALERT_THROTTLE[key]
    if signature in REGISTRATION_ALERT_THROTTLE:
        return
    REGISTRATION_ALERT_THROTTLE[signature] = now
    entry = {"id": uuid.uuid4().hex, "at": datetime.datetime.now().replace(microsecond=0).isoformat(),
             "peer_ip": peer, "tunnel": name[:64], "reason": reason, "message": REASONS[reason]}
    alerts = STATE["registration_alerts"]
    alerts.append(entry)
    del alerts[:-REGISTRATION_ALERT_LIMIT]
    save_state(now=False)
    ring_log(f"CONNECT FAIL tunnel={name[:64] or '-'} peer={peer} reason={reason}")
    broadcast({"kind": "registration_alert", "alert": entry})


def int_field(data: Dict[str, Any], key: str, default: int) -> int:
    try:
        return int(data.get(key) or default)
    except (TypeError, ValueError):
        return default


# ===== WS 핸들러 (클라이언트) =====
OPEN_SOCKETS: Set[web.WebSocketResponse] = set()
REGISTER_TIMEOUT = 15.0


async def close_ws(ws: web.WebSocketResponse, message: bytes, code: int = WSCloseCode.GOING_AWAY) -> None:
    with contextlib.suppress(Exception):
        await asyncio.wait_for(ws.close(code=code, message=message), 3)


def sid_bytes(value: Any) -> bytes:
    try:
        return uuid.UUID(str(value)).bytes
    except ValueError:
        return b""


PENDING: Dict[str, int] = {}  # 아직 토큰을 확인하지 않은 연결 수 (IP별)
MAX_PENDING, MAX_PENDING_PER_IP = 1000, 64
HELLO_LIMIT = 64 * 1024


class HelloFeed:
    """토큰을 확인하기 전에는 작은 등록 요청만 받는다. 아무나 큰 메시지로 메모리를 채우지 못하게 한다."""

    def __init__(self, protocol: Any):
        self.protocol, self.parser, self.size = protocol, protocol._payload_parser, 0
        protocol._payload_parser = self

    def feed_data(self, data: bytes) -> Tuple[bool, bytes]:
        self.size += len(data)
        if self.size > HELLO_LIMIT:
            if self.protocol.transport:
                self.protocol.transport.abort()
            return False, b""
        return self.parser.feed_data(data)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.parser, name)

    def release(self) -> None:
        if self.protocol._payload_parser is self:
            self.protocol._payload_parser = self.parser


async def ws_handler(request: web.Request) -> web.StreamResponse:
    peer = client_ip(request)
    if PENDING.get(peer, 0) >= MAX_PENDING_PER_IP or sum(PENDING.values()) >= MAX_PENDING:
        return fail("too_many_attempts", 503)
    PENDING[peer] = PENDING.get(peer, 0) + 1
    waiting = True

    def settled() -> None:
        nonlocal waiting
        if waiting:
            waiting = False
            PENDING[peer] -= 1
            if not PENDING[peer]:
                del PENDING[peer]
    try:
        return await serve_link(request, peer, settled)
    finally:
        settled()


async def serve_link(request: web.Request, peer: str, settled: Any) -> web.WebSocketResponse:
    ws = web.WebSocketResponse(heartbeat=20.0, max_msg_size=WS_MAX_MSG, compress=False, timeout=3.0)
    await ws.prepare(request)
    hello = HelloFeed(request.protocol)
    link: Optional[Link] = None
    failures = 0
    OPEN_SOCKETS.add(ws)
    deadline = asyncio.get_running_loop().call_later(
        REGISTER_TIMEOUT, lambda: spawn(close_ws(ws, b"register_timeout")))
    try:
        async for msg in ws:
            if msg.type == WSMsgType.BINARY:
                if link:
                    await on_frame(link.tunnel, msg.data)
                continue
            if msg.type != WSMsgType.TEXT:
                continue
            try:
                data = json.loads(msg.data)
            except (ValueError, RecursionError):
                await close_ws(ws, b"invalid json", WSCloseCode.PROTOCOL_ERROR)
                break
            if not isinstance(data, dict):
                continue
            if data.get("type") in ("register", "connect"):
                if link:
                    continue
                link = await connect_managed(ws, data, peer)
                if link:
                    deadline.cancel()
                    hello.release()
                    settled()
                    continue
                failures += 1
                if failures >= 3:
                    await close_ws(ws, b"register_failed", WSCloseCode.POLICY_VIOLATION)
                    break
            elif link:
                await on_message(link, data)
    finally:
        deadline.cancel()
        OPEN_SOCKETS.discard(ws)
        if link and link in link.tunnel.links:
            link.tunnel.drop_link(link)
            note_link(link, "disconnected")
            broadcast_refresh()
    return ws


async def on_frame(tunnel: Tunnel, frame: bytes) -> None:
    if len(frame) < 17:
        return
    kind, sid, payload = frame[0], frame[1:17], frame[17:]
    if kind in (F_TCP_DATA, F_TCP_EOF):
        stream = tunnel.streams.get(sid)
        if stream:
            try:
                if kind == F_TCP_DATA:
                    tunnel.count(tx=len(payload))
                    stream.inbox.put(payload)
                else:
                    stream.inbox.put(EOF)
            except StreamClosed:
                stream.abort()
    elif kind == F_UDP_DATA:
        tunnel.udp_to_visitor(sid, payload)
    elif kind == F_WINDOW:
        target = tunnel.streams.get(sid) or tunnel.http.get(sid)
        if target:
            target.window.credit(int.from_bytes(payload[:4], "big"))
    elif kind in (F_HTTP_RES, F_HTTP_RES_END):
        exchange = tunnel.http.get(sid)
        if exchange:
            try:
                exchange.inbox.put(payload if kind == F_HTTP_RES else EOF)
            except StreamClosed:
                exchange.fail("receive window exceeded")


async def on_message(link: Link, data: Dict[str, Any]) -> None:
    tunnel, mtype = link.tunnel, data.get("type")
    if mtype == "tcp_close":
        stream = tunnel.streams.get(sid_bytes(data.get("stream_id")))
        if stream:
            stream.close_from_client()
    elif mtype == "udp_close":
        flow = tunnel.flows.get(sid_bytes(data.get("flow_id")))
        if flow:
            tunnel.close_flow(flow, notify=False)
    elif mtype == "http_head":
        exchange = tunnel.http.get(sid_bytes(data.get("id")))
        if exchange and not exchange.head.done():
            exchange.head.set_result(data)
    elif mtype == "http_error":
        exchange = tunnel.http.get(sid_bytes(data.get("id")))
        if exchange:
            exchange.fail(str(data.get("reason") or "upstream error"))
    elif mtype == "drain":
        link.draining = True
        link.tunnel.lost_at = time.monotonic()
    elif mtype == "log":
        tunnel.event("warning", link=link, message=str(data.get("message") or "")[:300])


# ===== 공개 HTTP 프록시 =====
# 키: (상태 코드, 막힌 곳, 다시 시도 버튼, {언어: (제목, 설명, 막힌 곳의 상태)})
ERRORS = {
    "no_route": (404, "service", False, {
        "ko": ("페이지를 찾을 수 없습니다", "이 주소에 연결된 서비스가 없습니다.\n주소를 다시 확인해 주세요.", "등록되지 않음"),
        "en": ("Page not found", "No service is connected to this address.\nCheck the address and try again.", "Not registered")}),
    "tunnel_down": (502, "service", True, {
        "ko": ("서비스가 오프라인 상태입니다", "{host}에서 응답이 없습니다.\n잠시 후 다시 시도해 주세요.", "오프라인"),
        "en": ("Service offline", "{host} is not responding.\nPlease try again in a moment.", "Offline")}),
    "forbidden": (403, "server", False, {
        "ko": ("접근할 수 없습니다", "이 주소에 접근할 권한이 없습니다.", "차단됨"),
        "en": ("Access denied", "You do not have permission to open this address.", "Blocked")}),
    "quota": (429, "server", False, {
        "ko": ("사용량을 초과했습니다", "이 주소에 정해진 사용량을 모두 썼습니다.\n나중에 다시 시도해 주세요.", "한도 초과"),
        "en": ("Quota exceeded", "This address has used up its bandwidth limit.\nPlease try again later.", "Over limit")}),
    "busy": (429, "server", True, {
        "ko": ("동시에 연 접속이 너무 많습니다", "이 IP에서 연 접속이 너무 많습니다.\n잠시 후 다시 시도해 주세요.", "한도 초과"),
        "en": ("Too many connections", "Too many connections are open from your IP address.\nPlease try again in a moment.", "Over limit")}),
    "bad_gateway": (502, "service", True, {
        "ko": ("서비스에 연결할 수 없습니다", "{host}에서 응답이 없습니다.\n잠시 후 다시 시도해 주세요.", "응답 없음"),
        "en": ("Service unreachable", "{host} is not responding.\nPlease try again in a moment.", "No response")}),
    "timeout": (504, "service", True, {
        "ko": ("응답 시간이 초과되었습니다", "{host}에서 제시간에 응답하지 않았습니다.\n잠시 후 다시 시도해 주세요.", "시간 초과"),
        "en": ("Timed out", "{host} took too long to respond.\nPlease try again in a moment.", "Timed out")}),
}
ERROR_WORDS = {
    "ko": {"BROWSER": "브라우저", "SERVER": "서버", "SERVICE": "서비스", "OK": "정상", "IDLE": "연결 안 함",
           "ERROR": "오류", "RETRY": "다시 시도"},
    "en": {"BROWSER": "Browser", "SERVER": "Server", "SERVICE": "Service", "OK": "Working", "IDLE": "Not contacted",
           "ERROR": "Error", "RETRY": "Try again"},
}


def error_page(key: str, lang: str) -> str:
    """오류 화면. 방문자마다 달라지는 {host}만 남겨 둔다."""
    code, where, retry, texts = ERRORS[key]
    title, text, note = texts[lang]
    words = ERROR_WORDS[lang]
    at_server = where == "server"
    values = {**words, "LANG": lang, "TITLE": title, "TEXT": text.replace("\n", "<br>"), "CODE": str(code),
              "SERVER_STATE": "bad" if at_server else "ok", "SERVER_NOTE": note if at_server else words["OK"],
              "SERVICE_STATE": "idle" if at_server else "bad", "SERVICE_NOTE": words["IDLE"] if at_server else note,
              "RETRY": f'<a href="">{words["RETRY"]}</a>' if retry else ""}
    with open(os.path.join(WEB_DIR, "error.html"), "r", encoding="utf-8") as f:
        return re.sub(r"{{(\w+)}}", lambda m: values[m.group(1)], f.read())


ERROR_PAGES = {(key, lang): error_page(key, lang) for key in ERRORS for lang in ERROR_WORDS}


def error_response(request: web.Request, key: str) -> web.Response:
    lang = "ko" if request.headers.get("Accept-Language", "").lower().startswith("ko") else "en"
    code, _, _, texts = ERRORS[key]
    headers = {"Cache-Control": "no-store"}
    if "text/html" in request.headers.get("Accept", ""):
        # Host 헤더는 방문자가 마음대로 보낼 수 있으므로 반드시 이스케이프한다
        page = ERROR_PAGES[key, lang].replace("{host}", html.escape(request.host[:255]))
        return web.Response(status=code, content_type="text/html", text=page, headers=headers)
    return web.Response(status=code, text=texts[lang][0], headers=headers)


def strip_admin_cookie(value: str) -> str:
    return "; ".join(p for p in (c.strip() for c in value.split(";"))
                     if p and p.split("=", 1)[0].strip() not in (ADMIN_SESSION_COOKIE, access.COOKIE))


def outgoing_headers(request: web.Request, ip: str) -> List[List[str]]:
    drop = HOP_BY_HOP_HEADERS | FORWARDING_HEADERS | access.PRIVATE_HEADERS | {
        h.strip().lower() for h in request.headers.get("Connection", "").split(",") if h.strip()}
    headers = []
    for key, value in request.headers.items():
        low = key.lower()
        if low in drop or low.replace("_", "-") in access.PRIVATE_HEADERS:  # 앱에 따라 _와 -를 같게 읽는다
            continue
        if low == "cookie":
            value = strip_admin_cookie(value)
            if not value:
                continue
        headers.append([key, value])
    headers += [["X-Forwarded-For", ip], ["X-Real-IP", ip], ["X-Forwarded-Host", request.host],
                ["X-Forwarded-Proto", "https" if request_is_https(request) else "http"]]
    if request.get("access_user"):
        headers.append([access.USER_HEADER, request["access_user"]])
    return headers


def visitor_headers(raw: Any) -> List[Tuple[str, str]]:
    pairs = [(str(k), str(v)) for k, v in raw or []]
    drop = HOP_BY_HOP_HEADERS | {h.strip().lower() for k, v in pairs if k.lower() == "connection"
                                 for h in v.split(",")}
    out = []
    for key, value in pairs:
        low = key.lower()
        if low in drop or "\n" in value or "\r" in value:
            continue
        # 터널 뒤의 앱이 상위 도메인 쿠키로 관리자 세션을 덮어쓰지 못하게 한다
        if low == "set-cookie" and value.split("=", 1)[0].strip() in (ADMIN_SESSION_COOKIE, access.COOKIE):
            continue
        out.append((key, value))
    return out


def wants_websocket(request: web.Request) -> bool:
    return (request.method == "GET" and request.headers.get("Upgrade", "").lower() == "websocket"
            and "upgrade" in request.headers.get("Connection", "").lower())


OPEN_REQUESTS: Dict[str, int] = {}  # IP별로 진행 중인 웹 요청과 웹소켓. 한 사람이 서버의 연결을 다 쓰지 못하게 한다


async def public_http_handler(request: web.Request, tunnel: Optional[Tunnel],
                              route: Optional[Dict[str, Any]]) -> web.StreamResponse:
    ip, started = client_ip(request), time.monotonic()
    if bot_ip_blocked(ip):
        return error_response(request, "forbidden")
    user_agent = request.headers.get("User-Agent", "")
    if ua_blocked(user_agent):
        note_suspicious(ip, f"ua:{request.path}", SCAN_THRESHOLD)
        ring_log(f"BOT BLOCK {ip} {request.method} {request.path[:120]} UA={user_agent[:120]}")
        return error_response(request, "forbidden")
    if tunnel is None:
        note_suspicious(ip, f"host:{request.host}{request.path}", SCAN_THRESHOLD)
        return error_response(request, "no_route")
    if tunnel_ip_blocked(ip, tunnel.sub) or not access_allowed(tunnel.sub):
        if country_blocked(ip, tunnel.sub):
            tunnel.event("http", ip=ip, method=request.method, host=request.host, path=request.path[:200],
                         status=403, ms=0, error="country_blocked")
        return error_response(request, "forbidden")
    if not tunnel.policy_ok():
        return error_response(request, "quota")
    gate = check_access(request, tunnel, route, ip)
    if gate is not None:
        tunnel.event("http", ip=ip, method=request.method, host=request.host, path=request.path[:200],
                     status=gate.status, ms=0)
        return gate
    if OPEN_REQUESTS.get(ip, 0) >= MAX_REQUESTS_PER_IP and not ipaddress.ip_address(ip).is_loopback:
        return error_response(request, "busy")
    OPEN_REQUESTS[ip] = OPEN_REQUESTS.get(ip, 0) + 1
    HISTORY.seen(tunnel.sub, ip)
    place = (ip, "http", request_hostname(request)[:253])
    seen = tunnel.enter(*place)
    try:
        return await answer_visitor(request, tunnel, route, ip, started, seen)
    finally:
        tunnel.leave(*place, seen)
        OPEN_REQUESTS[ip] -= 1
        if not OPEN_REQUESTS[ip]:
            del OPEN_REQUESTS[ip]


async def answer_visitor(request: web.Request, tunnel: Tunnel, route: Optional[Dict[str, Any]], ip: str,
                         started: float, seen: Presence) -> web.StreamResponse:
    request["presence"] = seen
    response, why = None, ""
    try:
        response = await serve_route(request, tunnel, route, ip)
    except asyncio.TimeoutError:
        response, why = error_response(request, "timeout"), "timeout"
    except (StreamClosed, ConnectionError, RuntimeError) as exc:
        response, why = error_response(request, "bad_gateway"), str(exc)
        logger.debug("proxy %s failed: %s", tunnel.label, exc)
    if route and why:
        tunnel.route_errors[route["id"]] = {"at": now_iso(), "reason": why[:200]}
    elif route:
        tunnel.route_errors.pop(route["id"], None)
    tunnel.event("http", ip=ip, method=request.method, host=request.host, path=request.path[:200],
                 status=response.status, ms=int((time.monotonic() - started) * 1000), **({"error": why} if why else {}))
    tunnel.requests[response.status // 100] = tunnel.requests.get(response.status // 100, 0) + 1
    if response.status == 404:
        note_suspicious(ip, f"404:{request.path}", SCAN_THRESHOLD)
    return response


HELLO_PAGE = """<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Tunneler</title><style>:root{color-scheme:light dark}body{margin:0;min-height:100vh;display:grid;
place-items:center;font:16px/1.6 system-ui,sans-serif}</style><main><h1>Hello from Tunneler</h1>
<p>이 주소의 경로가 정상으로 연결되었습니다.<br>This route works.</p></main>"""


async def serve_route(request: web.Request, tunnel: Tunnel, route: Optional[Dict[str, Any]], ip: str
                      ) -> web.StreamResponse:
    if route is None:
        return error_response(request, "no_route")
    service = route["service"]
    if service.startswith("http_status:"):
        return web.Response(status=int(service[12:]))
    if service == "hello_world":
        return web.Response(text=HELLO_PAGE, content_type="text/html")
    link = await tunnel.ready_link()
    if link is None:
        return error_response(request, "tunnel_down")
    # 컴퓨터가 갑자기 꺼지면 연결 여러 개가 차례로 끊긴다. 남은 연결을 만날 때까지 다시 보낸다
    for _ in range(MAX_LINKS_PER_REPLICA * 2):
        try:
            return await proxy_http(request, tunnel, link, ip, route)
        except (ConnectionLost, ConnectionError):
            # 앱이 응답하기 전에 연결이 끊겼다. 두 번 실행해도 안전한 요청만 다른 연결로 다시 보낸다
            if request.method not in ("GET", "HEAD", "OPTIONS") or request.can_read_body:
                raise
            following = await tunnel.ready_link(avoid=link)
            if following is None:
                raise
            link = following
    return error_response(request, "bad_gateway")


def request_target(request: web.Request) -> str:
    raw = request.raw_path
    return raw if raw.startswith("/") else request.rel_url.raw_path_qs or "/"


async def proxy_http(request: web.Request, tunnel: Tunnel, link: Link, ip: str, route: Dict[str, Any]
                     ) -> web.StreamResponse:
    exchange = HttpExchange(link, ip)
    tunnel.http[exchange.id] = exchange
    link.load += 1
    sid = str(uuid.UUID(bytes=exchange.id))
    upgrade = wants_websocket(request)
    has_body = request.can_read_body and not upgrade
    upload: Optional[asyncio.Task] = None
    finished = False
    response: Optional[web.StreamResponse] = None

    async def send_body(read) -> None:
        while True:
            chunk = await read(await exchange.window.wait())
            exchange.upload_at = time.monotonic()
            if not chunk:
                break
            exchange.window.available -= len(chunk)
            tunnel.count(rx=len(chunk))
            await link.send_frame(F_HTTP_REQ, exchange.id, chunk)
        await link.send_frame(F_HTTP_REQ_END, exchange.id)

    def start_upload(read) -> asyncio.Task:
        task = asyncio.create_task(send_body(read))
        task.add_done_callback(lambda t: t.cancelled() or t.exception())
        return task

    try:
        await link.send_json({"type": "http_open", "id": sid, "request": {
            "method": request.method, "path_qs": request_target(request), "headers": outgoing_headers(request, ip),
            "body": has_body, "upgrade": upgrade,
            "host": request.host, "service": route["service"], "options": route["options"]}})
        if has_body:
            upload = start_upload(request.content.read)
        started = time.monotonic()
        while not exchange.head.done():
            idle = time.monotonic() - max(started, exchange.upload_at)  # 업로드가 진행 중이면 기다린다
            if idle >= REQUEST_TIMEOUT:
                raise asyncio.TimeoutError
            await asyncio.wait({exchange.head}, timeout=REQUEST_TIMEOUT - idle)
        head = exchange.head.result()

        response = web.StreamResponse(status=int(head.get("status") or 502), reason=head.get("reason") or None)
        for key, value in visitor_headers(head.get("headers")):
            response.headers.add(key, value)
        switched = response.status == 101
        if switched:
            if not upgrade:
                raise StreamClosed("unexpected upgrade")
            exchange.switched = True
            request["presence"].sockets += 1
            response.headers["Connection"], response.headers["Upgrade"] = "Upgrade", "websocket"
            response.force_close()
        await response.prepare(request)
        if switched:
            feed = RawFeed(request.protocol)
            request.protocol.set_parser(feed)
            upload = start_upload(feed.read)
            # 어느 쪽이든 끝나면 연결 전체를 닫는다
            upload.add_done_callback(lambda _: exchange.inbox.finish())
        credit = 0
        while True:
            item = await exchange.inbox.get()
            if item is EOF:
                break
            if item is CLOSE:
                raise StreamClosed("response truncated")
            tunnel.count(tx=len(item))
            await response.write(item)
            credit += len(item)
            if credit >= RECV_WINDOW // 4 or (switched and not tunnel.policy_ok()):
                if not tunnel.policy_ok():
                    raise StreamClosed("policy")
                await link.send_frame(F_WINDOW, exchange.id, credit.to_bytes(4, "big"))
                credit = 0
        await response.write_eof()
        finished = not switched
        return response
    except (StreamClosed, ConnectionError, RuntimeError):
        if response is None or not response.prepared:
            raise
        if request.transport:  # 이미 본문을 보내던 중이면 잘린 응답임을 방문자가 알 수 있게 끊는다
            request.transport.close()
        return response
    finally:
        tunnel.http.pop(exchange.id, None)
        link.load -= 1
        if exchange.switched:
            request["presence"].sockets -= 1
        if upload:
            upload.cancel()
        if not finished:
            link.post_json({"type": "http_cancel", "id": sid})


# ===== 관리자 인증 =====
ADMIN_SESSIONS: Dict[str, Tuple[float, str]] = {}  # 쿠키의 해시 -> (끝나는 시각, 세션 키의 해시)


class LoginGuard:
    """같은 IP의 연속 실패를 점점 길게 막는다."""

    FREE, WINDOW, MAX_LOCK = 5, 900.0, 900.0

    def __init__(self, what: str = "LOGIN") -> None:
        self.what = what
        self.items: Dict[str, List[float]] = {}  # key -> [실패 수, 마지막 실패, 잠금 해제]

    @staticmethod
    def key(ip: str) -> str:
        obj = ipaddress.ip_address(ip)
        return str(ipaddress.ip_network(f"{ip}/64", strict=False)) if obj.version == 6 else ip

    def retry_after(self, ip: str) -> int:
        item = self.items.get(self.key(ip))
        return max(0, int(item[2] - time.monotonic() + 0.999)) if item else 0

    def fail(self, ip: str) -> None:
        now, key = time.monotonic(), self.key(ip)
        count = self.items[key][0] if key in self.items and now - self.items[key][1] < self.WINDOW else 0
        count += 1
        lock = 0.0 if count < self.FREE else min(self.MAX_LOCK, 15.0 * 2 ** (count - self.FREE))
        self.items[key] = [count, now, now + lock]
        ring_log(f"{self.what} FAIL from {ip} ({int(count)})")

    def success(self, ip: str) -> None:
        self.items.pop(self.key(ip), None)

    def prune(self) -> None:
        now = time.monotonic()
        for key in [k for k, v in self.items.items() if now - v[1] > self.WINDOW and v[2] < now]:
            del self.items[key]


class AdminGuard:
    """대시보드 로그인에 연속으로 실패한 IP를 막는다. 서버 명령이나 대시보드에서 풀 때까지 유지한다."""

    LIMIT, WINDOW, MAX_BLOCKS = 5, 86400.0, 5000

    def __init__(self, blocks: Dict[str, Any]) -> None:
        self.blocks = blocks  # 정책 파일에 저장된다
        self.fails: Dict[str, List[float]] = {}  # key -> [실패 수, 마지막 실패]

    def blocked(self, ip: str) -> bool:
        return LoginGuard.key(ip) in self.blocks

    def fail(self, ip: str) -> int:
        """실패를 세고 남은 횟수를 돌려준다. 0이면 차단했다."""
        now, key = time.monotonic(), LoginGuard.key(ip)
        count, last = self.fails.get(key, (0, now))
        count = int(count) + 1 if now - last < self.WINDOW else 1
        ring_log(f"ADMIN LOGIN FAIL from {ip} ({count})")
        if count < self.LIMIT:
            self.fails[key] = [count, now]
            return self.LIMIT - count
        self.fails.pop(key, None)
        while len(self.blocks) >= self.MAX_BLOCKS:
            del self.blocks[min(self.blocks, key=lambda k: self.blocks[k]["at"])]
        self.blocks[key] = {"at": now_iso()}
        save_state()
        ring_log(f"ADMIN LOGIN BLOCK {key} after {count} failures")
        broadcast_refresh()
        return 0

    def success(self, ip: str) -> None:
        self.fails.pop(LoginGuard.key(ip), None)

    def release(self, ip: str) -> bool:
        """IP 또는 목록에 보이는 IPv6 대역의 차단을 푼다."""
        key = ip if "/" in ip else LoginGuard.key(ip)
        self.fails.pop(key, None)
        if self.blocks.pop(key, None) is None:
            return False
        save_state()
        return True

    def prune(self) -> None:
        now = time.monotonic()
        for key in [k for k, v in self.fails.items() if now - v[1] > self.WINDOW]:
            del self.fails[key]


LOGIN_GUARD = AdminGuard(STATE["login_blocks"])
TWO_FACTOR = TwoFactor(STATE["two_factor"])


def login_block_items() -> List[Dict[str, Any]]:
    items = [{"ip": ip, "country": country_of(ip), "at": v["at"]} for ip, v in LOGIN_GUARD.blocks.items()]
    return sorted(items, key=lambda i: i["at"], reverse=True)[:500]


TURN_GUARD = LoginGuard("TURN API")


def credentials_ok(user: str, password: str) -> bool:
    if not ADMIN_USER or not ADMIN_PASS:
        return False
    user_ok = hmac.compare_digest(user.encode("utf-8"), ADMIN_USER.encode("utf-8"))
    pass_ok = hmac.compare_digest(password.encode("utf-8"), ADMIN_PASS.encode("utf-8"))
    return user_ok and pass_ok


def session_key(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


def sent_session_key(request: web.Request) -> str:
    """대시보드가 보낸 세션 키. 브라우저의 WebSocket은 헤더를 붙일 수 없어 하위 프로토콜 이름으로 보낸다."""
    if request.path == "/admin_ws":
        offered = [p.strip() for p in request.headers.get("Sec-WebSocket-Protocol", "").split(",")]
        return offered[1] if len(offered) == 2 and offered[0] == ADMIN_WS_PROTOCOL else ""
    return request.headers.get("X-Tunneler-Key", "")


def admin_session_valid(request: web.Request, cookie_only: bool = False) -> bool:
    """쿠키는 포트를 가리지 않아 같은 주소의 TCP 포트에 있는 앱에도 전달된다. 그래서 대시보드의 저장소에만 있는
    세션 키를 함께 확인한다. 비밀이 없는 화면 틀만 쿠키로 보여 준다."""
    token = request.cookies.get(ADMIN_SESSION_COOKIE, "")
    if not token:
        return False
    cookie, now = session_key(token), time.time()
    expires, key = ADMIN_SESSIONS.get(cookie, (0.0, ""))
    if expires <= now:
        ADMIN_SESSIONS.pop(cookie, None)
        return False
    if cookie_only:
        return True
    if not hmac.compare_digest(session_key(sent_session_key(request)), key):
        return False
    ADMIN_SESSIONS[cookie] = (now + ADMIN_SESSION_TTL, key)
    return True


def basic_auth_ok(request: web.Request) -> bool:
    auth = request.headers.get("Authorization", "")
    # 2차 인증을 켜면 비밀번호만으로는 읽기 전용 지표(/metrics)만 볼 수 있다
    if not auth.startswith("Basic ") or (TWO_FACTOR.enabled and request.path != "/metrics"):
        return False
    ip = client_ip(request)
    if LOGIN_GUARD.blocked(ip):
        return False
    try:
        user, password = base64.b64decode(auth[6:]).decode("utf-8").split(":", 1)
    except ValueError:
        return False
    if credentials_ok(user, password):
        if not TWO_FACTOR.enabled:  # 비밀번호를 아는 사람이 6자리 번호의 실패 횟수를 지우지 못하게 한다
            LOGIN_GUARD.success(ip)
        return True
    LOGIN_GUARD.fail(ip)
    return False


def require_admin(handler):
    @functools.wraps(handler)
    async def wrapper(request: web.Request):
        if not admin_ip_ok(client_ip(request)):
            return web.json_response({"ok": False, "reason": "forbidden_by_ip"}, status=403)
        if admin_session_valid(request) or basic_auth_ok(request):
            return await handler(request)
        return web.json_response({"ok": False, "reason": "unauthorized"}, status=401)
    return wrapper


# ===== 요청 분류 =====
def is_ip_literal(host: str) -> bool:
    return normalize_ip(host) is not None


def request_hostname(request: web.Request) -> str:
    host = request.host.strip().lower()
    host = host.split("]")[0] + "]" if host.startswith("[") else host.split(":")[0]
    return host.rstrip(".")


def same_origin(request: web.Request) -> bool:
    """터널 페이지 등 다른 출처에서 관리자 쿠키로 요청하는 것을 막는다."""
    if request.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
        return False
    origin = request.headers.get("Origin")
    if origin is None:
        return True
    try:
        return (urlsplit(origin).hostname or "") == (urlsplit("//" + request.host).hostname or "?")
    except ValueError:
        return False


ADMIN_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                               "img-src 'self' data:; connect-src 'self' ws: wss:; form-action 'self'; "
                               "base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def find_route(host: str, target: str) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """대시보드 주소는 와일드카드 경로에 걸려도 넘기지 않는다. 넘기면 대시보드와 클라이언트 연결이 모두 막힌다."""
    return (None, None) if host in DASHBOARD_HOSTS else ROUTES.match(host, target)


@web.middleware
async def gateway(request: web.Request, handler):
    host = request_hostname(request)
    tunnel_id, route = find_route(host, request_target(request))
    if tunnel_id and tunnel_id in TUNNELS:
        return await public_http_handler(request, TUNNELS[tunnel_id], route)
    if request.path == "/_ws":
        return await handler(request)
    if BASE_DOMAIN and host.endswith("." + BASE_DOMAIN):  # 등록되지 않은 주소에서 관리 화면을 보여 주지 않는다
        return await public_http_handler(request, None, None)

    unsafe = request.method not in ("GET", "HEAD", "OPTIONS")
    if (unsafe or request.path == "/admin_ws") and not same_origin(request):
        ring_log(f"ADMIN REJECT cross-origin {client_ip(request)} {request.method} {request.path}")
        return web.json_response({"ok": False, "reason": "cross_origin"}, status=403)
    if unsafe and request.path.startswith("/api/"):
        ring_log(f"ADMIN {client_ip(request)} {request.method} {request.path}")
    try:
        response = await handler(request)
    except web.HTTPException as exc:
        exc.headers.update(ADMIN_HEADERS)
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        logger.warning("잘못된 관리 요청 %s %r: %r", request.method, request.path, exc)
        return web.json_response({"ok": False, "reason": "bad_request"}, status=400)
    if not response.prepared:
        response.headers.update(ADMIN_HEADERS)
        if not request.path.startswith("/assets/"):
            response.headers["Cache-Control"] = "no-store"
    return response


# ===== 대시보드 실시간 전송 =====
class AdminFeed:
    """느린 대시보드 하나가 서버 메모리를 쓰지 않도록 전송 큐를 제한한다."""

    def __init__(self, ws: web.WebSocketResponse):
        self.ws = ws
        self.watch = ""  # 실시간 로그를 보고 있는 터널
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=256)

    def put(self, payload: str) -> None:
        with contextlib.suppress(asyncio.QueueFull):
            self.queue.put_nowait(payload)

    async def run(self) -> None:
        with contextlib.suppress(ConnectionError, RuntimeError):
            while True:
                await self.ws.send_str(await self.queue.get())


RELEASES = "https://github.com/rhkr8521/Tunneler/releases/"
ADMIN_FEEDS: Set[AdminFeed] = set()
WATCHED: Set[str] = set()
BW_HISTORY: Deque[Dict[str, Any]] = deque(maxlen=180)
_refresh_wanted = False


def broadcast(event: Dict[str, Any]) -> None:
    if ADMIN_FEEDS:
        payload = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
        for feed in ADMIN_FEEDS:
            feed.put(payload)


def broadcast_refresh() -> None:
    """변경이 몰려도 한 번만 보내도록 표시만 해 둔다."""
    global _refresh_wanted
    _refresh_wanted = True


def snapshot() -> Dict[str, Any]:
    now = time.time()
    return {
        "ok": True, "version": APP_VERSION, "update": UPDATE.snapshot(), "base_domain": BASE_DOMAIN,
        "tcp_range": [TCP_START, TCP_END], "udp_range": [UDP_START, UDP_END],
        "admin_ip_allow": STATE["admin_ip_allow"], "access_schedules": STATE["access_schedules"],
        "bot_blocking": STATE["bot_blocking"],
        "bot_flags": [{"ip": ip, "country": country_of(ip), "reason": m["reason"], "until": int(m["expires_at"])}
                      for ip, m in sorted(BOT_IP_FLAGS.items()) if m["expires_at"] > now][:500],
        "registration_alerts": [{**a, "country": country_of(a["peer_ip"])}
                                for a in STATE["registration_alerts"][-REGISTRATION_ALERT_LIMIT:]],
        "blocked": len(STATE["tunnel_ip_deny"]), "blocks_rev": _blocks_rev, "login_blocks": login_block_items(), "two_factor": TWO_FACTOR.enabled,
        "country_rule": STATE["country_rule"], "geo": GEO.snapshot(),
        "turn": TURN.snapshot(), "access": ACCESS.snapshot(), "https": https_status(),
        "cloudflare": CLOUDFLARE.snapshot(),
        "tunnels": [managed_payload(t) for t in TUNNELS.values()],
    }


UPDATE = UpdateCheck(APP_VERSION, os.getenv("RELEASES_URL", "") or RELEASES, os.getenv("UPDATE_CHECK", "").strip().lower() != "off",
                     broadcast_refresh, lambda line: ring_log(line))


def watch_tunnel(feed: AdminFeed, tunnel_id: str) -> None:
    feed.watch = tunnel_id if tunnel_id in STATE["managed_tunnels"] else ""
    WATCHED.clear()
    WATCHED.update(f.watch for f in ADMIN_FEEDS if f.watch)
    if feed.watch:
        feed.put(json.dumps({"kind": "events", "tunnel": feed.watch, "items": list(TUNNELS[feed.watch].events)},
                            ensure_ascii=False))


@require_admin
async def admin_ws(request: web.Request) -> web.WebSocketResponse:
    ws = web.WebSocketResponse(heartbeat=15.0, max_msg_size=64 * 1024, timeout=3.0, protocols=(ADMIN_WS_PROTOCOL,))
    await ws.prepare(request)
    OPEN_SOCKETS.add(ws)
    feed = AdminFeed(ws)
    try:
        await ws.send_json({"kind": "logs", "lines": list(LOG_RING)})
        await ws.send_json({"kind": "bandwidth_history", "items": list(BW_HISTORY)})
        await ws.send_json({"kind": "snapshot", "snapshot": snapshot(), "me": client_ip(request)})
        ADMIN_FEEDS.add(feed)
        sender = spawn(feed.run())
        try:
            async for msg in ws:
                if msg.type == WSMsgType.TEXT:
                    with contextlib.suppress(ValueError, AttributeError):
                        watch_tunnel(feed, str(json.loads(msg.data).get("watch") or ""))
        finally:
            sender.cancel()
    except (ConnectionError, RuntimeError):
        pass
    finally:
        ADMIN_FEEDS.discard(feed)
        watch_tunnel(feed, "")
        OPEN_SOCKETS.discard(ws)
    return ws


# ===== 화면 =====
def load_page(name: str) -> str:
    with open(os.path.join(WEB_DIR, name), "r", encoding="utf-8") as f:
        text = f.read()
    digest = hashlib.sha256()
    for asset in ("app.css", "app.js", "login.js", "signout.js"):
        with open(os.path.join(WEB_DIR, asset), "rb") as f:
            digest.update(f.read())
    return text.replace("{{ASSET}}", digest.hexdigest()[:12]).replace("{{VERSION}}", APP_VERSION)


PAGES = {name: load_page(name) for name in ("login.html", "dashboard.html", "access.html", "signout.html")}


def admin_page(name: str) -> web.Response:
    return web.Response(text=PAGES[name].replace("{{YEAR}}", str(datetime.date.today().year)), content_type="text/html")


async def asset(request: web.Request) -> web.StreamResponse:
    name = request.match_info["name"]
    if name not in ("app.css", "app.js", "login.js", "signout.js", "favicon.svg"):
        raise web.HTTPNotFound()
    response = web.FileResponse(os.path.join(WEB_DIR, name))
    response.headers["Cache-Control"] = "public, max-age=31536000, immutable" if request.query else "no-cache"
    return response


def load_client_files() -> Dict[str, bytes]:
    """설치 명령이 내려받는 클라이언트. 서버와 같은 버전이 나가도록 서버가 직접 제공한다."""
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (os.path.join(here, "client"), os.path.join(here, "..", "client")):
        ui = next((p for p in (os.path.join(here, "ui.sh"), os.path.join(here, "..", "packaging", "common", "ui.sh"))
                   if os.path.exists(p)), "")
        try:
            files = {}
            for name in ("client.py", "requirements.txt", "service.sh", "tunneler-client", "install.sh", "install.ps1", "run.py"):
                with open(os.path.join(base, name), "rb") as f:
                    files[name] = f.read()
            with open(ui, "rb") as f:
                files["ui.sh"] = f.read()
            files["VERSION"] = (APP_VERSION + "\n").encode()
            return files
        except OSError:
            continue
    return {}


CLIENT_FILES = load_client_files()


def client_archive() -> bytes:
    names = [n for n in CLIENT_FILES if not n.startswith(("install.", "run."))]
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as archive:
        for name in names:
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(CLIENT_FILES[name]), 0o644
            archive.addfile(info, io.BytesIO(CLIENT_FILES[name]))
    return out.getvalue()


CLIENT_ARCHIVES = {"client.tar.gz": client_archive()} if CLIENT_FILES else {}
WINDOWS_SETUP = os.path.join(DATA_DIR, "TunnelerSetup.exe")  # 인터넷이 막힌 곳에서는 여기에 직접 넣어 둔다


async def windows_setup(request: web.Request) -> web.StreamResponse:
    """Windows 설치 프로그램. 서버와 같은 버전의 배포 파일로 보낸다."""
    if os.path.exists(WINDOWS_SETUP):
        return web.FileResponse(WINDOWS_SETUP, headers={"Content-Type": "application/octet-stream"})
    release = f"download/v{APP_VERSION}" if re.fullmatch(r"\d+\.\d+\.\d+", APP_VERSION) else "latest/download"
    raise web.HTTPFound(f"{RELEASES}{release}/TunnelerSetup.exe")


async def client_download(request: web.Request) -> web.Response:
    """설치 스크립트와 클라이언트. 비밀 정보가 없으므로 로그인 없이 받을 수 있다."""
    name = request.path[1:]
    if name in CLIENT_ARCHIVES:
        return web.Response(body=CLIENT_ARCHIVES[name], content_type="application/octet-stream")
    if name not in CLIENT_FILES:
        raise web.HTTPNotFound()
    https, host = public_origin(request)
    if not re.fullmatch(r"[A-Za-z0-9.\[\]:_-]+", host):
        raise web.HTTPBadRequest()
    body = CLIENT_FILES[name].replace(b"\xef\xbb\xbf", b"").replace(b"{{ORIGIN}}", f"{'https' if https else 'http'}://{host}".encode())
    return web.Response(body=body, content_type="text/plain", charset="utf-8")


async def index(request: web.Request) -> web.Response:
    raise web.HTTPFound("/dashboard")


async def login_page(request: web.Request) -> web.Response:
    if not admin_ip_ok(client_ip(request)):
        return error_response(request, "forbidden")
    return admin_page("login.html")


async def dashboard_page(request: web.Request) -> web.Response:
    if not admin_ip_ok(client_ip(request)):
        return error_response(request, "forbidden")
    if not admin_session_valid(request, cookie_only=True) and not basic_auth_ok(request):
        raise web.HTTPFound("/login")
    return admin_page("dashboard.html")


async def api_login(request: web.Request) -> web.Response:
    ip = client_ip(request)
    if not admin_ip_ok(ip):
        return web.json_response({"ok": False, "reason": "forbidden_by_ip"}, status=403)
    if not ADMIN_USER or not ADMIN_PASS:
        return web.json_response({"ok": False, "reason": "admin_not_configured"}, status=500)
    body = await request.json()
    if LOGIN_GUARD.blocked(ip):
        return fail("ip_blocked", 403, ip=ip)
    reason, code = "", str(body.get("code") or "").strip()
    if not credentials_ok(str(body.get("username") or "").strip(), str(body.get("password") or "")):
        reason = "invalid_credentials"
    elif TWO_FACTOR.enabled:
        if not code:
            return fail("code_required", 401)
        if not TWO_FACTOR.check(code):
            reason = "invalid_code"
    if reason:
        left = LOGIN_GUARD.fail(ip)
        return fail(reason, 401, left=left) if left else fail("ip_blocked", 403, ip=ip)
    LOGIN_GUARD.success(ip)
    if TWO_FACTOR.enabled:
        save_state()  # 쓴 번호를 기억해 다시 쓰지 못하게 한다
    token, key = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    ADMIN_SESSIONS[session_key(token)] = (time.time() + ADMIN_SESSION_TTL, session_key(key))
    ring_log(f"ADMIN LOGIN {ip}")
    response = web.json_response({"ok": True, "key": key})
    response.set_cookie(ADMIN_SESSION_COOKIE, token, max_age=ADMIN_SESSION_TTL, httponly=True,
                        samesite="Lax", secure=request_is_https(request), path="/")
    return response


async def api_logout(request: web.Request) -> web.Response:
    ADMIN_SESSIONS.pop(session_key(request.cookies.get(ADMIN_SESSION_COOKIE, "")), None)
    response = web.json_response({"ok": True})
    response.del_cookie(ADMIN_SESSION_COOKIE, path="/")
    return response


# ===== 관리 API =====
def ok(**data: Any) -> web.Response:
    return web.json_response({"ok": True, **data})


def fail(reason: str, status: int = 400, **data: Any) -> web.Response:
    return web.json_response({"ok": False, "reason": reason, **data}, status=status)


@require_admin
async def api_session(request: web.Request) -> web.Response:
    return ok()


@require_admin
async def api_snapshot(request: web.Request) -> web.Response:
    return web.json_response(snapshot())


@require_admin
async def api_set_ip_allow(request: web.Request) -> web.Response:
    body = await request.json()
    allow, bad = split_rules(body.get("allow"))
    if bad:
        return fail("bad_rule", items=bad)
    me = client_ip(request)
    if allow and not ip_matches(me, allow):
        return fail("would_lock_out", 409, ip=me)
    STATE["admin_ip_allow"] = allow
    save_state()
    broadcast_refresh()
    return ok(admin_ip_allow=allow)


@require_admin
async def api_logs_clear(request: web.Request) -> web.Response:
    LOG_RING.clear()
    broadcast({"kind": "logs", "lines": []})
    return ok()


@require_admin
async def api_schedule_set(request: web.Request) -> web.Response:
    sub = request.match_info.get("sub")
    items, bad = normalize_schedules(await request.json())
    if bad:
        return fail("bad_schedule", items=bad)
    if sub:
        if items:
            STATE["per_tunnel_schedules"][sub] = items
        else:
            STATE["per_tunnel_schedules"].pop(sub, None)
    else:
        STATE["access_schedules"] = items
    save_state()
    ring_log(f"ADMIN updated schedule {sub or 'global'}: {len(items)} rules")
    broadcast_refresh()
    return ok(items=items)


@require_admin
async def api_schedule_get(request: web.Request) -> web.Response:
    sub = request.match_info["sub"]
    return ok(sub=sub, items=STATE["per_tunnel_schedules"].get(sub) or [])


def drop_blocked_ips() -> int:
    for t in TUNNELS.values():  # 막은 사람은 "지금 접속 중"에서 바로 뺀다
        for key in [k for k in t.present if tunnel_ip_blocked(k[0], t.sub)]:
            del t.present[key]
    return sum(t.disconnect_ip(ip) for t in list(TUNNELS.values()) for ip in t.visitor_ips()
               if tunnel_ip_blocked(ip, t.sub))


# 막는 규칙은 문자열 목록으로 두고(빠르게 비교한다), 메모와 차단한 때는 deny_notes에 따로 둔다
def deny_items(sub: str = "") -> List[Dict[str, Any]]:
    """차단한 IP. sub가 비어 있으면 모든 터널에 적용되는 것. 최근에 막은 것이 앞에 온다."""
    rules = (STATE["per_tunnel_ip_deny"].get(sub) or []) if sub else STATE["tunnel_ip_deny"]
    notes = STATE["deny_notes"].get(sub) or {}
    items = [{"ip": rule, "country": country_of(rule), "note": "", "at": "", **(notes.get(rule) or {})} for rule in rules]
    return sorted(items, key=lambda i: i["at"], reverse=True)


_blocks_rev = 0  # 차단 목록이 바뀔 때마다 늘어난다. 목록 자체는 길 수 있어 화면이 필요한 쪽만 읽어 간다


def set_deny(sub: str, rules: Set[str], notes: Dict[str, Any]) -> None:
    global _blocks_rev
    _blocks_rev += 1
    if not sub:
        STATE["tunnel_ip_deny"] = sorted(rules)
    elif rules:
        STATE["per_tunnel_ip_deny"][sub] = sorted(rules)
    else:
        STATE["per_tunnel_ip_deny"].pop(sub, None)
    notes = {rule: notes[rule] for rule in notes if rule in rules}
    if notes:
        STATE["deny_notes"][sub] = notes
    else:
        STATE["deny_notes"].pop(sub, None)
    save_state()


def deny_rules(sub: str) -> Tuple[Set[str], Dict[str, Any]]:
    return (set((STATE["per_tunnel_ip_deny"].get(sub) or []) if sub else STATE["tunnel_ip_deny"]),
            dict(STATE["deny_notes"].get(sub) or {}))


@require_admin
async def api_blocks(request: web.Request) -> web.Response:
    """차단 목록 한 쪽. 검색은 IP, 메모, 국가 코드에서 찾는다."""
    sub, search = request.match_info.get("sub", ""), request.query.get("search", "").strip().lower()
    size = min(max(int(request.query.get("page_size") or 20), 1), 200)
    items = [i for i in deny_items(sub) if not search or search in f"{i['ip']} {i['country']} {i['note']}".lower()]
    pages = max(1, (len(items) + size - 1) // size)
    page = min(max(int(request.query.get("page") or 1), 1), pages)
    return ok(items=items[(page - 1) * size:page * size], total=len(items), page=page, pages=pages)


@require_admin
async def api_block(request: web.Request) -> web.Response:
    """IP를 막거나(add), 풀거나(remove), 메모를 바꾼다(note)."""
    sub, action, body = request.match_info.get("sub", ""), request.match_info["action"], await request.json()
    if sub and sub not in STATE["managed_tunnels"]:
        return fail("not_found", 404)
    ips, bad = split_rules(body.get("ips"))
    if bad or not ips:
        return fail("bad_rule", items=bad)
    note = re.sub(r"\s+", " ", str(body.get("note") or "")).strip()[:200]
    rules, notes = deny_rules(sub)
    if action == "remove":
        rules -= set(ips)
    elif action == "note":
        for ip in rules.intersection(ips):
            notes[ip] = {**(notes.get(ip) or {"at": ""}), "note": note}
    else:
        if len(rules.union(ips)) > MAX_DENY_RULES:
            return fail("too_many_rules")
        for ip in ips:
            notes[ip] = {"at": notes[ip]["at"] if ip in rules and ip in notes else now_iso(),
                         "note": note or (notes.get(ip) or {}).get("note", "")}
        rules |= set(ips)
    set_deny(sub, rules, notes)
    closed = drop_blocked_ips() if action == "add" else 0
    if action != "note":
        ring_log(f"ADMIN {'blocked' if action == 'add' else 'unblocked'} {', '.join(ips[:5])}"
                 f"{f' and {len(ips) - 5} more' if len(ips) > 5 else ''} on {sub or 'all tunnels'} closed={closed}")
    broadcast_refresh()
    return ok(count=len(ips), closed=closed, blocks_me=action == "add" and ip_matches(client_ip(request), ips))


@require_admin
async def api_countries_get(request: web.Request) -> web.Response:
    return ok(codes=COUNTRY_CODES)


@require_admin
async def api_countries_set(request: web.Request) -> web.Response:
    sub, body = request.match_info.get("sub"), await request.json()
    mode, countries = str(body.get("mode") or ""), body.get("countries") or []
    if sub and sub not in STATE["managed_tunnels"]:
        return fail("not_found", 404)
    if mode not in (("inherit", "off", "deny", "allow") if sub else ("off", "deny", "allow")):
        return fail("bad_country_rule")
    if not isinstance(countries, list) or any(c not in COUNTRY_CODES for c in countries):
        return fail("bad_country_rule")
    active = mode in ("deny", "allow")
    if active and not countries:
        return fail("no_country")
    if active:
        try:
            await GEO.ensure()
        except GeoError as exc:
            return fail("geo_unavailable", 502, detail=str(exc))
    rule = {"mode": mode, "countries": sorted(set(countries)) if active else []}
    if not sub:
        STATE["country_rule"] = rule
    elif mode == "inherit":
        STATE["per_tunnel_countries"].pop(sub, None)
    elif sub in STATE["managed_tunnels"]:  # 내려받는 동안 터널이 삭제되었을 수 있다
        STATE["per_tunnel_countries"][sub] = rule
    save_state()
    closed = drop_blocked_ips()
    ring_log(f"ADMIN updated country rule {sub or 'global'}: {mode} {len(rule['countries'])} closed={closed}")
    broadcast_refresh()
    me = client_ip(request)
    return ok(rule=rule, closed=closed, blocks_me=country_blocked(me, sub or ""))


@require_admin
async def api_set_bot_blocking(request: web.Request) -> web.Response:
    STATE["bot_blocking"] = normalized_bot_blocking(await request.json())
    save_state()
    ring_log(f"ADMIN updated bot blocking enabled={STATE['bot_blocking']['enabled']}")
    broadcast_refresh()
    return ok(bot_blocking=STATE["bot_blocking"])


@require_admin
async def api_bot_unblock(request: web.Request) -> web.Response:
    ip = str((await request.json()).get("ip") or "").strip()
    if BOT_IP_FLAGS.pop(ip, None) is None:
        return fail("not_found", 404)
    ring_log(f"ADMIN cleared bot flag {ip}")
    broadcast_refresh()
    return ok()


@require_admin
async def api_login_unblock(request: web.Request) -> web.Response:
    ip = str((await request.json()).get("ip") or "").strip()
    if not LOGIN_GUARD.release(ip):
        return fail("not_found", 404)
    ring_log(f"ADMIN released login block {ip}")
    broadcast_refresh()
    return ok()


# ===== 서버에서 쓰는 관리 명령 (admin_cli.py) =====
# DATA_DIR/control.sock으로만 받는다. 파일 권한 때문에 서비스 계정과 root만 연결할 수 있다.
def sign_out_everyone() -> None:
    ADMIN_SESSIONS.clear()
    for feed in list(ADMIN_FEEDS):
        spawn(close_ws(feed.ws, b"signed_out"))


async def control_2fa(request: web.Request) -> web.Response:
    action = request.match_info.get("action", "status")
    if action == "begin":
        return ok(**TWO_FACTOR.begin(ADMIN_USER, BASE_DOMAIN))
    if action == "confirm":
        if not TWO_FACTOR.confirm(str((await request.json()).get("code") or "")):
            return fail("invalid_code")
        save_state()
        sign_out_everyone()
        ring_log("TWO-FACTOR ENABLED from the server command")
        broadcast_refresh()
    elif action == "disable" and TWO_FACTOR.disable():
        save_state()
        ring_log("TWO-FACTOR DISABLED from the server command")
        broadcast_refresh()
    return ok(enabled=TWO_FACTOR.enabled)


def block_list() -> List[Dict[str, Any]]:
    """지금 막고 있는 모든 IP. 종류는 login, global, tunnel, bot."""
    items = [{"kind": "login", "tunnel": "", "note": "", **i} for i in login_block_items()]
    items += [{"kind": "global", "tunnel": "", **i} for i in deny_items()]
    for sub in STATE["per_tunnel_ip_deny"]:
        name = TUNNELS[sub].label if sub in TUNNELS else sub
        items += [{"kind": "tunnel", "tunnel": name, "sub": sub, **i} for i in deny_items(sub)]
    now = time.time()
    return items + [{"ip": ip, "country": country_of(ip), "kind": "bot", "tunnel": "", "note": "", "at": ""}
                    for ip, m in BOT_IP_FLAGS.items() if m["expires_at"] > now]


async def control_turn(request: web.Request) -> web.Response:
    return ok(running=TURN.running, error=TURN.error, conflict=TURN.conflict,
              ports=[TURN.port, TURN.tls_port if TURN.tls else 0] if TURN.running else [])


async def control_blocked(request: web.Request) -> web.Response:
    return ok(items=block_list())


async def control_unblock(request: web.Request) -> web.Response:
    """IP 하나의 차단을 모두 푼다. 더 넓은 대역 규칙은 지우지 않고 still로 알려 준다."""
    rules, bad = split_rules([(await request.json()).get("ip")])
    if bad or not rules:
        return fail("bad_rule")
    ip, removed, still = rules[0], [], []
    login_key = ip if "/" in ip else LoginGuard.key(ip)
    for item in block_list():
        if item["ip"] == ip or (item["kind"] == "login" and item["ip"] == login_key):
            removed.append(item)
            if item["kind"] == "login":
                LOGIN_GUARD.release(item["ip"])
            elif item["kind"] == "bot":
                BOT_IP_FLAGS.pop(ip, None)
            else:
                sub = item.get("sub", "")
                kept, notes = deny_rules(sub)
                set_deny(sub, kept - {ip}, notes)
        elif "/" not in ip and "/" in item["ip"] and ip_matches(ip, [item["ip"]]):
            still.append(item)
    LOGIN_GUARD.success(ip.split("/")[0])
    if removed:
        ring_log(f"UNBLOCKED {ip} from the server command")
        broadcast_refresh()
    return ok(removed=removed, still=still)


async def start_control() -> Optional[web.AppRunner]:
    app = web.Application()
    app.router.add_get("/2fa", control_2fa)
    app.router.add_post("/2fa/{action:begin|confirm|disable}", control_2fa)
    app.router.add_get("/blocked", control_blocked)
    app.router.add_get("/turn", control_turn)
    app.router.add_post("/unblock", control_unblock)
    runner, path = web.AppRunner(app, access_log=None), os.path.join(DATA_DIR, "control.sock")
    await runner.setup()
    mask = os.umask(0o177)
    try:
        await web.UnixSite(runner, path).start()
    except (OSError, NotImplementedError) as exc:
        logger.error("관리 명령용 소켓을 열 수 없습니다: %s", exc)
        await runner.cleanup()
        return None
    finally:
        os.umask(mask)
    return runner


@require_admin
async def api_alerts_clear(request: web.Request) -> web.Response:
    STATE["registration_alerts"] = []
    save_state()
    broadcast_refresh()
    return ok()


@require_admin
async def api_usage_all(request: web.Request) -> web.Response:
    sub = request.query.get("sub", "").strip()
    if not sub:
        return fail("no_sub")
    return ok(daily=usage_slice(sub, "daily", 30), weekly=usage_slice(sub, "weekly", 20),
              monthly=usage_slice(sub, "monthly", 12), current=current_usage(sub),
              limits=STATE["per_tunnel_limits"].get(sub) or {})


@require_admin
async def api_limits_get(request: web.Request) -> web.Response:
    sub = request.match_info["sub"]
    return ok(sub=sub, limits=STATE["per_tunnel_limits"].get(sub) or {})


@require_admin
async def api_limits_set(request: web.Request) -> web.Response:
    sub, body = request.match_info["sub"], await request.json()
    limits = {p: max(0, int(body.get(p) or 0)) for p in ("daily", "weekly", "monthly")}
    if any(limits.values()):
        STATE["per_tunnel_limits"][sub] = limits
    else:
        STATE["per_tunnel_limits"].pop(sub, None)
    save_state()
    if sub in TUNNELS:
        TUNNELS[sub].policy_ok(fresh=True)
    ring_log(f"ADMIN set limits for {sub}: {limits}")
    broadcast_refresh()
    return ok(sub=sub, limits=limits)


def query_int(request: web.Request, name: str, default: int, low: int, high: int) -> int:
    return max(low, min(high, int(request.query.get(name) or default)))


@require_admin
async def api_client_history(request: web.Request) -> web.Response:
    sub, date = request.match_info["sub"], request.query.get("date", "").strip()
    search = request.query.get("search", "").strip().lower()
    items, total, pages, page = await HISTORY.visitors(
        sub, query_int(request, "days", 30, 1, 3650), date, search, query_int(request, "page", 1, 1, 1 << 31),
        query_int(request, "page_size", 12, 1, 100))
    rules, _ = deny_rules(sub)
    for item in items:
        item["country"], item["blocked"] = country_of(item["ip"]), item["ip"] in rules
    return ok(sub=sub, date=date or None, search=search, items=items, total=total, pages=pages, page=page)


@require_admin
async def api_history(request: web.Request) -> web.Response:
    """달력에 쓸 한 달의 날짜별 수와, 고른 날짜에 접속한 IP"""
    today = datetime.date.today()
    try:
        day = datetime.date.fromisoformat(request.query.get("date") or today.isoformat())
        month = datetime.date.fromisoformat((request.query.get("month") or day.isoformat()[:7]) + "-01")
    except ValueError:
        return fail("bad_date")
    countries = [c for c in request.query.get("countries", "").split(",") if c][:300]
    wanted = request.query.get("tunnel", ""), request.query.get("search", "").strip().lower()[:64], countries
    days = await HISTORY.month(month.isoformat()[:7], *wanted)
    items, pages, page = await HISTORY.on_day(day.isoformat(), *wanted, query_int(request, "page", 1, 1, 1 << 31), 20)
    total = days.get(day.isoformat()) if day.isoformat()[:7] == month.isoformat()[:7] else None
    if total is None:
        total = (await HISTORY.month(day.isoformat()[:7], *wanted)).get(day.isoformat(), {"ips": 0, "visits": 0})
    for item in items:
        item["country"], item["blocked"] = country_of(item["ip"]), item["ip"] in deny_rules(item["tunnel"])[0]
    return ok(today=today.isoformat(), oldest=(today - datetime.timedelta(days=HISTORY_DAYS)).isoformat(),
              month=month.isoformat()[:7], days=days, date=day.isoformat(), total=total, items=items, pages=pages, page=page)


def usage_stats(usage: Dict[str, Any], days: int, known: Any) -> Dict[str, Any]:
    """최근 며칠의 날짜별 사용량과 합계. 지운 것은 이름 없이 하나로 모으고, 비교할 기록이 모자라면 previous는 비운다."""
    today = datetime.date.today()
    keys = [(today - datetime.timedelta(days=i)).isoformat() for i in reversed(range(2 * days))]
    daily, now = {k: v.get("daily") or {} for k, v in usage.items()}, keys[days:]

    def sent(buckets: Any, wanted: List[str]) -> Dict[str, int]:
        return {way: sum(b[k][way] for b in buckets for k in wanted if k in b) for way in ("tx", "rx")}
    by: Dict[str, int] = {}
    for key, bucket in daily.items():
        name = key if key in known else ""
        by[name] = by.get(name, 0) + sum(sent([bucket], now).values())
    oldest = min((min(v["daily"]) for v in USAGE.data.values() if v.get("daily")), default="9999")
    return {"today": today.isoformat(), "keep_days": HISTORY_DAYS, "total": sent(daily.values(), now),
            "days": [{"date": k, **sent(daily.values(), [k])} for k in now],
            "previous": sent(daily.values(), keys[:days]) if oldest <= keys[0] else {},
            "by": sorted(({"id": k, "total": n} for k, n in by.items() if n), key=lambda t: -t["total"])}


@require_admin
async def api_stats(request: web.Request) -> web.Response:
    """통계 화면: 최근 며칠의 접속과 사용량"""
    days, sub = query_int(request, "days", 30, 1, 400), request.query.get("tunnel", "")
    data = await HISTORY.stats(sub, days, 10)
    usage = usage_stats({k: v for k, v in USAGE.data.items() if (k == sub if sub else not k.startswith("turn:"))},
                        days, STATE["managed_tunnels"])
    for item in data["top"]:
        item["country"], item["blocked"] = country_of(item["ip"]), item["ip"] in deny_rules(item["tunnel"])[0]
    return ok(**{**data, **usage, "total": {**data["total"], **usage["total"]},
                 "previous": {**(data["previous"] or {}), **usage["previous"]},
                 "days": [{**(data["days"].get(d["date"]) or {"ips": 0, "visits": 0}), **d} for d in usage["days"]]})


@require_admin
async def api_stats_turn(request: web.Request) -> web.Response:
    """통계 화면: 최근 며칠의 TURN 사용량. 대시보드에서 시험한 것은 뺀다."""
    days, key = query_int(request, "days", 30, 1, 400), request.query.get("key", "")
    usage = {k[5:]: v for k, v in USAGE.data.items() if k.startswith("turn:") and k[5:] != TURN_TEST_KEY}
    data = usage_stats({k: v for k, v in usage.items() if not key or k == key}, days, STATE["turn"]["keys"])
    # 쓰기 시작한 지 얼마 안 됐으면 그날부터 센 하루 평균
    first = min((min(v["daily"]) for k, v in usage.items() if v.get("daily") and (not key or k == key)), default=data["today"])
    used = sum(d["date"] >= first for d in data["days"])
    return ok(**data, average=sum(data["total"].values()) // max(1, used))


@require_admin
async def api_ip_sessions(request: web.Request) -> web.Response:
    sub, ip = request.match_info["sub"], request.query.get("ip", "").strip()
    if not ip:
        return fail("no_ip")
    sessions, total = await HISTORY.sessions_of(sub, ip, query_int(request, "days", 30, 1, 3650), 500)
    return ok(sub=sub, ip=ip, total=total, sessions=sessions)


# ===== 터널 관리 =====
MAX_REPLICAS = 25
MAX_DENY_RULES = 5000
RESTART_GRACE = 5.0  # 클라이언트가 재시작할 때 요청을 붙잡아 두는 시간(초)
MAX_LINKS_PER_REPLICA = 8
MAX_ROUTES = 200
ROUTES = RouteTable()
ROUTE_LOCK: Any = None  # 이벤트 루프 안에서 만든다


def rebuild_routes() -> None:
    global ROUTES
    ROUTES = RouteTable((key, rec["routes"]) for key, rec in STATE["managed_tunnels"].items())
    publish_hostnames()
    CLOUDFLARE.kick()


HOSTS_FILE = os.path.join(DATA_DIR, "hostnames")
HOSTS_STATUS_FILE = os.getenv("HOSTS_STATUS_FILE", "/var/lib/tunneler-acme/status.json")
_hosts_written: Optional[str] = None
_https_retry = 0
_hosts_nudges: Tuple[int, float] = (0, 0.0)  # 남은 횟수, 다음 시각
_hosts_status: Tuple[float, Dict[str, str]] = (0.0, {})


def public_hosts() -> Set[str]:
    return {r["hostname"] for rec in STATE["managed_tunnels"].values() for r in rec["routes"] if r["type"] == "http"}


def publish_hostnames() -> None:
    """root로 도는 tunneler-domains 작업이 이 목록을 보고 인증서를 받아 nginx에 연결한다.

    한 줄에 호스트명 하나. Cloudflare에 연결된 도메인이면 뒤에 DNS로 인증받을 이름이 붙는다.
    """
    global _hosts_written, _hosts_nudges
    lines = [f"{name} {CLOUDFLARE.group(name)}".rstrip() for name in sorted(public_hosts())]
    text = "".join(f"{line}\n" for line in lines)
    if _https_retry:
        text += f"#retry {_https_retry}\n"
    if text == _hosts_written:
        return
    try:
        with contextlib.suppress(FileNotFoundError):
            with open(HOSTS_FILE, encoding="utf-8") as f:
                if f.read() == text:
                    _hosts_written = text
                    return
        atomic_write(HOSTS_FILE, text.encode())
        _hosts_written = text
        _hosts_nudges = (4, time.monotonic() + 10)
    except OSError as exc:
        logger.warning("호스트명 목록을 쓰지 못했습니다: %s", exc)


def https_status() -> Dict[str, str]:
    """호스트명별 HTTPS 상태: ok, pending, dns(주소가 이 서버가 아님), failed, off."""
    global _hosts_status
    try:
        changed = os.stat(HOSTS_STATUS_FILE).st_mtime
        if changed != _hosts_status[0]:
            with open(HOSTS_STATUS_FILE, encoding="utf-8") as f:
                _hosts_status = (changed, json.load(f))
    except (OSError, ValueError):
        return {}
    return _hosts_status[1]


# ===== Cloudflare =====
def cloudflare_changed() -> None:
    publish_hostnames()
    broadcast_refresh()


CLOUDFLARE = Cloudflare(os.path.join(DATA_DIR, "cloudflare.json"), BASE_DOMAIN, public_hosts, cloudflare_changed,
                        atomic_write, ring_log)


@require_admin
async def api_cloudflare(request: web.Request) -> web.Response:
    action, body = request.match_info["action"], await request.json()
    try:
        if action == "connect":
            if not BASE_DOMAIN:
                return fail("cf_no_base_domain")
            await CLOUDFLARE.connect(str(body.get("token") or ""))
            retry_https()  # 이전 토큰으로 실패한 발급을 바로 다시 시도한다
        elif action == "disconnect":
            await CLOUDFLARE.disconnect()
        elif action == "proxied":
            await CLOUDFLARE.set_proxied(bool(body.get("on")))
        elif action == "replace":
            await CLOUDFLARE.replace(str(body.get("hostname") or ""))
        elif action == "retry":
            CLOUDFLARE.kick()
            retry_https()
        else:
            raise web.HTTPNotFound()
    except CloudflareError as exc:
        return fail(exc.code, 400, detail=exc.detail)
    ring_log(f"ADMIN cloudflare {action}")
    cloudflare_changed()
    return ok()


def retry_https() -> None:
    global _https_retry
    _https_retry = int(time.time())


def nudge_https() -> None:
    """목록을 쓴 순간이 인증서 작업이 끝나는 순간과 겹치면 systemd가 놓친다. 답이 없으면 다시 알린다."""
    global _hosts_nudges
    left, due = _hosts_nudges
    if left and time.monotonic() >= due:
        answered = https_status()
        names = [line.split()[0] for line in (_hosts_written or "").splitlines() if not line.startswith("#") and (" " in line or line[0] != "*")]
        if all(name in answered for name in names):
            left = 0
        else:
            left -= 1
            with contextlib.suppress(OSError):
                atomic_write(HOSTS_FILE, (_hosts_written or "").encode())
        _hosts_nudges = (left, time.monotonic() + 15)


def tunnel_secret(record: Dict[str, Any]) -> bytes:
    return str(record.get("secret") or "").encode("utf-8")


def public_origin(request: web.Request) -> Tuple[bool, str]:
    """클라이언트와 설치 명령이 사용할 서버 주소."""
    if PUBLIC_URL:
        scheme, _, host = PUBLIC_URL.partition("://")
        return scheme == "https", host
    host = request.host
    name = host.rsplit(":", 1)[0] if not host.endswith("]") else host
    if BASE_DOMAIN and (name == "localhost" or is_ip_literal(name.strip("[]"))):
        host = BASE_DOMAIN
    return request_is_https(request), host


def tunnel_token(tunnel_id: str, record: Dict[str, Any], request: web.Request) -> str:
    """서버 주소와 인증 정보를 모두 담은 토큰. 클라이언트에는 이것만 넣으면 된다."""
    https, host = public_origin(request)
    payload = {"u": f"{'wss' if https else 'ws'}://{host}/_ws", "t": tunnel_id, "s": record["secret"]}
    return base64.urlsafe_b64encode(dump_json(payload)).decode("ascii").rstrip("=")


def text_field(data: Dict[str, Any], key: str, limit: int = 100) -> str:
    return re.sub(r"[\x00-\x1f\x7f]", "", str(data.get(key) or ""))[:limit]


def note_link(link: Link, what: str) -> None:
    """복제본의 첫 연결과 마지막 연결만 기록한다."""
    tunnel, connector = link.tunnel, link.info["connector"]
    if what == "connected" and sum(k.info["connector"] == connector for k in tunnel.links) != 1:
        return
    if what == "disconnected":
        if any(k.info["connector"] == connector for k in tunnel.links):
            return
        tunnel.record["last_seen"] = now_iso()
        save_state(now=False)
    name = link.info.get("hostname") or link.peer
    ring_log(f"TUNNEL {tunnel.label} replica {name} ({link.peer}) {what}")
    tunnel.event(what, link=link, ip=link.peer)


async def connect_managed(ws: Any, data: Dict[str, Any], peer: str) -> Optional[Link]:
    tunnel_id, secret = str(data.get("tunnel") or ""), str(data.get("secret") or "")
    record = STATE["managed_tunnels"].get(tunnel_id)
    valid = hmac.compare_digest(secret.encode("utf-8"), tunnel_secret(record or {"secret": "-"})) and bool(record)
    tunnel = TUNNELS.get(tunnel_id) if valid else None
    connector = text_field(data, "connector", 64)
    reason = "" if tunnel else "bad_tunnel_token"
    if tunnel:
        index = int_field(data, "index", 0)
        for old in [k for k in tunnel.links if (k.info["connector"], k.info["index"]) == (connector, index)]:
            tunnel.drop_link(old)  # 같은 연결이 다시 맺어졌다. 끊긴 것을 아직 몰랐던 이전 연결은 버린다
            spawn(close_ws(old.ws, b"reconnected"))
        per = [k.info["connector"] for k in tunnel.links]
        if not connector or per.count(connector) >= MAX_LINKS_PER_REPLICA or (
                connector not in per and len(set(per)) >= MAX_REPLICAS):
            reason = "too_many_replicas"
    if reason:
        record_registration_alert(peer, record["name"] if record else tunnel_id, reason)
        await ws.send_json({"type": "register_result", "ok": False, "reason": reason,
                            "message": REASONS[reason]})
        return None
    link = Link(ws, peer, int_field(data, "window", RECV_WINDOW), {
        "connector": connector, "index": index, "expected": max(1, min(MAX_LINKS_PER_REPLICA, int_field(data, "links", 1))),
        "hostname": text_field(data, "hostname"), "private_ip": text_field(data, "private_ip", 45),
        "version": text_field(data, "version", 40), "arch": text_field(data, "arch", 40),
        "started_at": text_field(data, "started_at", 40), "transport": getattr(ws, "transport_name", "websocket")})
    tunnel.add_link(link)
    await link.send_json({"type": "register_result", "ok": True, "window": RECV_WINDOW,
                          "name": record["name"], "routes": len(record["routes"])})
    if not record.get("first_seen"):
        record["first_seen"] = now_iso()
        save_state(now=False)
    note_link(link, "connected")
    broadcast_refresh()
    return link


def tunnel_status(t: Tunnel) -> str:
    if not t.links:
        return "down" if t.record.get("first_seen") else "inactive"
    counts: Dict[str, int] = {}
    for link in t.links:
        counts[link.info["connector"]] = counts.get(link.info["connector"], 0) + 1
    full = any(counts[k.info["connector"]] >= k.info["expected"] for k in t.links)
    return "healthy" if full else "degraded"


def replica_items(t: Tunnel) -> List[Dict[str, Any]]:
    groups: Dict[str, List[Link]] = {}
    for link in t.links:
        groups.setdefault(link.info["connector"], []).append(link)
    return [{"id": key, "hostname": ks[0].info["hostname"], "ip": ks[0].peer,
             "country": country_of(ks[0].peer), "private_ip": ks[0].info["private_ip"],
             "version": ks[0].info["version"], "arch": ks[0].info["arch"],
             "transport": sorted({k.info["transport"] for k in ks}), "links": len(ks),
             "expected": ks[0].info["expected"], "load": sum(k.load for k in ks),
             "connected_at": min(k.connected_at for k in ks)} for key, ks in groups.items()]


def managed_payload(t: Tunnel) -> Dict[str, Any]:
    replicas = replica_items(t)
    routes = [{**r, "error": t.port_errors.get(r["id"]) or "", "last_error": t.route_errors.get(r["id"])}
              for r in t.record["routes"]]
    return {
        "id": t.sub, "name": t.record["name"], "created_at": t.record["created_at"], "status": tunnel_status(t),
        "last_seen": t.record.get("last_seen") or "", "replicas": replicas, "routes": routes,
        "connected_at": min((r["connected_at"] for r in replicas), default=""),
        "connections": len(t.streams) + len(t.flows) + len(t.http), "visitors": t.visitors(),
        "visitor_count": len({ip for ip, _, _ in t.present}),
        "blocked": len(STATE["per_tunnel_ip_deny"].get(t.sub) or []),
        "schedules": STATE["per_tunnel_schedules"].get(t.sub) or [],
        "country_rule": STATE["per_tunnel_countries"].get(t.sub),
        "limits": STATE["per_tunnel_limits"].get(t.sub) or {}, "usage": current_usage(t.sub),
    }


def clean_name(raw: Any, own_id: str = "") -> str:
    name = re.sub(r"\s+", " ", str(raw or "")).strip()
    if not name or len(name) > 64 or re.search(r"[\x00-\x1f\x7f]", name):
        raise RouteError("bad_tunnel_name")
    if any(k != own_id and r["name"].lower() == name.lower() for k, r in STATE["managed_tunnels"].items()):
        raise RouteError("duplicate_name")
    return name


def managed_handler(handler):
    """터널을 찾아 넘기고, 입력 오류를 화면이 번역할 수 있는 코드로 바꾼다."""
    @require_admin
    @functools.wraps(handler)
    async def wrapper(request: web.Request) -> web.StreamResponse:
        tunnel = TUNNELS.get(request.match_info.get("id", ""))
        if "id" in request.match_info and not tunnel:
            return fail("not_found", 404)
        try:
            return await (handler(request, tunnel) if "id" in request.match_info else handler(request))
        except RouteError as exc:
            return fail(str(exc))
    return wrapper


@managed_handler
async def api_managed_create(request: web.Request) -> web.Response:
    record = {"name": clean_name((await request.json()).get("name")), "secret": secrets.token_urlsafe(32),
              "created_at": now_iso(), "routes": []}
    tunnel_id = str(uuid.uuid4())
    STATE["managed_tunnels"][tunnel_id] = record
    TUNNELS[tunnel_id] = Tunnel(tunnel_id, record=record)
    save_state()
    rebuild_routes()
    ring_log(f"ADMIN created tunnel {record['name']} ({tunnel_id})")
    broadcast_refresh()
    return ok(id=tunnel_id, name=record["name"], token=tunnel_token(tunnel_id, record, request))


@managed_handler
async def api_managed_token(request: web.Request, tunnel: Tunnel) -> web.Response:
    https, host = public_origin(request)
    return ok(token=tunnel_token(tunnel.sub, tunnel.record, request),
              origin=f"{'https' if https else 'http'}://{host}", https=https)


@managed_handler
async def api_managed_rename(request: web.Request, tunnel: Tunnel) -> web.Response:
    tunnel.record["name"] = clean_name((await request.json()).get("name"), tunnel.sub)
    save_state()
    broadcast_refresh()
    return ok(name=tunnel.record["name"])


@managed_handler
async def api_managed_rotate(request: web.Request, tunnel: Tunnel) -> web.Response:
    """새 토큰을 만든다. 이미 맺은 연결은 유지되고, 이전 토큰으로는 다시 연결할 수 없다."""
    tunnel.record["secret"] = secrets.token_urlsafe(32)
    save_state()
    ring_log(f"ADMIN rotated token of {tunnel.label}")
    tunnel.event("token_rotated")
    return ok(token=tunnel_token(tunnel.sub, tunnel.record, request))


def close_links(tunnel: Tunnel, links: List[Link], message: bytes) -> int:
    for link in links:
        tunnel.drop_link(link)
        spawn(close_ws(link.ws, message, WSCloseCode.SERVICE_RESTART))
    return len(links)


@managed_handler
async def api_managed_disconnect(request: web.Request, tunnel: Tunnel) -> web.Response:
    """연결을 끊는다. 토큰이 유효한 클라이언트는 곧 다시 연결한다."""
    replica = str((await request.json()).get("replica") or "")
    links = [k for k in tunnel.links if not replica or k.info["connector"] == replica]
    closed = close_links(tunnel, links, b"disconnected by admin")
    if closed:
        tunnel.record["last_seen"] = now_iso()
        save_state(now=False)
    ring_log(f"ADMIN disconnected {closed} connections of {tunnel.label}")
    tunnel.event("disconnected_by_admin", count=closed)
    broadcast_refresh()
    return ok(closed=closed)


@managed_handler
async def api_managed_delete(request: web.Request, tunnel: Tunnel) -> web.Response:
    key = tunnel.sub
    async with ROUTE_LOCK:
        del STATE["managed_tunnels"][key]
        for name in ("per_tunnel_schedules", "per_tunnel_ip_deny", "per_tunnel_limits", "per_tunnel_countries", "deny_notes"):
            STATE[name].pop(key, None)
        save_state()
        rebuild_routes()
        links = list(tunnel.links)
        tunnel.shutdown()
    for link in links:
        spawn(close_ws(link.ws, b"tunnel deleted", WSCloseCode.POLICY_VIOLATION))
    for store in STORES:
        if store.data.pop(key, None) is not None:
            store.dirty = True
    ring_log(f"ADMIN deleted tunnel {tunnel.label} ({key})")
    broadcast_refresh()
    return ok()


def prepare_route(tunnel: Tunnel, raw: Any, old: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    route = clean_route(raw, BASE_DOMAIN)
    if route.get("hostname") in DASHBOARD_HOSTS:
        raise RouteError("hostname_is_dashboard")
    route["id"] = old["id"] if old else uuid.uuid4().hex[:12]
    if old and old["type"] != route["type"]:
        raise RouteError("bad_type")
    others = [r for r in tunnel.record["routes"] if r is not old]
    if route["type"] == "http":
        holder = ROUTES.holder(route["hostname"])
        if holder not in (None, tunnel.sub):
            raise RouteError("hostname_taken")
        if any(r["type"] == "http" and (r["hostname"], r["path"]) == (route["hostname"], route["path"]) for r in others):
            raise RouteError("duplicate_route")
    elif route["type"] in ("tcp", "udp"):
        proto = route["type"]
        if old and route["port"] in (0, old["port"]):
            route["port"] = old["port"]
        else:
            route["port"] = pick_port(proto, route["port"])
            if not route["port"]:
                raise RouteError("port_unavailable")
    elif any(r["type"] == "private" and r["network"] == route["network"] for r in others):
        raise RouteError("duplicate_route")
    return route


async def commit_routes(tunnel: Tunnel, routes: List[Dict[str, Any]], what: str) -> None:
    tunnel.record["routes"] = routes
    save_state()
    rebuild_routes()
    await tunnel.apply_routes()
    drop_revoked()
    ring_log(f"ADMIN {what} on {tunnel.label}")
    tunnel.event("routes_changed", count=len(routes))
    broadcast_refresh()


def route_title(route: Dict[str, Any]) -> str:
    if route["type"] == "http":
        return route["hostname"] + route["path"]
    return route["network"] if route["type"] == "private" else f"{route['type']}/{route['port']}"


@managed_handler
async def api_route_add(request: web.Request, tunnel: Tunnel) -> web.Response:
    body = await request.json()
    async with ROUTE_LOCK:
        if len(tunnel.record["routes"]) >= MAX_ROUTES:
            return fail("too_many_routes")
        route = prepare_route(tunnel, body)
        await commit_routes(tunnel, [*tunnel.record["routes"], route], f"added route {route_title(route)}")
        error = tunnel.port_errors.get(route["id"])
        if error:  # 열지 못한 포트는 등록하지 않는다
            await commit_routes(tunnel, [r for r in tunnel.record["routes"] if r is not route],
                                f"withdrew route {route_title(route)}")
            return fail(error, 409)
    return ok(route=route)


@managed_handler
async def api_route_edit(request: web.Request, tunnel: Tunnel) -> web.Response:
    body, route_id = await request.json(), request.match_info["route"]
    async with ROUTE_LOCK:
        old = next((r for r in tunnel.record["routes"] if r["id"] == route_id), None)
        if old is None:
            return fail("not_found", 404)
        route = prepare_route(tunnel, body, old)
        before = tunnel.record["routes"]
        tunnel.route_errors.pop(route_id, None)
        await commit_routes(tunnel, [route if r is old else r for r in before], f"edited route {route_title(route)}")
        error = tunnel.port_errors.get(route_id)
        if error and route["port"] != old["port"]:
            await commit_routes(tunnel, before, f"restored route {route_title(old)}")
            return fail(error, 409)
    return ok(route=route)


@managed_handler
async def api_route_delete(request: web.Request, tunnel: Tunnel) -> web.Response:
    route_id = request.match_info["route"]
    async with ROUTE_LOCK:
        old = next((r for r in tunnel.record["routes"] if r["id"] == route_id), None)
        if old is None:
            return fail("not_found", 404)
        await commit_routes(tunnel, [r for r in tunnel.record["routes"] if r is not old],
                            f"deleted route {route_title(old)}")
    return ok()


@managed_handler
async def api_route_order(request: web.Request, tunnel: Tunnel) -> web.Response:
    wanted = [str(x) for x in (await request.json()).get("ids") or []]
    async with ROUTE_LOCK:
        by_id = {r["id"]: r for r in tunnel.record["routes"]}
        if sorted(wanted) != sorted(by_id):
            return fail("routes_changed", 409)
        await commit_routes(tunnel, [by_id[x] for x in wanted], "reordered routes")
    return ok()


async def start_managed() -> None:
    """저장된 터널의 포트를 연다."""
    global ROUTE_LOCK
    ROUTE_LOCK = asyncio.Lock()
    for key, record in STATE["managed_tunnels"].items():
        TUNNELS[key] = Tunnel(key, record)
    rebuild_routes()
    for key in STATE["managed_tunnels"]:
        await TUNNELS[key].apply_routes()
        for route_id, reason in TUNNELS[key].port_errors.items():
            ring_log(f"TUNNEL {TUNNELS[key].label} route {route_id} failed: {reason}")


# ===== 로그 파일 =====
LOG_NAME = re.compile(r"server\.log(\.\d{4}-\d{2}-\d{2})?")


def read_log_tail(path: str, max_lines: int, max_bytes: int) -> Tuple[str, bool]:
    with open(path, "rb") as f:
        size = f.seek(0, os.SEEK_END)
        start = max(0, size - max_bytes)
        f.seek(start)
        lines = f.read().decode("utf-8", "replace").splitlines()
    if start:
        lines = lines[1:]
    return "\n".join(lines[-max_lines:]), bool(start) or len(lines) > max_lines


@require_admin
async def api_logs_list(request: web.Request) -> web.Response:
    files = []
    with os.scandir(LOG_DIR) as entries:
        for entry in entries:
            if LOG_NAME.fullmatch(entry.name) and entry.is_file():
                files.append({"name": entry.name, "size": entry.stat().st_size, "mtime": entry.stat().st_mtime})
    return ok(files=sorted(files, key=lambda f: f["mtime"], reverse=True))


@require_admin
async def api_logs_get(request: web.Request) -> web.StreamResponse:
    name = request.query.get("name", "")
    path = os.path.join(LOG_DIR, name)
    if not LOG_NAME.fullmatch(name) or not os.path.isfile(path):
        return fail("not_found", 404)
    if request.query.get("mode") == "full":
        return web.FileResponse(path, headers={"Content-Type": "text/plain; charset=utf-8",
                                               "Content-Disposition": f'attachment; filename="{name}.txt"'})
    text, truncated = await asyncio.get_running_loop().run_in_executor(
        None, read_log_tail, path, query_int(request, "lines", 1000, 50, 5000), 2 * 1024 * 1024)
    return ok(name=name, text=text, truncated=truncated)


async def health(request: web.Request) -> web.Response:
    return ok()


# ===== 주기 작업 =====
async def ticker() -> None:
    global _refresh_wanted
    count, last_snapshot = 0, ""
    while True:
        await asyncio.sleep(1.0)
        count += 1
        try:
            items, total = {}, {"tx": 0, "rx": 0}
            for sub, tunnel in list(TUNNELS.items()):
                tx, rx, tunnel.tx, tunnel.rx = tunnel.tx, tunnel.rx, 0, 0
                if tx or rx:
                    add_usage(sub, tx, rx)
                    items[sub] = {"tx": tx, "rx": rx}
                    total["tx"] += tx
                    total["rx"] += rx
                tunnel.tick()
                if tunnel.port_errors and count % 30 == 0 and not ROUTE_LOCK.locked():
                    async with ROUTE_LOCK:
                        await tunnel.apply_routes()  # 다른 프로그램이 쓰던 포트가 비었는지 다시 본다
            sample = {"ts": int(time.time()), "total": total, "items": items}
            BW_HISTORY.append(sample)
            broadcast({"kind": "bandwidth", **sample})
            if ADMIN_FEEDS and (_refresh_wanted or count % 3 == 0):
                _refresh_wanted = False
                payload = json.dumps(snapshot(), ensure_ascii=False, separators=(",", ":"))
                if payload != last_snapshot:  # 바뀐 것이 있을 때만 보낸다
                    last_snapshot = payload
                    for feed in ADMIN_FEEDS:
                        feed.put('{"kind":"snapshot","snapshot":' + payload + "}")
            if _state_dirty and count % 5 == 0:
                save_state()
            for store in STORES:
                await store.maybe_save()
            spawn(HISTORY.tick())
            if count % 5 == 0:
                spawn(TURN.tick())
                spawn(check_proxied())
                nudge_https()
            if count % 30 == 0:
                prune_bot_state()
                LOGIN_GUARD.prune()
                TURN_GUARD.prune()
                ACCESS_GUARD.prune()
                now = time.time()
                for key in [k for k, (expires, _) in ADMIN_SESSIONS.items() if expires <= now]:
                    del ADMIN_SESSIONS[key]
            if count % 3600 == 0:
                spawn(HISTORY.prune())
                prune_usage()
        except Exception:
            logger.exception("주기 작업 오류")


# ===== 로그인 접근 제어 =====
ACCESS = AccessControl(STATE["access"])
ACCESS_GUARD = LoginGuard("ACCESS LOGIN")


def access_cookies(request: web.Request) -> List[str]:
    pairs = (c.strip().partition("=") for h in request.headers.getall("Cookie", []) for c in h.split(";"))
    return [value for name, _, value in pairs if name == access.COOKIE]


def set_access_cookie(request: web.Request, response: web.StreamResponse, value: str) -> None:
    response.set_cookie(access.COOKIE, value, max_age=access.MAX_SESSION, httponly=True, samesite="Lax", path="/",
                        secure=request_is_https(request))


def service_token_ok(request: web.Request, rule: Dict[str, Any], ip: str) -> bool:
    token_id = request.headers.get(access.ID_HEADER, "")
    if not token_id or ACCESS_GUARD.retry_after(ip):
        return False
    if not ACCESS.check_token(token_id, request.headers.get(access.SECRET_HEADER, "")):
        ACCESS_GUARD.fail(ip)
        return False
    if not ACCESS.permits_token(rule, token_id):
        return False
    note_token_use(token_id)
    return True


def note_token_use(token_id: str) -> None:
    token = ACCESS.state["tokens"][token_id]
    if time.time() - token["last_used"] > 60:
        token["last_used"] = time.time()
        save_state(now=False)


def local_path(raw: str) -> str:
    """로그인한 뒤 돌아갈 경로. 다른 사이트로 보내는 데 쓰이지 못하게 한다."""
    return raw if re.match(r"/(?![/\\])", raw) and not re.search(r"[\x00-\x20\\]", raw) else "/"


def check_access(request: web.Request, tunnel: Tunnel, route: Optional[Dict[str, Any]], ip: str
                 ) -> Optional[web.StreamResponse]:
    """들어가도 되면 None, 아니면 대신 보낼 응답."""
    host = request_hostname(request)
    if request.path.startswith("/.tunneler/") and any(r.get("access") for r in ROUTES.rules.get(tunnel.sub, ())):
        network = network_of(ip)
        if request.path == "/.tunneler/callback":
            data = ACCESS.redeem(request.query.get("code", ""), host)
            response: web.Response = web.Response(status=302, headers={
                "Location": local_path(request.query.get("next", "/")), "Cache-Control": "no-store"})
            if data:
                set_access_cookie(request, response, ACCESS.issue(
                    "app", data["u"], host, data["t"], access.MAX_SESSION, network))
            return response
        if request.path == "/.tunneler/logout":
            response = web.Response(status=302, headers={"Location": dashboard_origin(request) + "/access/logout"})
            response.del_cookie(access.COOKIE, path="/")
            return response
        return error_response(request, "no_route")
    rule = (route or {}).get("access")
    if not rule or any(ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in rule["bypass"]):
        return None
    user = ACCESS.session(rule, access_cookies(request), host, network_of(ip))
    if user:
        request["access_user"] = user
        return None
    if service_token_ok(request, rule, ip):
        return None
    if request.method == "GET" and "text/html" in request.headers.get("Accept", "") and not wants_websocket(request):
        scheme = "https" if request_is_https(request) else "http"
        target = quote(f"{scheme}://{request.host}{request_target(request)}", safe="")
        return web.Response(status=302, headers={"Location": f"{dashboard_origin(request)}/access?to={target}",
                                                 "Cache-Control": "no-store"})
    return web.json_response({"error": "login_required"}, status=401, headers={"Cache-Control": "no-store"})


def dashboard_origin(request: web.Request) -> str:
    if PUBLIC_URL:
        return PUBLIC_URL
    port = request.host.rpartition(":")[2] if re.search(r":\d+$", request.host) else ""
    return f"{'https' if request_is_https(request) else 'http'}://{BASE_DOMAIN}{':' + port if port else ''}"


def access_target(raw: Any, request: web.Request) -> Tuple[Any, Dict[str, Any]]:
    """로그인한 뒤 돌아갈 주소가 실제로 로그인을 요구하는 경로인지 확인한다."""
    try:
        parts = urlsplit(str(raw or ""))
        host = (parts.hostname or "").rstrip(".")
        port = parts.port  # 잘못된 포트면 ValueError
    except ValueError:
        raise AccessError("bad_target") from None
    route = find_route(host, parts.path or "/")[1]
    # 같은 이름의 다른 포트에는 다른 앱이 있을 수 있다. 그곳으로 로그인 코드를 보내지 않는다
    web_ports = {None, {"http": 80, "https": 443}.get(parts.scheme), urlsplit("//" + request.host).port,
                 urlsplit(PUBLIC_URL).port}
    if port not in web_ports or parts.scheme not in ("http", "https") or "@" in parts.netloc or not route or not route.get("access"):
        raise AccessError("bad_target")
    return parts, route["access"]


def access_location(parts: Any, user: str, login_at: float) -> str:
    code = ACCESS.issue("code", user, parts.hostname.rstrip("."), login_at, access.CODE_TTL)
    path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    return f"{parts.scheme}://{parts.netloc}/.tunneler/callback?code={code}&next={quote(path, safe='')}"


async def access_page(request: web.Request) -> web.Response:
    try:
        parts, rule = access_target(request.query.get("to"), request)
    except AccessError:
        return error_response(request, "no_route")
    return web.Response(text=PAGES["access.html"].replace("{{HOST}}", html.escape(parts.hostname)), content_type="text/html")


async def access_session(request: web.Request) -> web.Response:
    """이미 로그인한 브라우저는 비밀번호를 다시 묻지 않고 다른 주소로 보낸다."""
    body = await request.json()
    try:
        parts, rule = access_target(body.get("to"), request)
    except AccessError as exc:
        return fail(str(exc))
    data = ACCESS.read("login", str(body.get("session") or ""), "")
    if not data or time.time() - data["t"] > rule["hours"] * 3600:
        return fail("login_required", 401)
    if not ACCESS.permits_user(rule, data["u"]):
        return fail("not_allowed", 403, user=data["u"])
    return ok(location=access_location(parts, data["u"], data["t"]))


# 비밀번호 확인은 일부러 느리다. 한꺼번에 몰려도 다른 작업이 쓰는 스레드를 차지하지 않게 한다
PASSWORD_THREADS = ThreadPoolExecutor(2, "password")
CHECKING: "WeakValueDictionary[str, asyncio.Lock]" = WeakValueDictionary()


async def check_login(request: web.Request, body: Dict[str, Any]) -> Any:
    """비밀번호가 맞으면 사용자 이름, 아니면 보낼 응답."""
    ip, name = client_ip(request), str(body.get("username") or "").strip()
    key = LoginGuard.key(ip)
    lock = CHECKING.get(key)
    if lock is None:
        lock = CHECKING[key] = asyncio.Lock()
    async with lock:  # 한 번에 하나씩 확인한다. 동시에 보내 횟수 제한을 피하지 못하게 한다
        wait = ACCESS_GUARD.retry_after(ip)
        if wait:
            return web.json_response({"ok": False, "reason": "too_many_attempts", "retry_after": wait}, status=429)
        valid = await asyncio.get_running_loop().run_in_executor(
            PASSWORD_THREADS, ACCESS.check_password, name, str(body.get("password") or ""))
        if not valid:
            ACCESS_GUARD.fail(ip)
            return web.json_response({"ok": False, "reason": "invalid_credentials",
                                      "retry_after": ACCESS_GUARD.retry_after(ip)}, status=401)
        ACCESS_GUARD.success(ip)
    ACCESS.state["users"][name]["last_login"] = time.time()
    save_state(now=False)
    return name


async def access_login(request: web.Request) -> web.Response:
    ip, body = client_ip(request), await request.json()
    name = await check_login(request, body)
    if isinstance(name, web.Response):
        return name
    try:
        parts, rule = access_target(body.get("to"), request)
    except AccessError as exc:
        return fail(str(exc))
    if not ACCESS.permits_user(rule, name):
        ring_log(f"ACCESS DENIED {name} from {ip} to {parts.hostname}")
        return fail("not_allowed", 403)
    now = time.time()
    ring_log(f"ACCESS LOGIN {name} from {ip} to {parts.hostname}")
    return ok(location=access_location(parts, name, now), session=ACCESS.issue("login", name, "", now, access.MAX_SESSION))


async def access_logout(request: web.Request) -> web.Response:
    return web.Response(text=PAGES["signout.html"], content_type="text/html")


def access_admin(handler):
    @require_admin
    @functools.wraps(handler)
    async def wrapper(request: web.Request) -> web.StreamResponse:
        try:
            response = await handler(request)
        except (AccessError, RouteError) as exc:
            return fail(str(exc))
        save_state()
        drop_revoked()
        broadcast_refresh()
        return response
    return wrapper


@access_admin
async def api_access_user_add(request: web.Request) -> web.Response:
    body = await request.json()
    await asyncio.get_running_loop().run_in_executor(
        None, ACCESS.set_user, str(body.get("name") or "").strip(), body.get("password"), True)
    return ok()


@access_admin
async def api_access_user_password(request: web.Request) -> web.Response:
    await asyncio.get_running_loop().run_in_executor(
        None, ACCESS.set_user, request.match_info["name"], (await request.json()).get("password"), False)
    return ok()


@access_admin
async def api_access_user_delete(request: web.Request) -> web.Response:
    return ok() if ACCESS.state["users"].pop(request.match_info["name"], None) else fail("not_found", 404)


@access_admin
async def api_access_token_add(request: web.Request) -> web.Response:
    try:
        name = clean_name((await request.json()).get("name"))
    except RouteError:
        raise AccessError("bad_token_name") from None
    token_id, secret = ACCESS.create_token(name)
    return ok(id=token_id, secret=secret)


@access_admin
async def api_access_token_delete(request: web.Request) -> web.Response:
    return ok() if ACCESS.state["tokens"].pop(request.match_info["id"], None) else fail("not_found", 404)


# ===== 비공개 네트워크 =====
class VisitorPipe:
    """비공개 경로로 들어온 WebSocket을 TcpStream이 쓰는 reader/writer 모양으로 바꾼다."""

    def __init__(self, ws: web.WebSocketResponse):
        self.ws, self.rest, self.ended = ws, b"", False
        self.out: List[bytes] = []
        self.transport = self

    async def read(self, limit: int) -> bytes:
        while not self.rest and not self.ended:
            msg = await self.ws.receive()
            if msg.type == WSMsgType.BINARY:
                self.rest = msg.data
            elif msg.type == WSMsgType.TEXT:
                self.ended = True
            elif msg.type != WSMsgType.PONG:
                raise ConnectionError("visitor left")
        data, self.rest = self.rest[:limit], self.rest[limit:]
        return data

    def write(self, data: bytes) -> None:
        self.out.append(data)

    async def drain(self) -> None:
        while self.out:
            await self.ws.send_bytes(self.out.pop(0))

    def can_write_eof(self) -> bool:
        return True

    def write_eof(self) -> None:
        spawn(self._send_eof())

    async def _send_eof(self) -> None:
        with contextlib.suppress(ConnectionError, RuntimeError):
            await self.ws.send_str("eof")

    def close(self) -> None:
        pass  # 연결은 private_handler가 닫는다

    abort = close


def find_private(host: str) -> Tuple[Optional[Tunnel], Optional[Dict[str, Any]]]:
    """가장 좁은 범위로 등록한 비공개 경로."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    best: Tuple[int, Any, Any] = (-1, None, None)
    for key, record in STATE["managed_tunnels"].items():
        for route in record["routes"]:
            if route["type"] != "private":
                continue
            try:
                network = ipaddress.ip_network(route["network"])
            except ValueError:
                if address is None and host_matches(route["network"], host):
                    best = max(best, (len(route["network"]), TUNNELS.get(key), route), key=lambda x: x[0])
                continue
            if address is not None and address.version == network.version and address in network:
                best = max(best, (network.prefixlen, TUNNELS.get(key), route), key=lambda x: x[0])
    return best[1], best[2]


def private_identity(request: web.Request, ip: str) -> Any:
    """(권한을 다시 확인하는 함수, 이름). 인증하지 못하면 None."""
    token_id = request.headers.get(access.ID_HEADER, "")
    if token_id:
        if not ACCESS.check_token(token_id, request.headers.get(access.SECRET_HEADER, "")):
            return None
        note_token_use(token_id)
        return (lambda rule: token_id in ACCESS.state["tokens"] and ACCESS.permits_token(rule, token_id),
                ACCESS.state["tokens"][token_id]["name"])
    auth = request.headers.get("Authorization", "")
    session = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    data = ACCESS.read("cli", session, "") if session else None
    if not data:
        return None

    def allowed(rule: Dict[str, Any]) -> bool:
        return (ACCESS.read("cli", session, "") is not None and time.time() - data["t"] <= rule["hours"] * 3600
                and ACCESS.permits_user(rule, data["u"]))
    return allowed, data["u"]


async def private_handler(request: web.Request) -> web.StreamResponse:
    ip = client_ip(request)
    if bot_ip_blocked(ip):
        return fail("not_allowed", 403)
    wait = ACCESS_GUARD.retry_after(ip)
    if wait:
        return web.json_response({"ok": False, "reason": "too_many_attempts", "retry_after": wait}, status=429)
    identity = private_identity(request, ip)
    if identity is None:
        ACCESS_GUARD.fail(ip)
        return fail("login_required", 401)
    allowed, who = identity
    host, _, port = request.query.get("to", "").rpartition(":")
    host = host.strip("[]").lower().rstrip(".")
    if not host or not port.isdigit() or not 1 <= int(port) <= 65535:
        return fail("bad_target")
    tunnel, route = find_private(host)
    # 등록되지 않은 주소와 권한이 없는 주소를 구분해 주지 않는다
    if not tunnel or not allowed(route["access"]) or tunnel_ip_blocked(ip, tunnel.sub) or not access_allowed(tunnel.sub):
        ring_log(f"PRIVATE DENIED {who} from {ip} to {host}:{port}")
        return fail("not_allowed", 403)
    if not tunnel.policy_ok():
        return fail("quota_exceeded", 403)
    if not wants_websocket(request):
        return ok()
    link = await tunnel.ready_link()
    if link is None:
        return fail("tunnel_offline", 503)
    route_id = route["id"]

    def still_allowed() -> bool:
        now = next((r for r in tunnel.record["routes"] if r["id"] == route_id), None)
        return now is not None and now["network"] == route["network"] and allowed(now["access"])
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    mapping = Mapping(route_id, target, int(port), target)
    mapping.allowed = still_allowed
    ws = web.WebSocketResponse(heartbeat=20.0, max_msg_size=WS_MAX_MSG, compress=False, timeout=3.0)
    await ws.prepare(request)
    OPEN_SOCKETS.add(ws)
    ring_log(f"PRIVATE OPEN {who} from {ip} to {target} on {tunnel.label}")
    try:
        await TcpStream(tunnel, link, mapping, VisitorPipe(ws), VisitorPipe(ws), ip).run()
    finally:
        OPEN_SOCKETS.discard(ws)
        await ws.close()
    return ws


def drop_revoked() -> None:
    """권한이 없어진 비공개 연결을 바로 끊는다."""
    for tunnel in TUNNELS.values():
        for stream in [s for s in tunnel.streams.values() if s.mapping.allowed and not s.mapping.allowed()]:
            stream.abort()


async def access_cli_login(request: web.Request) -> web.Response:
    name = await check_login(request, await request.json())
    if isinstance(name, web.Response):
        return name
    return ok(session=ACCESS.issue("cli", name, "", time.time(), access.MAX_SESSION))


# ===== 상태 지표 (Prometheus 형식) =====
@require_admin
async def metrics(request: web.Request) -> web.Response:
    lines: List[str] = []

    def metric(name: str, kind: str, text: str, rows: List[Tuple[Dict[str, Any], Any]]) -> None:
        lines.append(f"# HELP tunneler_{name} {text}\n# TYPE tunneler_{name} {kind}")
        for labels, value in rows:
            body = ",".join('%s="%s"' % (k, str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " "))
                            for k, v in labels.items())
            lines.append(f"tunneler_{name}{{{body}}} {value}" if body else f"tunneler_{name} {value}")
    tunnels = [({"tunnel": t.label, "id": t.sub}, t) for t in TUNNELS.values()]
    metric("build_info", "gauge", "Server version", [({"version": APP_VERSION}, 1)])
    metric("tunnel_up", "gauge", "1 if at least one client is connected", [(n, int(bool(t.links))) for n, t in tunnels])
    metric("tunnel_replicas", "gauge", "Connected replicas",
           [(n, len({k.info.get("connector") or id(k) for k in t.links})) for n, t in tunnels])
    metric("tunnel_links", "gauge", "Open client connections", [(n, len(t.links)) for n, t in tunnels])
    metric("tunnel_active_connections", "gauge", "Visitor connections open now",
           [(n, len(t.streams) + len(t.flows) + len(t.http)) for n, t in tunnels])
    metric("tunnel_bytes_total", "counter", "Bytes relayed since the server started",
           [({**n, "direction": d}, v) for n, t in tunnels for d, v in (("sent", t.total_tx), ("received", t.total_rx))])
    metric("tunnel_http_responses_total", "counter", "HTTP responses by status class",
           [({**n, "code": f"{c}xx"}, v) for n, t in tunnels for c, v in sorted(t.requests.items())])
    metric("turn_up", "gauge", "1 if the TURN server is running", [({}, int(TURN.running))])
    metric("turn_sessions", "gauge", "Open TURN relays", [({}, len(TURN.sessions))])
    return web.Response(body=("\n".join(lines) + "\n").encode(),
                        headers={"Content-Type": "text/plain; version=0.0.4; charset=utf-8"})


# ===== TURN =====
def turn_usage(key_id: str, tx: int, rx: int) -> None:
    add_usage("turn:" + key_id, tx, rx)


STATE["turn"].setdefault("keys", {})
TURN = TurnService(DATA_DIR, BASE_DOMAIN, STATE["turn"], turn_usage, broadcast_refresh)
TURN_TEST_KEY = "test"


def ice_servers(key_id: str, ttl: Any, custom_id: Any = None) -> Dict[str, Any]:
    user, password, expires = TURN.issue(key_id, ttl, custom_id)
    stun, turn = TURN.urls()
    return {"username": user, "expires": expires,
            "iceServers": [{"urls": stun}, {"urls": turn, "username": user, "credential": password}]}


def turn_api(handler):
    """앱 서버가 키의 API 토큰으로 부르는 주소. 요청과 응답 형식은 Cloudflare TURN과 같다."""
    @functools.wraps(handler)
    async def wrapper(request: web.Request) -> web.StreamResponse:
        ip = client_ip(request)
        wait = TURN_GUARD.retry_after(ip)
        if wait:
            return web.json_response({"error": "too many attempts"}, status=429, headers={"Retry-After": str(wait)})
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        key_id = request.match_info["key"]
        key = TURN.key_for(key_id, token.strip()) if scheme.lower() == "bearer" else None
        if not key:
            TURN_GUARD.fail(ip)
            return web.json_response({"error": "unauthorized"}, status=401)
        if time.time() - (key.get("last_used") or 0) > 60:
            key["last_used"] = time.time()
            save_state(now=False)
        try:
            return await handler(request, key_id)
        except TurnError as exc:
            return web.json_response({"error": str(exc)}, status=503 if str(exc) == "turn_not_running" else 400)
    return wrapper


@turn_api
async def turn_generate(request: web.Request, key_id: str) -> web.Response:
    body = await request.json()
    issued = ice_servers(key_id, body.get("ttl"), body.get("customIdentifier"))
    broadcast_refresh()
    servers: Any = issued["iceServers"]
    if request.path.endswith("/generate"):  # 예전 형식은 항목 하나에 모두 담는다
        servers = {**servers[1], "urls": servers[0]["urls"] + servers[1]["urls"]}
    return web.json_response({"iceServers": servers}, status=201)


@turn_api
async def turn_revoke(request: web.Request, key_id: str) -> web.Response:
    if not await TURN.revoke(key_id, request.match_info["username"]):
        return web.json_response({"error": "not_found"}, status=404)
    return web.Response(status=204)


@require_admin
async def api_turn_key_add(request: web.Request) -> web.Response:
    try:
        key_id, token = TURN.create_key(clean_name((await request.json()).get("name")))
    except TurnError as exc:
        return fail(str(exc))
    except RouteError:
        return fail("bad_key_name")
    save_state()
    broadcast_refresh()
    return ok(id=key_id, token=token)


@require_admin
async def api_turn_key_delete(request: web.Request) -> web.Response:
    if not await TURN.delete_key(request.match_info["key"]):
        return fail("not_found", 404)
    save_state()
    broadcast_refresh()
    return ok()


@require_admin
async def api_turn_credentials(request: web.Request) -> web.Response:
    return ok(items=TURN.credentials(request.match_info["key"]))


@require_admin
async def api_turn_credential_revoke(request: web.Request) -> web.Response:
    return ok() if await TURN.revoke(request.match_info["key"], request.match_info["username"]) else fail("not_found", 404)


@require_admin
async def api_turn_limits(request: web.Request) -> web.Response:
    body = await request.json()
    STATE["turn"]["limits"] = {"user_quota": min(1000, max(0, int(body.get("user_quota") or 0))),
                               "max_mbps": min(10000, max(0, int(body.get("max_mbps") or 0)))}
    save_state()
    TURN.restart()
    broadcast_refresh()
    return ok()


@require_admin
async def api_turn_test(request: web.Request) -> web.Response:
    """대시보드의 연결 시험. 1분짜리 인증을 만들어 브라우저가 직접 중계를 열어 본다."""
    try:
        return ok(**ice_servers(TURN_TEST_KEY, 60))
    except TurnError as exc:
        return fail(str(exc))


# ===== 앱 구성 =====
async def on_startup(app: web.Application) -> None:
    await start_managed()
    await HISTORY.prune()
    prune_usage()
    await TURN.start()
    await CLOUDFLARE.start()
    await GEO.start()
    await UPDATE.start()
    spawn(check_proxied())
    app["ticker"] = asyncio.create_task(ticker())
    app["control"] = await start_control()


async def on_shutdown(app: web.Application) -> None:
    app["ticker"].cancel()
    if app["control"]:
        await app["control"].cleanup()
    for tunnel in list(TUNNELS.values()):
        tunnel.shutdown()
    await asyncio.gather(TURN.stop(), CLOUDFLARE.stop(), GEO.stop(), UPDATE.stop(), *(close_ws(ws, b"server_shutdown") for ws in list(OPEN_SOCKETS)))


async def on_cleanup(app: web.Application) -> None:
    if _state_dirty:
        save_state()
    for store in STORES:
        store.save_now()
    HISTORY.close()


def make_app() -> web.Application:
    app = web.Application(client_max_size=1024 * 1024, middlewares=[gateway])
    get, post, delete = app.router.add_get, app.router.add_post, app.router.add_delete
    get("/_ws", ws_handler)
    get("/_health", health)
    get("/", index)
    get("/login", login_page)
    get("/access", access_page)
    post("/access/login", access_login)
    post("/access/session", access_session)
    get("/access/logout", access_logout)
    get("/access/private", private_handler)
    post("/access/cli-login", access_cli_login)
    get("/metrics", metrics)
    post("/api/access/users", api_access_user_add)
    post("/api/access/users/{name}/password", api_access_user_password)
    delete("/api/access/users/{name}", api_access_user_delete)
    post("/api/access/tokens", api_access_token_add)
    delete("/api/access/tokens/{id}", api_access_token_delete)
    get("/dashboard", dashboard_page)
    get("/admin_ws", admin_ws)
    get("/assets/{name}", asset)
    for path in ("/install.sh", "/install.ps1", "/run.py", "/client.tar.gz"):
        get(path, client_download)
    get("/TunnelerSetup.exe", windows_setup)
    post("/api/login", api_login)
    post("/api/logout", api_logout)
    get("/api/session", api_session)
    get("/api/tunnels", api_snapshot)
    for suffix in ("generate-ice-servers", "generate"):
        post("/v1/turn/keys/{key}/credentials/" + suffix, turn_generate)
    post("/v1/turn/keys/{key}/credentials/{username}/revoke", turn_revoke)
    post("/api/turn/keys", api_turn_key_add)
    delete("/api/turn/keys/{key}", api_turn_key_delete)
    get("/api/turn/keys/{key}/credentials", api_turn_credentials)
    post("/api/turn/keys/{key}/credentials/{username}/revoke", api_turn_credential_revoke)
    post("/api/turn/limits", api_turn_limits)
    post("/api/turn/test", api_turn_test)
    post("/api/cloudflare/{action}", api_cloudflare)
    post("/api/managed", api_managed_create)
    delete("/api/managed/{id}", api_managed_delete)
    get("/api/managed/{id}/token", api_managed_token)
    post("/api/managed/{id}/token/rotate", api_managed_rotate)
    post("/api/managed/{id}/name", api_managed_rename)
    post("/api/managed/{id}/disconnect", api_managed_disconnect)
    post("/api/managed/{id}/routes", api_route_add)
    post("/api/managed/{id}/routes/order", api_route_order)
    post("/api/managed/{id}/routes/{route}", api_route_edit)
    delete("/api/managed/{id}/routes/{route}", api_route_delete)
    post("/api/admin/ip-allow", api_set_ip_allow)
    post("/api/admin/logs/clear", api_logs_clear)
    post("/api/admin/alerts/clear", api_alerts_clear)
    post("/api/admin/schedule", api_schedule_set)
    get("/api/admin/schedule/{sub}", api_schedule_get)
    post("/api/admin/schedule/{sub}", api_schedule_set)
    get("/api/admin/blocks", api_blocks)
    get("/api/admin/blocks/{sub}", api_blocks)
    post("/api/admin/blocks/{action:add|remove|note}", api_block)
    post("/api/admin/blocks/{action:add|remove|note}/{sub}", api_block)
    post("/api/admin/login-unblock", api_login_unblock)
    get("/api/admin/countries", api_countries_get)
    post("/api/admin/countries", api_countries_set)
    post("/api/admin/countries/{sub}", api_countries_set)
    post("/api/admin/bot-blocking", api_set_bot_blocking)
    post("/api/admin/bot-unblock", api_bot_unblock)
    get("/api/stats/usage/all", api_usage_all)
    get("/api/admin/limits/{sub}", api_limits_get)
    post("/api/admin/limits/{sub}", api_limits_set)
    get("/api/admin/clients/{sub}/history", api_client_history)
    get("/api/admin/clients/{sub}/sessions", api_ip_sessions)
    get("/api/admin/history", api_history)
    get("/api/admin/stats", api_stats)
    get("/api/admin/stats/turn", api_stats_turn)
    get("/api/logs/list", api_logs_list)
    get("/api/logs/get", api_logs_get)
    app.on_startup.append(on_startup)
    app.on_shutdown.append(on_shutdown)
    app.on_cleanup.append(on_cleanup)
    return app


async def serve() -> None:
    bind, port = os.getenv("BIND", "0.0.0.0"), env_int("PORT", 8080, 1, 65535)
    runner = web.AppRunner(make_app(), access_log=None, shutdown_timeout=5.0)
    await runner.setup()
    await web.TCPSite(runner, host=bind, port=port, backlog=512).start()
    ring_log(f"SERVER STARTED {APP_VERSION} on {bind}:{port} domain={BASE_DOMAIN or '-'}")
    if not BASE_DOMAIN:
        logger.warning("BASE_DOMAIN이 설정되지 않아 이름만 쓴 호스트명을 등록할 수 없습니다. "
                       "/etc/default/tunneler-server에 BASE_DOMAIN=example.com 형식으로 지정하세요.")
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    ring_log("SERVER STOP")
    await runner.cleanup()


def main() -> None:
    if any(arg in ("-v", "--version") for arg in sys.argv[1:]):
        print(f"{APP_NAME} {APP_VERSION}")
        return
    with contextlib.suppress(ImportError):
        import uvloop  # 설치되어 있으면 사용한다
        uvloop.install()
    asyncio.run(serve())


if __name__ == "__main__":
    main()

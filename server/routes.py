# -*- coding: utf-8 -*-
"""대시보드에서 등록하는 경로의 검증과 매칭.

경로 종류
  http     공개 호스트명(+경로) -> 클라이언트 쪽 웹 서비스
  tcp/udp  서버의 공개 포트     -> 클라이언트 쪽 host:port
  private  비공개 CIDR/호스트명 -> 로그인한 사용자만 클라이언트를 거쳐 접속

같은 호스트명의 규칙은 위에서 아래로 검사하고 처음 맞는 규칙이 요청을 처리한다.
"""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

LABEL = r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
HOSTNAME = re.compile(rf"(\*\.)?{LABEL}(\.{LABEL})+")
LOCAL_HOST = re.compile(r"[A-Za-z0-9_]([A-Za-z0-9_.-]{0,252}[A-Za-z0-9_])?")
KINDS = ("http", "tcp", "udp", "private")


class RouteError(ValueError):
    """사용자가 고칠 수 있는 입력 오류. 첫 인자는 화면이 번역하는 코드다."""


def clean_hostname(raw: Any) -> str:
    text = str(raw or "").strip().rstrip(".").lower()
    wild, name = (True, text[2:]) if text.startswith("*.") else (False, text)
    try:
        name = name.encode("idna").decode("ascii") if not name.isascii() else name
    except UnicodeError:
        raise RouteError("bad_hostname") from None
    full = ("*." if wild else "") + name
    if len(full) > 253 or not HOSTNAME.fullmatch(full) or name.replace(".", "").isdigit():
        raise RouteError("bad_hostname")
    return full


def clean_target(raw: Any) -> str:
    """host:port. IPv6는 [::1]:22 형식."""
    text = str(raw or "").strip()
    text = re.sub(r"^(tcp|udp|ssh|rdp|smb)://", "", text)
    host, _, port = text.rpartition(":")
    if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise RouteError("bad_target")
    if host.startswith("[") and host.endswith("]"):
        try:
            return f"[{ipaddress.IPv6Address(host[1:-1])}]:{int(port)}"
        except ValueError:
            raise RouteError("bad_target") from None
    if not LOCAL_HOST.fullmatch(host):
        raise RouteError("bad_target")
    return f"{host}:{int(port)}"


def clean_service(raw: Any) -> str:
    text = str(raw or "").strip()
    if text == "hello_world":
        return text
    if text.startswith("http_status:"):
        code = text[12:]
        if not re.fullmatch(r"[2-5]\d\d", code):
            raise RouteError("bad_service")
        return text
    for scheme in ("unix:", "unix+tls:"):
        if text.startswith(scheme):
            path = text[len(scheme):]
            if not path.startswith("/") or len(path) > 100 or re.search(r"[\x00-\x1f]", path):
                raise RouteError("bad_service")
            return text
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlsplit(text)
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        raise RouteError("bad_service") from None
    if parts.scheme not in ("http", "https") or parts.query or parts.fragment or parts.username:
        raise RouteError("bad_service")
    if parts.path not in ("", "/"):
        raise RouteError("service_has_path")
    host = f"[{parts.hostname}]" if ":" in (parts.hostname or "") else parts.hostname or ""
    clean_target(f"{host}:{port}")
    return f"{parts.scheme}://{host}" + (f":{parts.port}" if parts.port else "")


def clean_network(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return clean_hostname(text)


def clean_options(raw: Any) -> Dict[str, Any]:
    raw = raw if isinstance(raw, dict) else {}
    out: Dict[str, Any] = {}
    if raw.get("no_tls_verify"):
        out["no_tls_verify"] = True
    for key in ("host_header", "server_name"):
        value = str(raw.get(key) or "").strip()
        if value:
            if len(value) > 253 or not re.fullmatch(r"[A-Za-z0-9_.:\[\]-]+", value):
                raise RouteError("bad_" + key)
            out[key] = value
    try:
        timeout = int(raw.get("connect_timeout") or 0)
    except (TypeError, ValueError):
        raise RouteError("bad_connect_timeout") from None
    if timeout:
        if not 1 <= timeout <= 300:
            raise RouteError("bad_connect_timeout")
        out["connect_timeout"] = timeout
    return out


def clean_access(raw: Any) -> Optional[Dict[str, Any]]:
    """로그인해야 들어갈 수 있는 경로의 규칙. None이면 누구나 들어간다."""
    if not raw:
        return None
    if not isinstance(raw, dict):
        raise RouteError("bad_access")

    def names(key: str) -> List[str]:
        found = raw.get(key)
        found = ["*"] if found is None else found
        if not isinstance(found, list) or len(found) > 500 or not all(isinstance(x, str) and 0 < len(x) <= 64 for x in found):
            raise RouteError("bad_access")
        return ["*"] if "*" in found else sorted(set(found))
    try:
        bypass = [str(ipaddress.ip_network(str(x).strip(), strict=False)) for x in raw.get("bypass") or []]
        hours = int(raw.get("hours") or 24)
    except (ValueError, TypeError):
        raise RouteError("bad_bypass") from None
    if not 1 <= hours <= 720 or len(bypass) > 200:
        raise RouteError("bad_access")
    return {"users": names("users"), "tokens": names("tokens"), "bypass": bypass, "hours": hours}


def clean_route(raw: Any, base_domain: str = "") -> Dict[str, Any]:
    raw = raw if isinstance(raw, dict) else {}
    kind = str(raw.get("type") or "")
    if kind not in KINDS:
        raise RouteError("bad_type")
    route: Dict[str, Any] = {"type": kind, "description": str(raw.get("description") or "").strip()[:200]}
    if kind == "http":
        route["hostname"] = clean_hostname(raw.get("hostname"))
        if route["hostname"] == base_domain:
            raise RouteError("hostname_is_dashboard")
        path = str(raw.get("path") or "").strip()
        if len(path) > 200:
            raise RouteError("bad_path")
        try:
            re.compile(path)
        except re.error:
            raise RouteError("bad_path") from None
        route["path"] = path
        route["service"] = clean_service(raw.get("service"))
        route["options"] = clean_options(raw.get("options"))
        route["access"] = clean_access(raw.get("access"))
    elif kind == "private":
        route["network"] = clean_network(raw.get("network"))
        # 비공개 경로는 항상 인증이 필요하므로 로그인을 건너뛸 IP도 받지 않는다
        rule = raw.get("access") or {}
        route["access"] = clean_access({**rule, "hours": rule.get("hours") or 24, "bypass": []} if isinstance(rule, dict) else rule)
    else:
        route["service"] = clean_target(raw.get("service"))
        try:
            route["port"] = int(raw.get("port") or 0)
        except (TypeError, ValueError):
            raise RouteError("bad_remote_port") from None
        if not 0 <= route["port"] <= 65535:
            raise RouteError("bad_remote_port")
        if kind == "tcp":
            options = raw.get("options")
            route["options"] = {"proxy_protocol": True} if isinstance(options, dict) and options.get("proxy_protocol") else {}
    return route


def normalize_path(raw: str) -> str:
    """매칭에만 쓰는 경로. 앱이 같은 주소로 해석할 표기를 하나로 모아 규칙을 우회하지 못하게 한다."""
    path = unquote(raw.split("?", 1)[0].split("#", 1)[0]).replace("\\", "/")
    out: List[str] = []
    parts = path.split("/")
    for index, part in enumerate(parts):
        part = part.split(";", 1)[0]
        last = index == len(parts) - 1
        if part == "..":
            if out:
                out.pop()
        elif part and part != ".":
            out.append(part)
            continue
        if last and out:
            out.append("")
    return "/" + "/".join(out)


@lru_cache(maxsize=1024)
def _pattern(path: str, flags: int = 0) -> "re.Pattern[str]":
    return re.compile(path, flags)


def path_matches(rule: Dict[str, Any], path: str) -> bool:
    """로그인을 건 경로는 대소문자만 바꿔도 걸린다. /Admin을 /admin으로 여는 앱이 있다.
    '이것만 빼고'를 뜻하는 (?!...)가 느슨해지지 않도록, 적은 그대로 맞는 것도 함께 본다."""
    return bool(_pattern(rule["path"]).search(path) or
                rule.get("access") and _pattern(rule["path"], re.IGNORECASE).search(path))


def host_matches(pattern: str, host: str) -> bool:
    return host.endswith(pattern[1:]) if pattern.startswith("*.") else host == pattern


class RouteTable:
    """전체 터널의 공개 호스트명 색인. 경로가 바뀔 때마다 새로 만든다."""

    def __init__(self, tunnels: Iterable[Tuple[str, List[Dict[str, Any]]]] = ()):
        self.exact: Dict[str, str] = {}
        self.wild: Dict[str, str] = {}
        self.rules: Dict[str, List[Dict[str, Any]]] = {}
        for tunnel_id, routes in tunnels:
            rules = [r for r in routes if r["type"] == "http"]
            self.rules[tunnel_id] = rules
            for rule in rules:
                name = rule["hostname"]
                if name.startswith("*."):
                    self.wild.setdefault(name[1:], tunnel_id)
                else:
                    self.exact.setdefault(name, tunnel_id)

    def owner(self, host: str) -> Optional[str]:
        found = self.exact.get(host)
        at = host.find(".")
        while found is None and at >= 0:  # 가장 구체적인 와일드카드가 이긴다
            found = self.wild.get(host[at:])
            at = host.find(".", at + 1)
        return found

    def holder(self, pattern: str) -> Optional[str]:
        return self.wild.get(pattern[1:]) if pattern.startswith("*.") else self.exact.get(pattern)

    def match(self, host: str, raw_path: str) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """(호스트명을 가진 터널, 처음 맞은 규칙). 호스트명은 있지만 맞는 규칙이 없으면 (터널, None)."""
        tunnel_id = self.owner(host)
        if tunnel_id is None:
            return None, None
        path = None
        for rule in self.rules[tunnel_id]:
            if not host_matches(rule["hostname"], host):
                continue
            if not rule["path"]:
                return tunnel_id, rule
            if path is None:
                path = normalize_path(raw_path)
            if path_matches(rule, path):
                return tunnel_id, rule
        return tunnel_id, None

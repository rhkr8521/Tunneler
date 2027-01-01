# -*- coding: utf-8 -*-
"""경로에 거는 로그인 접근 제어.

사람은 대시보드 주소의 로그인 화면에서 한 번 로그인하고, 프로그램은 서비스 토큰을 헤더로 보낸다.
세션은 서명한 값이라 서버를 다시 시작해도 유지되고, 사용자나 비밀번호가 바뀌면 바로 무효가 된다.

브라우저는 쿠키를 보낼 때 포트를 가리지 않아, 같은 이름의 다른 포트에 있는 앱도 쿠키를 받는다. 그래서
  - 로그인 화면의 세션(login)은 쿠키가 아니라 그 주소만 읽을 수 있는 localStorage에 둔다.
  - 앱 주소의 쿠키(app)는 로그인한 네트워크에서만 통한다. 네트워크가 바뀌면 login 세션으로 다시 받는다.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import time
from typing import Any, Dict, List, Optional, Set

COOKIE = "tunneler_access"
USER_HEADER = "X-Tunneler-User"
ID_HEADER, SECRET_HEADER = "X-Tunneler-Client-Id", "X-Tunneler-Client-Secret"
PRIVATE_HEADERS = {h.lower() for h in (USER_HEADER, ID_HEADER, SECRET_HEADER)}
USER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}")
MAX_SESSION = 30 * 86400
CODE_TTL = 60


class AccessError(ValueError):
    pass


def _scrypt(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32).hex()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def network_of(ip: str) -> str:
    """세션을 묶어 둘 네트워크. 통신사나 사설 릴레이가 바로 옆 주소로 바꾸는 것은 허용한다."""
    return str(ipaddress.ip_network(f"{ip}/{64 if ':' in ip else 24}", strict=False))


class AccessControl:
    def __init__(self, state: Dict[str, Any]):
        self.state = state
        state.setdefault("secret", secrets.token_hex(32))
        state.setdefault("users", {})
        state.setdefault("tokens", {})
        self.used_codes: Dict[str, float] = {}

    # ===== 사용자와 서비스 토큰 =====
    def set_user(self, name: str, password: Any, create: bool) -> None:
        """시간이 걸리는 해시 계산이 들어 있어 별도 스레드에서 부른다."""
        if not USER_NAME.fullmatch(name):
            raise AccessError("bad_user_name")
        if create == (name in self.state["users"]):
            raise AccessError("duplicate_user" if create else "not_found")
        if not isinstance(password, str) or not 8 <= len(password) <= 200:
            raise AccessError("bad_user_password")
        salt = secrets.token_bytes(16)
        old = self.state["users"].get(name) or {}
        self.state["users"][name] = {"salt": salt.hex(), "hash": _scrypt(password, salt), "version": secrets.token_hex(8),
                                     "created_at": old.get("created_at") or time.time(),
                                     "last_login": old.get("last_login") or 0}

    def check_password(self, name: str, password: str) -> bool:
        user = self.state["users"].get(name)
        salt = bytes.fromhex(user["salt"]) if user else b"0" * 16  # 없는 사용자도 같은 시간이 걸리게 한다
        return hmac.compare_digest(_scrypt(password[:200], salt), user["hash"] if user else "0" * 64) and user is not None

    def create_token(self, name: str) -> Any:
        token_id, secret = secrets.token_hex(16), secrets.token_hex(32)
        self.state["tokens"][token_id] = {"name": name, "hash": hashlib.sha256(secret.encode()).hexdigest(),
                                          "created_at": time.time(), "last_used": 0}
        return token_id, secret

    def check_token(self, token_id: str, secret: str) -> bool:
        token = self.state["tokens"].get(token_id)
        digest = hashlib.sha256(secret.encode()).hexdigest()
        return token is not None and hmac.compare_digest(digest, token["hash"])

    # ===== 서명한 세션 =====
    def _sign(self, body: str) -> str:
        return _b64(hmac.new(bytes.fromhex(self.state["secret"]), body.encode(), hashlib.sha256).digest())

    def issue(self, kind: str, user: str, host: str, login_at: float, ttl: float,
              network: str = "") -> str:
        body = _b64(json.dumps({"k": kind, "u": user, "v": self.state["users"][user]["version"], "h": host, "t": int(login_at),
                                "e": int(time.time() + ttl), "n": secrets.token_hex(8), "w": network}, separators=(",", ":")).encode())
        return f"{body}.{self._sign(body)}"

    def read(self, kind: str, token: str, host: str) -> Optional[Dict[str, Any]]:
        body, _, mark = token.partition(".")
        if not mark or not hmac.compare_digest(mark.encode(), self._sign(body).encode()):
            return None
        data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        user = self.state["users"].get(data["u"])
        if data["k"] != kind or data["h"] != host or data["e"] <= time.time() or not user or user["version"] != data["v"]:
            return None
        return data

    def redeem(self, code: str, host: str) -> Optional[Dict[str, Any]]:
        """로그인 화면에서 앱 주소로 넘어올 때 쓰는 일회용 코드."""
        now = time.time()
        self.used_codes = {k: v for k, v in self.used_codes.items() if v > now}
        data = self.read("code", code, host)
        if not data or data["n"] in self.used_codes:
            return None
        self.used_codes[data["n"]] = data["e"]
        return data

    @staticmethod
    def permits_user(rule: Dict[str, Any], user: str) -> bool:
        return "*" in rule["users"] or user in rule["users"]

    @staticmethod
    def permits_token(rule: Dict[str, Any], token_id: str) -> bool:
        return "*" in rule["tokens"] or token_id in rule["tokens"]

    def session(self, rule: Dict[str, Any], cookies: List[str], host: str, network: str) -> str:
        """이 경로에 들어갈 수 있는 사용자 이름. 없으면 빈 문자열."""
        for value in cookies:
            data = self.read("app", value, host)
            if data and data.get("w") == network and time.time() - data["t"] <= rule["hours"] * 3600 and self.permits_user(rule, data["u"]):
                return data["u"]
        return ""

    def names(self) -> Set[str]:
        return set(self.state["users"])

    def snapshot(self) -> Dict[str, Any]:
        return {"users": [{"name": k, "created_at": v["created_at"], "last_login": v.get("last_login") or 0}
                          for k, v in sorted(self.state["users"].items())],
                "tokens": [{"id": k, "name": v["name"], "created_at": v["created_at"], "last_used": v.get("last_used") or 0}
                           for k, v in self.state["tokens"].items()]}

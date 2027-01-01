"""2차 인증. Google Authenticator 같은 앱이 만드는 6자리 번호(RFC 6238 TOTP)를 확인한다."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Any, Dict, Optional
from urllib.parse import quote

PERIOD = 30
PENDING_SECONDS = 600


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code_at(secret: str, step: int) -> str:
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    at = digest[-1] & 15
    return "%06d" % ((int.from_bytes(digest[at:at + 4], "big") & 0x7fffffff) % 1_000_000)


def matching_step(secret: str, code: str, now: float, after: int = 0) -> Optional[int]:
    """번호가 맞는 시간 칸. 시계가 조금 어긋난 경우를 위해 앞뒤 한 칸까지 본다. 이미 쓴 칸은 받지 않는다."""
    code, found = "".join(code.split()), None
    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    for step in range(int(now // PERIOD) - 1, int(now // PERIOD) + 2):
        if hmac.compare_digest(code_at(secret, step), code) and step > after:
            found = step
    return found


class TwoFactor:
    """켜진 상태는 state(정책 파일)에, 등록 중인 비밀 키는 메모리에만 둔다."""

    def __init__(self, state: Dict[str, Any]):
        self.state = state
        self.pending, self.pending_at = "", 0.0

    @property
    def enabled(self) -> bool:
        return bool(self.state.get("secret"))

    def begin(self, account: str, host: str) -> Dict[str, str]:
        self.pending, self.pending_at = new_secret(), time.monotonic()
        label = quote(f"Tunneler:{account}@{host}" if host else f"Tunneler:{account}", safe=":@")
        return {"secret": self.pending, "uri": f"otpauth://totp/{label}?secret={self.pending}&issuer=Tunneler"}

    def confirm(self, code: str) -> bool:
        """앱에 등록한 뒤 처음 나온 번호가 맞아야 켠다. 잘못 등록해 잠기는 일을 막는다."""
        if not self.pending or time.monotonic() - self.pending_at > PENDING_SECONDS:
            return False
        step = matching_step(self.pending, code, time.time())
        if step is None:
            return False
        self.state.clear()
        self.state.update(secret=self.pending, last_step=step, enabled_at=time.time())
        self.pending = ""
        return True

    def check(self, code: str) -> bool:
        step = matching_step(self.state["secret"], code, time.time(), int(self.state.get("last_step") or 0))
        if step is None:
            return False
        self.state["last_step"] = step
        return True

    def disable(self) -> bool:
        was = self.enabled
        self.state.clear()
        self.pending = ""
        return was

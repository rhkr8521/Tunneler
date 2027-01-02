# -*- coding: utf-8 -*-
"""Windows와 macOS 프로그램이 함께 쓰는 토큰 확인과 연결 상태 기록."""
from __future__ import annotations

import base64
import contextlib
import json
import os
import re
from typing import Any, Dict
from urllib.parse import urlsplit

TOKEN = re.compile(r"eyJ[A-Za-z0-9_-]{60,2000}")


class BadToken(ValueError):
    pass


def read_token(text: str) -> str:
    """토큰만 붙여 넣어도, 설치 명령을 통째로 붙여 넣어도 된다."""
    found = TOKEN.search(text)
    if not found or not server_of(found.group()):
        raise BadToken()
    return found.group()


def server_of(token: str) -> str:
    """토큰에 들어 있는 서버의 대시보드 주소"""
    try:
        url = urlsplit(json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))["u"])
    except (ValueError, KeyError, TypeError, AttributeError):
        return ""
    return f"{'https' if url.scheme == 'wss' else 'http'}://{url.netloc}" if url.scheme in ("ws", "wss") and url.netloc else ""


class Status:
    """연결 상태를 창 프로그램이 읽을 수 있게 파일로 남긴다. update는 client.notify 대신 쓴다."""

    def __init__(self, path: str) -> None:
        self.path, self.links, self.name, self.error, self.refused = path, set(), "", "", ""

    def update(self, event: str, link: int, text: str) -> None:
        before = self.now()
        if event == "on":
            self.links.add(link)
            self.name, self.error, self.refused = text, "", ""
        elif event == "refused":
            self.refused = text
        else:
            self.links.discard(link)
            if not self.links:
                self.error = text
        if before != self.now():
            self.save()

    def now(self) -> Dict[str, Any]:
        return {"links": len(self.links), "name": self.name, "error": self.error, "refused": self.refused}

    def save(self) -> None:
        with contextlib.suppress(OSError):  # 창이 읽는 중이면 다음 변화 때 쓴다
            with open(self.path + ".tmp", "w", encoding="utf-8") as f:
                json.dump(self.now(), f, ensure_ascii=False)
            os.replace(self.path + ".tmp", self.path)

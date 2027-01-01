# -*- coding: utf-8 -*-
"""새 버전 확인. 하루에 한 번 GitHub의 최신 배포 주소가 어느 버전으로 넘기는지만 본다.

서버 정보는 보내지 않고, 내려받거나 설치하지도 않는다. UPDATE_CHECK=off면 확인하지 않는다.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Callable, Dict, Optional, Tuple

import aiohttp

CHECK_SECONDS, RETRY_SECONDS = 24 * 3600, 3600


def parse_version(text: str) -> Optional[Tuple[int, ...]]:
    return tuple(map(int, text.split("."))) if re.fullmatch(r"\d{1,6}\.\d{1,6}\.\d{1,6}", text) else None


class UpdateCheck:
    def __init__(self, current: str, releases: str, enabled: bool, changed: Callable[[], None], log: Callable[[str], None]):
        self.current, self.url, self.enabled = current, releases + "latest", enabled and parse_version(current) is not None
        self.changed, self.log = changed, log
        self.latest, self.task = "", None  # type: str, Optional[asyncio.Task]

    def snapshot(self) -> Dict[str, Any]:
        """latest가 비어 있으면 아직 확인하지 못했다."""
        mine, newest = parse_version(self.current), parse_version(self.latest)
        return {"latest": self.latest, "newer": bool(mine and newest and newest > mine)}

    async def check(self) -> None:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as http:
            async with http.head(self.url, allow_redirects=False) as r:
                found = r.headers.get("Location", "").rpartition("/tag/v")[2]
        if parse_version(found) is None:
            raise ValueError(f"unexpected answer (HTTP {r.status})")
        if found != self.latest:
            self.latest = found
            self.changed()

    async def start(self) -> None:
        if self.enabled:
            self.task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)

    async def _run(self) -> None:
        while True:
            wait = CHECK_SECONDS
            try:
                await self.check()
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError) as exc:
                self.log(f"UPDATE check failed: {exc or type(exc).__name__}")
                wait = RETRY_SECONDS
            await asyncio.sleep(wait)

# -*- coding: utf-8 -*-
"""TURN 인증을 모든 서버에서 쓸 수 있게 한다.

발급한 서버가 다른 서버에도 인증을 등록하고, 등록이 확인된 서버의 주소만 앱에 함께 준다. 브라우저는 받은 주소를
모두 시도하므로 한 대가 꺼져 있어도 바로 연결된다. 비밀번호는 보내지 않는다. coturn이 쓰는 해시만 서버마다 만들어 보낸다.
폐기한 인증은 만료될 때까지 적어 두고, 그때 연결되지 않던 서버에도 나중에 알린다.
"""
from __future__ import annotations

import asyncio
import random
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from aiohttp import web

from cluster import Cluster, ClusterError
from turn import TurnService

PLACE_WAIT = 2.0   # 다른 서버의 답을 기다리는 시간. 넘으면 그 서버를 빼고 발급한다
MAX_OTHERS = 2     # 앱에 함께 줄 다른 서버의 수. 브라우저는 받은 주소마다 중계를 하나씩 연다
BATCH = 500
HOST = re.compile(r"[A-Za-z0-9.:-]{1,253}")


class TurnShare:
    def __init__(self, turn: TurnService, cluster: Cluster, spawn: Callable[[Any], Any]):
        self.turn, self.cluster, self.spawn = turn, cluster, spawn
        self.waiting: Dict[str, List[Tuple[List[Any], asyncio.Future]]] = {}
        self.sending: Set[str] = set()
        self.told: Dict[str, int] = {}  # 서버마다 어디까지 폐기를 알렸는지
        self.syncing = False

    def relays(self) -> Dict[str, Dict[str, Any]]:
        """TURN이 돌고 있는 다른 서버. 4.0 서버는 알려 오지 않으므로 빠진다."""
        found = {}
        for server, live in self.cluster.others():
            relay = live.get("relay")
            if relay and not self.cluster.peers[server].error and HOST.fullmatch(str(relay["host"])):
                found[server] = relay
        return found

    # ===== 발급 =====
    async def issue(self, key_id: str, ttl: Any, custom_id: Any = None) -> Tuple[str, str, float, List[Dict[str, Any]]]:
        """인증과, 이 인증을 쓸 수 있는 다른 서버"""
        user, password, expires = self.turn.issue(key_id, ttl, custom_id)
        ready = [s for s in self.relays() if self.cluster.servers[s].get("serving")]
        placed = await self.place(random.sample(ready, min(MAX_OTHERS, len(ready))), key_id, user, password, custom_id, expires - ttl, expires)
        return user, password, expires, placed

    async def place(self, servers: List[str], key_id: str, user: str, password: str, custom_id: Any, created: float,
                    expires: float) -> List[Dict[str, Any]]:
        relays = self.relays()
        servers = [s for s in servers if s in relays]
        results = await asyncio.gather(*(self._place(s, [
            user, key_id, custom_id or "", created, expires, self.turn.digest(user, password, str(relays[s]["realm"]))]) for s in servers))
        return [relays[s] for s, good in zip(servers, results) if good]

    async def _place(self, server: str, row: List[Any]) -> bool:
        done = asyncio.get_running_loop().create_future()
        self.waiting.setdefault(server, []).append((row, done))
        if server not in self.sending:
            self.sending.add(server)
            self.spawn(self._flush(server))
        try:
            return await asyncio.wait_for(done, PLACE_WAIT)
        except asyncio.TimeoutError:
            return False

    async def _flush(self, server: str) -> None:
        """한꺼번에 많이 발급하면 모아서 보낸다."""
        try:
            while self.waiting.get(server):
                batch, self.waiting[server] = self.waiting[server][:BATCH], self.waiting[server][BATCH:]
                batch = [(row, done) for row, done in batch if not done.done()]
                reply = await self._ask(server, {"add": [row for row, _ in batch]}) if batch else None
                added = set((reply or {}).get("added") or ())
                for row, done in batch:
                    if not done.done():
                        done.set_result(row[0] in added)
        finally:
            self.sending.discard(server)
            self.waiting.pop(server, None)

    async def _ask(self, server: str, body: Dict[str, Any], timeout: float = PLACE_WAIT) -> Optional[Dict[str, Any]]:
        try:
            return await self.cluster.send(server, "POST", "/_cluster/turn", body, timeout=timeout)
        except ClusterError:
            return None

    # ===== 폐기 =====
    async def revoke(self, key_id: str, user: str) -> bool:
        row = self.turn.revoke(key_id, user)
        rows = [row or [user, key_id, 0]]
        replies = await asyncio.gather(*(self._ask(s, {"revoke": rows}, 4) for s in self.relays()), self.turn.close_dropped())
        return bool(row) or any(r and r.get("revoked") for r in replies)

    async def sync(self) -> None:
        """몇 초마다 부른다: 폐기한 것을 아직 모르는 서버에 알린다."""
        if self.syncing:
            return
        self.syncing = True
        try:
            for server in self.relays():
                while True:
                    rows = self.turn.revoked_after(self.told.get(server, 0), BATCH)
                    if not rows or not await self._ask(server, {"revoke": [r[1:] for r in rows]}, 8):
                        break
                    self.told[server] = rows[-1][0]
        finally:
            self.syncing = False

    # ===== 다른 서버의 요청 =====
    async def on_turn(self, sender: str, body: Dict[str, Any], request: web.Request) -> Dict[str, Any]:
        reply: Dict[str, Any] = {}
        if body.get("add"):
            reply["added"] = self.turn.adopt(body["add"])
        if body.get("revoke"):
            reply["revoked"] = self.turn.bury(body["revoke"])
            self.spawn(self.turn.close_dropped())
        if body.get("list"):
            reply["items"] = self.turn.credentials(str(body["list"]))
        return reply

    # ===== 화면 =====
    async def credentials(self, key_id: str) -> List[Dict[str, Any]]:
        """모든 서버의 인증. 열린 중계 수는 더한다."""
        replies = await asyncio.gather(*(self._ask(s, {"list": key_id}, 4) for s in self.relays()))
        found: Dict[str, Dict[str, Any]] = {}
        for item in [*self.turn.credentials(key_id), *(i for r in replies if r for i in r.get("items") or ())]:
            same = found.setdefault(item["username"], {**item, "sessions": 0})
            same["sessions"] += item["sessions"]
        return sorted(found.values(), key=lambda i: -i["created"])[:200]

    def snapshot(self) -> Dict[str, Any]:
        data, relays = self.turn.snapshot(), self.relays()
        for relay in relays.values():
            data["sessions"] += sum(relay["sessions"].values())
            for key in data["keys"]:
                key["sessions"] += relay["sessions"].get(key["id"], 0)
        data["others"] = [{"name": self.cluster.name(s), **({k: relays[s][k] for k in ("host", "relay")} if s in relays else {})}
                          for s in self.cluster.peers]
        return data

# -*- coding: utf-8 -*-
"""Cloudflare DNS 연동.

API 토큰을 연결해 두면 웹 주소를 등록할 때 그 도메인의 DNS에 이 서버를 가리키는 CNAME을 만들고,
경로를 지우면 만든 레코드를 회수한다. 사용자가 직접 만든 레코드는 확인을 받기 전에는 바꾸지 않는다.

certbot의 DNS 인증 훅으로도 쓴다: cloudflare.py dns-auth|dns-cleanup <cloudflare.json>
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import re
import socket
import sys
from typing import Any, Callable, Dict, Iterable, List, Optional

import aiohttp
from yarl import URL

API = os.getenv("CLOUDFLARE_API", "https://api.cloudflare.com/client/v4").rstrip("/")
MARK = "Tunneler"  # 이 프로그램이 만든 레코드에 남기는 메모
ADDRESS_TYPES = ("A", "AAAA", "CNAME")
RETRY_SECONDS, REFRESH_SECONDS = 300, 3600
TXT_WAIT = float(os.getenv("CLOUDFLARE_TXT_WAIT") or 10)  # 새 TXT 레코드가 모든 네임서버에 퍼질 시간(초)


class CloudflareError(Exception):
    """첫 인자는 화면이 번역하는 코드, detail은 Cloudflare가 알려 준 이유."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(code)
        self.code, self.detail = code, detail


async def call(http: aiohttp.ClientSession, token: str, method: str, path: str, **kw: Any) -> Any:
    try:
        async with http.request(method, API + path, headers={"Authorization": f"Bearer {token}"},
                                timeout=aiohttp.ClientTimeout(total=20), **kw) as response:
            status, data = response.status, await response.json(content_type=None)
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as exc:
        raise CloudflareError("cf_unreachable", str(exc) or type(exc).__name__) from None
    if isinstance(data, dict) and data.get("success") and status < 400:
        return data
    errors = data.get("errors") if isinstance(data, dict) else None
    detail = "; ".join(str(e.get("message") or e.get("code")) for e in errors or [] if isinstance(e, dict))[:300]
    code = {401: "cf_forbidden", 403: "cf_forbidden", 404: "cf_not_found"}.get(status, "cf_error")
    raise CloudflareError(code, detail or f"HTTP {status}")


async def check_token(token: str, zone: Dict[str, str]) -> None:
    """이 컴퓨터에서 토큰을 쓸 수 있는지. 토큰에 IP 제한이 있으면 다른 서버에서는 거절될 수 있다."""
    async with aiohttp.ClientSession() as http:
        await call(http, token, "GET", f"/zones/{zone['id']}/dns_records", params={"per_page": "1"})


async def my_addresses() -> List[str]:
    """Cloudflare에 보이는 이 컴퓨터의 IP. 토큰의 IP 제한에 추가할 값이다."""
    async def ask(family: int) -> str:
        with contextlib.suppress(Exception):  # IPv6가 없는 컴퓨터 등. 안내에만 쓰는 값이라 못 얻어도 된다
            async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(family=family)) as http:
                async with http.get(str(URL(API).origin()) + "/cdn-cgi/trace", timeout=aiohttp.ClientTimeout(total=5)) as r:
                    found = re.search(rb"^ip=([0-9a-fA-F.:]{3,45})$", await r.content.read(4096), re.M)
                    return str(ipaddress.ip_address(found[1].decode())) if found else ""
        return ""
    return [ip for ip in await asyncio.gather(ask(socket.AF_INET), ask(socket.AF_INET6)) if ip]


def zone_of(host: str, zones: Iterable[Dict[str, str]]) -> Optional[Dict[str, str]]:
    name = host[2:] if host.startswith("*.") else host
    found = [z for z in zones if name == z["name"] or name.endswith("." + z["name"])]
    return max(found, key=lambda z: len(z["name"])) if found else None


def cert_group(host: str, zone: str) -> str:
    """host를 덮는 인증서의 기준 이름. 인증서는 '이름'과 '*.이름'을 함께 담는다."""
    parent = host.partition(".")[2]
    return parent if parent == zone or parent.endswith("." + zone) else zone


class Cloudflare:
    def __init__(self, path: str, target: str, hosts: Callable[[], Iterable[str]], changed: Callable[[], None],
                 write: Callable[[str, bytes], None], log: Callable[[str], None]):
        self.path, self.target, self.hosts, self.changed, self.write, self.log = path, target, hosts, changed, write, log
        self.active: Callable[[], bool] = lambda: True  # 서버가 여러 대면 메인만 웹 주소의 레코드를 맞춘다
        self.data: Dict[str, Any] = {}
        self.status: Dict[str, Dict[str, str]] = {}
        self.error = ""
        self.http: Any = None
        self.task: Any = None
        self.wake: Any = None
        self.lock: Any = None
        with contextlib.suppress(FileNotFoundError):
            try:
                with open(path, encoding="utf-8") as f:
                    self.data = json.load(f)
            except ValueError:
                log("CLOUDFLARE the settings file is damaged; connect again in the dashboard")

    @property
    def zones(self) -> List[Dict[str, str]]:
        return self.data.get("zones") or []

    @property
    def records(self) -> Dict[str, Dict[str, str]]:
        return self.data.setdefault("records", {})

    def save(self) -> None:
        self.write(self.path, json.dumps(self.data, ensure_ascii=False).encode())

    def snapshot(self) -> Dict[str, Any]:
        return {"connected": bool(self.data.get("token")), "proxied": bool(self.data.get("proxied")),
                "zones": [z["name"] for z in self.zones], "error": self.error, "dns": self.status}

    def group(self, host: str) -> str:
        zone = zone_of(host, self.zones)
        return cert_group(host, zone["name"]) if zone else ""

    # ----- 시작과 종료 -----
    async def start(self) -> None:
        self.wake, self.lock = asyncio.Event(), asyncio.Lock()
        self.http = aiohttp.ClientSession()
        self.task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
            await self.http.close()

    def kick(self) -> None:
        """경로나 설정이 바뀌었다. 곧 DNS를 맞춘다."""
        if self.wake and self.data.get("token"):
            self.wake.set()

    async def _run(self) -> None:
        refreshed = 0.0
        loop = asyncio.get_running_loop()
        while True:
            self.wake.clear()
            if self.data.get("token") and self.active():
                try:
                    async with self.lock:
                        if loop.time() - refreshed > REFRESH_SECONDS or not refreshed:
                            await self._load_zones()
                            refreshed = loop.time()
                        await self._sync()
                except CloudflareError as exc:
                    self._fail(exc)
                except Exception as exc:  # 예상하지 못한 응답 때문에 멈추지 않는다
                    self._fail(CloudflareError("cf_error", f"{type(exc).__name__}: {exc}"))
                self.changed()
            waiting = self.error or any(s["state"] in ("failed", "conflict") for s in self.status.values())
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self.wake.wait(), RETRY_SECONDS if waiting else REFRESH_SECONDS)

    def _fail(self, exc: CloudflareError) -> None:
        if self.error != exc.code:
            self.log(f"CLOUDFLARE {exc.code}: {exc.detail}")
        self.error = exc.code
        for host in self.hosts():
            if zone_of(host, self.zones) and self.status.get(host, {}).get("state") in (None, "pending"):
                self.status[host] = {"state": "failed", "code": exc.code, "detail": exc.detail}

    async def _call(self, method: str, path: str, **kw: Any) -> Any:
        return (await call(self.http, self.data["token"], method, path, **kw)).get("result")

    # ----- 연결 -----
    @staticmethod
    async def _zones(http: aiohttp.ClientSession, token: str) -> List[Dict[str, str]]:
        found, page = [], 1
        while page <= 20:
            data = await call(http, token, "GET", "/zones", params={"per_page": "50", "page": str(page), "status": "active"})
            found += [{"id": str(z["id"]), "name": str(z["name"]).lower()} for z in data["result"]]
            if page >= ((data.get("result_info") or {}).get("total_pages") or 1):
                break
            page += 1
        # 이 값들은 API 주소와 인증서 이름에 쓰인다
        return sorted((z for z in found if re.fullmatch(r"[0-9A-Za-z_-]+", z["id"])
                       and re.fullmatch(r"([a-z0-9-]+\.)+[a-z0-9-]+", z["name"])), key=lambda z: z["name"])

    async def _load_zones(self) -> None:
        zones = await self._zones(self.http, self.data["token"])
        self.error = ""
        if zones != self.zones:
            self.data["zones"] = zones
            self.save()

    async def connect(self, token: str) -> None:
        token = token.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{20,200}", token):
            raise CloudflareError("cf_bad_token")
        try:
            zones = await self._zones(self.http, token)
        except CloudflareError as exc:
            if exc.code == "cf_unreachable":
                raise
            raise CloudflareError("cf_bad_token", exc.detail) from None
        if not zones:
            raise CloudflareError("cf_no_zones")
        async with self.lock:
            self.data.update(token=token, zones=zones)
            self.data.setdefault("proxied", False)
            self.error = ""
            self.save()
        self.kick()

    async def disconnect(self) -> None:
        """토큰을 지운다. 만들어 둔 레코드는 계속 동작하도록 남긴다."""
        async with self.lock:
            self.data, self.status, self.error = {}, {}, ""
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.path)

    async def set_proxied(self, on: bool) -> None:
        async with self.lock:
            if not self.data.get("token"):
                raise CloudflareError("cf_not_connected")
            self.data["proxied"] = on
            self.save()
        self.kick()

    def adopt(self, data: Dict[str, Any]) -> None:
        """메인 서버의 연결 정보를 그대로 쓴다."""
        if data == self.data:
            return
        self.data = data
        if data:
            self.save()
            self.kick()
        else:
            self.status, self.error = {}, ""
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.path)

    # ----- 서버 주소 (A, AAAA) -----
    def _zone(self, name: str) -> Dict[str, str]:
        zone = zone_of(name, self.zones)
        if not zone or not self.data.get("token"):
            raise CloudflareError("cf_not_connected")
        return zone

    async def records_of(self, name: str) -> List[Dict[str, Any]]:
        return await self._existing(name, self._zone(name))

    async def addresses(self, name: str) -> List[str]:
        return [str(r["content"]) for r in await self.records_of(name) if r["type"] in ("A", "AAAA")]

    async def set_addresses(self, name: str, want: Iterable[str], known: Iterable[str], strict: bool = False) -> None:
        """name이 want를 가리키게 한다. known에 없는 주소는 사용자가 직접 넣은 것이므로 지우지 않는다."""
        zone, want, known = self._zone(name), list(want), set(known)
        path = f"/zones/{zone['id']}/dns_records"
        found = await self._existing(name, zone)
        if any(r["type"] == "CNAME" for r in found) or (strict and any(r["content"] not in known for r in found)):
            raise CloudflareError("dns_record_exists", ", ".join(f"{r['type']} {r.get('content')}" for r in found[:4]))
        if any(r.get("proxied") for r in found):
            raise CloudflareError("shared_is_proxied", name)
        have = {r["content"]: r for r in found}
        for ip in want:  # 먼저 넣고 나중에 지운다. 잠깐이라도 주소가 없는 이름이 되지 않게 한다
            if ip not in have:
                await self._call("POST", path, json={"type": "AAAA" if ":" in ip else "A", "name": name, "content": ip,
                                                     "ttl": 60, "proxied": False, "comment": MARK})
                self.log(f"CLOUDFLARE {name} -> {ip}")
            elif have[ip].get("ttl") != 60:
                await self._call("PATCH", f"{path}/{have[ip]['id']}", json={"ttl": 60})
        for ip, record in have.items():
            if ip in known and ip not in want:
                with contextlib.suppress(CloudflareError) if not want else contextlib.nullcontext():
                    await self._call("DELETE", f"{path}/{record['id']}")
                    self.log(f"CLOUDFLARE {name} no longer -> {ip}")

    # ----- DNS 맞추기 -----
    def _wanted(self, host: str, zone: Dict[str, str]) -> Dict[str, Any]:
        # Cloudflare의 기본 인증서는 한 단계 아래 이름까지만 덮으므로 더 깊은 이름은 프록시를 쓰지 않는다
        shallow = cert_group(host, zone["name"]) == zone["name"]
        return {"type": "CNAME", "name": host, "content": self.target, "ttl": 1, "comment": MARK,
                "proxied": bool(self.data.get("proxied")) and shallow}

    async def _existing(self, host: str, zone: Dict[str, str]) -> List[Dict[str, Any]]:
        found = await self._call("GET", f"/zones/{zone['id']}/dns_records", params={"name": host, "per_page": "100"})
        return [r for r in found or [] if r.get("type") in ADDRESS_TYPES and str(r.get("name")).lower() == host]

    def _remember(self, host: str, zone: Dict[str, str], record: Dict[str, Any]) -> None:
        self.records[host] = {"zone": zone["id"], "id": str(record["id"]), "content": self.target}
        self.save()

    async def _create(self, host: str, zone: Dict[str, str]) -> None:
        record = await self._call("POST", f"/zones/{zone['id']}/dns_records", json=self._wanted(host, zone))
        self._remember(host, zone, record)
        self.log(f"CLOUDFLARE created CNAME {host} -> {self.target}")

    async def _same_server(self, found: List[Dict[str, Any]]) -> bool:
        """직접 만든 A 레코드가 이미 이 서버를 가리키는지"""
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(self.target, None, type=socket.SOCK_STREAM)
        except OSError:
            return False
        here = {info[4][0] for info in infos}
        return all(r["type"] in ("A", "AAAA") and r.get("content") in here for r in found)

    async def _ensure(self, host: str, zone: Dict[str, str]) -> Dict[str, str]:
        found, want, mine = await self._existing(host, zone), self._wanted(host, zone), self.records.get(host)
        if not found:
            await self._create(host, zone)
            return {"state": "ok"}
        first = found[0]
        content = str(first.get("content") or "").lower().rstrip(".")
        ours = len(found) == 1 and first["type"] == "CNAME" and (
            (mine and str(first["id"]) == mine["id"] and content in (mine["content"], self.target))
            or (str(first.get("comment") or "") == MARK and content == self.target))
        if ours:
            if content != self.target or bool(first.get("proxied")) != want["proxied"]:
                await self._call("PATCH", f"/zones/{zone['id']}/dns_records/{first['id']}",
                                 json={"content": self.target, "proxied": want["proxied"]})
            if not mine or mine["id"] != str(first["id"]) or mine["content"] != self.target:
                self._remember(host, zone, first)
            return {"state": "ok"}
        if self.records.pop(host, None):  # 사용자가 Cloudflare에서 바꿨다. 이제 우리 것이 아니다
            self.save()
        if all(r["type"] == "CNAME" and str(r.get("content")).lower().rstrip(".") == self.target for r in found) \
                or await self._same_server(found):
            return {"state": "ok"}
        return {"state": "conflict", "detail": ", ".join(f"{r['type']} {r.get('content')}" for r in found[:4])}

    async def _forget(self, host: str, record: Dict[str, str]) -> None:
        """우리가 만들었고 그대로 남아 있는 레코드만 지운다."""
        path = f"/zones/{record['zone']}/dns_records/{record['id']}"
        try:
            live = await self._call("GET", path)
            if str(live.get("name")).lower() == host and str(live.get("content")).lower().rstrip(".") == record["content"]:
                await self._call("DELETE", path)
                self.log(f"CLOUDFLARE removed CNAME {host}")
        except CloudflareError as exc:
            if exc.code != "cf_not_found":
                raise
        self.records.pop(host, None)
        self.save()

    async def _sync(self) -> None:
        zones = {h: z for h in sorted(set(self.hosts())) for z in [zone_of(h, self.zones)] if z}
        before, self.status = self.status, {h: self.status.get(h) or {"state": "pending"} for h in zones}
        if set(before) != set(self.status):
            self.changed()
        for host, record in list(self.records.items()):
            if host not in zones:
                try:
                    await self._forget(host, record)
                except CloudflareError as exc:
                    if exc.code == "cf_unreachable":
                        raise
                    self.log(f"CLOUDFLARE could not remove {host}: {exc.detail}")
        for host, zone in zones.items():
            try:
                self.status[host] = await self._ensure(host, zone)
            except CloudflareError as exc:
                self.status[host] = {"state": "failed", "code": exc.code, "detail": exc.detail}
                self.log(f"CLOUDFLARE {host} failed: {exc.code} {exc.detail}")
            self.changed()

    async def replace(self, host: str) -> None:
        """사용자가 확인한 경우에만 기존 레코드를 이 서버로 바꾼다. 만들지 못하면 되돌린다."""
        async with self.lock:
            zone = zone_of(host, self.zones) if host in set(self.hosts()) else None
            if not zone or not self.data.get("token"):
                raise CloudflareError("cf_not_connected")
            removed = []
            try:
                for record in await self._existing(host, zone):
                    await self._call("DELETE", f"/zones/{zone['id']}/dns_records/{record['id']}")
                    removed.append(record)
                    self.log(f"CLOUDFLARE removed {record['type']} {host} -> {record.get('content')} (replaced by admin)")
                await self._create(host, zone)
            except CloudflareError:
                for record in removed:
                    with contextlib.suppress(CloudflareError):
                        await self._call("POST", f"/zones/{zone['id']}/dns_records", json={
                            k: record[k] for k in ("type", "name", "content", "ttl", "proxied", "comment") if record.get(k) is not None})
                raise
            self.status[host] = {"state": "ok"}
        self.changed()


# ===== certbot 훅 =====
async def hook(action: str, path: str) -> None:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    domain, value = os.environ["CERTBOT_DOMAIN"], os.environ["CERTBOT_VALIDATION"]
    zone = zone_of(domain, data["zones"])
    if not zone:
        raise CloudflareError("cf_no_zones", domain)
    name, records = f"_acme-challenge.{domain}", f"/zones/{zone['id']}/dns_records"
    async with aiohttp.ClientSession() as http:
        if action == "dns-auth":
            await call(http, data["token"], "POST", records,
                       json={"type": "TXT", "name": name, "content": value, "ttl": 120, "comment": MARK})
            if not int(os.getenv("CERTBOT_REMAINING_CHALLENGES") or 0):
                await asyncio.sleep(TXT_WAIT)
            return
        found = (await call(http, data["token"], "GET", records, params={"type": "TXT", "name": name, "per_page": "100"}))["result"]
        for record in found:
            if record.get("name") == name and str(record.get("content")).strip('"') == value:
                await call(http, data["token"], "DELETE", f"{records}/{record['id']}")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("dns-auth", "dns-cleanup"):
        sys.exit("usage: cloudflare.py dns-auth|dns-cleanup <cloudflare.json>")
    try:
        asyncio.run(hook(sys.argv[1], sys.argv[2]))
    except CloudflareError as error:
        sys.exit(f"{error.code}: {error.detail}")

"""IP 주소가 어느 나라 것인지 찾는다.

데이터는 ip-location-db의 geo-whois-asn-country(CC0)를 쓴다. 일주일마다 새로 받고,
방문자의 IP는 밖으로 보내지 않는다. GEO_SOURCE=off면 내려받지 않는다.
"""
from __future__ import annotations

import asyncio
import contextlib
import functools
import ipaddress
import json
import os
import sys
import time
from array import array
from bisect import bisect_right
from typing import Any, Callable, Dict, List, Optional, Tuple

import aiohttp

SOURCE = "https://cdn.jsdelivr.net/npm/@ip-location-db/geo-whois-asn-country"
MAX_BYTES = 64 * 1024 * 1024
REFRESH_SECONDS = 7 * 86400
RETRY_SECONDS = 3600
CODES = tuple("""
AD AE AF AG AI AL AM AN AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW
BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ
FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ
IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH
MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL
PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD
TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW
""".split())
_INDEX = {code: i for i, code in enumerate(CODES)}
Ranges = Tuple[array, array, array]  # 시작, 끝, 국가 번호


class GeoError(Exception):
    pass


def parse(text: str, kind: str, shift: int) -> Ranges:
    """'시작,끝,국가' 줄을 정렬된 배열로 바꾼다. 이어지는 같은 나라는 합친다."""
    starts, ends, codes = array(kind), array(kind), array("B")
    for line in text.splitlines():
        first, last, code = line.split(",")
        index = _INDEX.get(code)
        if index is None:  # 아직 모르는 국가 코드
            continue
        low, high = int(first) >> shift, int(last) >> shift
        if high < low or (starts and low < starts[-1]):
            raise ValueError("정렬되지 않은 데이터")
        if starts and codes[-1] == index and low <= ends[-1] + 1:
            ends[-1] = max(high, ends[-1])
        else:
            starts.append(low)
            ends.append(high)
            codes.append(index)
    return starts, ends, codes


class GeoDB:
    def __init__(self, path: str, changed: Callable[[], None], log: Callable[[str], None], source: str = ""):
        self.path, self.changed, self.log = path, changed, log
        self.source = (source or SOURCE).rstrip("/")
        self.tables: Optional[Tuple[Ranges, Ranges]] = None
        self.updated_at, self.error = 0.0, ""
        self.lock: Any = None
        self.task: Optional[asyncio.Task] = None
        self._find = functools.lru_cache(maxsize=16384)(self._lookup)
        self._load()

    # ----- 조회 -----
    def country(self, ip: str) -> Optional[str]:
        """국가 코드. 알 수 없으면 빈 문자열, 사설망처럼 나라가 없는 주소면 None."""
        return self._find(ip)

    def _lookup(self, ip: str) -> Optional[str]:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return ""
        if not address.is_global:
            return None
        if self.tables is None:
            return ""
        # IPv6는 앞 64비트만 비교한다
        value = int(address) if address.version == 4 else int(address) >> 64
        starts, ends, codes = self.tables[address.version == 6]
        at = bisect_right(starts, value) - 1
        return CODES[codes[at]] if at >= 0 and value <= ends[at] else ""

    def snapshot(self) -> Dict[str, Any]:
        return {"ready": self.tables is not None, "updated_at": self.updated_at, "error": self.error}

    # ----- 저장 -----
    def _use(self, tables: Tuple[Ranges, Ranges], updated_at: float) -> None:
        self.tables, self.updated_at, self.error = tables, updated_at, ""
        self._find.cache_clear()

    def _load(self) -> None:
        try:
            with open(self.path, "rb") as f:
                head = json.loads(f.readline())
                if head["codes"] != list(CODES) or head["order"] != sys.byteorder:
                    return
                parts: List[array] = []
                for kind, count in head["parts"]:
                    part = array(kind)
                    part.fromfile(f, count)
                    parts.append(part)
            if len(parts) == 6 and all(len(parts[i]) == len(parts[i - i % 3]) for i in range(6)):
                self._use((tuple(parts[:3]), tuple(parts[3:])), float(head["updated_at"]))  # type: ignore[arg-type]
        except FileNotFoundError:
            pass
        except (OSError, EOFError, ValueError, KeyError, TypeError) as exc:
            self.log(f"GEO cannot read saved data: {exc}")

    def _save(self, tables: Tuple[Ranges, Ranges], updated_at: float) -> None:
        parts = [part for table in tables for part in table]
        head = {"codes": list(CODES), "order": sys.byteorder, "updated_at": updated_at,
                "parts": [[part.typecode, len(part)] for part in parts]}
        temporary = self.path + ".tmp"
        with open(temporary, "wb") as f:
            f.write(json.dumps(head).encode() + b"\n")
            for part in parts:
                part.tofile(f)
        os.replace(temporary, self.path)

    # ----- 내려받기 -----
    async def _fetch(self, http: aiohttp.ClientSession, version: str) -> str:
        async with http.get(f"{self.source}/geo-whois-asn-country-{version}-num.csv") as r:
            if r.status != 200:
                raise GeoError(f"HTTP {r.status}")
            data = bytearray()
            async for chunk in r.content.iter_chunked(1 << 16):
                data += chunk
                if len(data) > MAX_BYTES:
                    raise GeoError("too large")
            return data.decode("ascii")

    async def update(self) -> None:
        """새 데이터를 받아 바꾼다. 실패하면 쓰던 데이터를 그대로 둔다."""
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=45, sock_connect=10)) as http:
                v4, v6 = await asyncio.gather(self._fetch(http, "ipv4"), self._fetch(http, "ipv6"))

            def build() -> Tuple[Tuple[Ranges, Ranges], float]:
                tables, now = (parse(v4, "I", 0), parse(v6, "Q", 64)), time.time()
                if not all(table[0] for table in tables):
                    raise GeoError("empty data")
                if self.tables and len(tables[0][0]) < len(self.tables[0][0]) // 2:
                    raise GeoError("incomplete data")
                self._save(tables, now)
                return tables, now

            self._use(*await asyncio.get_running_loop().run_in_executor(None, build))
        except (GeoError, aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError, OverflowError) as exc:
            self.error = str(exc) or type(exc).__name__
            self.log(f"GEO update failed: {self.error}")
            raise GeoError(self.error) from exc
        self.log(f"GEO country data updated: {sum(len(t[0]) for t in self.tables or ())} ranges")

    async def ensure(self) -> None:
        """규칙을 저장하기 전에 데이터가 있는지 확인한다."""
        async with self.lock:
            if self.tables is None:
                if self.source == "off":
                    raise GeoError("GEO_SOURCE=off")
                await self.update()

    async def start(self) -> None:
        self.lock = asyncio.Lock()
        self.task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)

    async def _run(self) -> None:
        while True:
            if self.source != "off" and time.time() - self.updated_at > REFRESH_SECONDS:
                with contextlib.suppress(GeoError):
                    async with self.lock:
                        await self.update()
                self.changed()
            await asyncio.sleep(RETRY_SECONDS)

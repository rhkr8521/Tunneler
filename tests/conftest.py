"""실제 server.py와 client.py를 프로세스로 띄우는 통합 테스트 도구."""
import asyncio
import contextlib
import itertools
import json
import os
import socket
import sys
from pathlib import Path
from types import SimpleNamespace

import aiohttp
import pytest
from aiohttp import web

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
BROWSER = {"User-Agent": "Mozilla/5.0"}
AUTH = aiohttp.BasicAuth("admin", "test-password")
_worker = int((os.getenv("PYTEST_XDIST_WORKER") or "gw0")[2:])
_blocks = itertools.count(22000 + _worker * 1000, 60)  # 임시 포트 범위(32768~) 밖


class Env:
    def __init__(self, tmp: Path):
        self.dir, self.port = tmp, next(_blocks)
        self.local, self.echo_port = self.port + 1, self.port + 2
        self.tcp, self.udp = (self.port + 10, self.port + 29), (self.port + 30, self.port + 49)
        self.url = f"http://127.0.0.1:{self.port}"
        self.procs, self.http, self.runners, self.servers = [], None, [], []

    async def server(self, state=None, **extra):
        if state is not None:
            (self.dir / "admin_state.json").write_text(state if isinstance(state, str) else json.dumps(state))
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "DATA_DIR": str(self.dir), "LOG_DIR": str(self.dir / "log"),
               "ADMIN_STATE_FILE": str(self.dir / "admin_state.json"),
               "USAGE_FILE": str(self.dir / "usage.json"), "IPHIST_FILE": str(self.dir / "h.json"),
               "IPHIST_TIMES_FILE": str(self.dir / "ht.json"), "SESSIONS_FILE": str(self.dir / "s.json"),
               "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "test-password", "BASE_DOMAIN": "example.com", "PUBLIC_URL": self.url,
               "TCP_PORT_RANGE": "%d-%d" % self.tcp, "UDP_PORT_RANGE": "%d-%d" % self.udp,
               "BIND": "127.0.0.1", "PORT": str(self.port), **extra}
        out = open(self.dir / "server.out", "ab")
        proc = await asyncio.create_subprocess_exec(sys.executable, "-W", "ignore", str(ROOT / "server/server.py"),
                                                    env=env, stdout=out, stderr=out)
        self.procs.append(proc)
        for _ in range(150):
            if proc.returncode is not None:
                break
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                break
            await asyncio.sleep(0.05)
        return proc

    async def connect(self, token, *args, env=None, wait=4):
        """대시보드에서 만든 터널에 토큰만으로 연결한다."""
        path = self.dir / f"client-{len(self.procs)}.out"
        out = open(path, "wb")
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-u", str(ROOT / "client/client.py"), "run", *args,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "TUNNEL_TOKEN": token, **(env or {})},
            stdout=out, stderr=out)
        self.procs.append(proc)
        proc.log = path
        if wait:
            await self.until(lambda: path.read_text().count("[OK]") >= wait, path.read_text)
        return proc

    async def create(self, name="web"):
        status, data = await self.admin("/api/managed", {"name": name})
        assert status == 200, data
        return data["id"], data["token"]

    async def route(self, tunnel, want=200, **fields):
        status, data = await self.admin(f"/api/managed/{tunnel}/routes", fields)
        assert status == want, data
        return data.get("route") or data["reason"]

    async def managed(self, tunnel):
        return next(t for t in (await self.snapshot())["tunnels"] if t["id"] == tunnel)

    async def tunnel(self, http=None, tcp=(), udp=(), host="mybox.example.com"):
        """경로까지 등록해 연결한 터널. 공개 포트는 등록한 순서대로 ports에 있다."""
        tid, token = await self.create(host)
        if http:
            await self.route(tid, type="http", hostname=host, service=http)
        ports = [(await self.route(tid, type=kind, service=service))["port"]
                 for kind, services in (("tcp", tcp), ("udp", udp)) for service in services]
        return SimpleNamespace(id=tid, token=token, ports=ports, client=await self.connect(token))

    async def until(self, check, describe=lambda: "", timeout=8.0):
        for _ in range(int(timeout / 0.05)):
            value = check()
            if asyncio.iscoroutine(value):
                value = await value
            if value:
                return value
            await asyncio.sleep(0.05)
        raise AssertionError(f"조건이 충족되지 않음: {describe()}")

    async def app(self, *routes):
        app = web.Application(client_max_size=1 << 30)
        app.add_routes(list(routes) or [web.route("*", "/{t:.*}", lambda r: web.Response(text="APP " + r.path))])
        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", self.local).start()
        self.runners.append(runner)
        return f"http://127.0.0.1:{self.local}"

    async def echo(self):
        async def handle(reader, writer):
            with contextlib.suppress(OSError):
                while data := await reader.read(65536):
                    writer.write(data)
                    await writer.drain()
            writer.close()
        self.servers.append(await asyncio.start_server(handle, "127.0.0.1", self.echo_port))
        return f"127.0.0.1:{self.echo_port}"

    async def knock(self, **hello):
        """서버에 직접 연결 요청을 보내고 첫 답을 받는다."""
        ws = await self.http.ws_connect(self.url + "/_ws")
        await ws.send_json({"type": "connect", "connector": "c", **hello})
        return ws, json.loads((await ws.receive(timeout=5)).data)

    def visit(self, method, path, host="mybox.example.com", ip="203.0.113.10", headers=None, **kw):
        merged = {**BROWSER, "Host": host, "X-Forwarded-For": ip, **(headers or {})}
        return self.http.request(method, self.url + path, headers=merged, **kw)

    async def snapshot(self):
        async with self.http.get(self.url + "/api/tunnels", auth=AUTH) as r:
            assert r.status == 200, await r.text()
            return await r.json()

    async def admin(self, path, body, method="POST"):
        async with self.http.request(method, self.url + path, json=body, auth=AUTH) as r:
            return r.status, await r.json()

    async def close(self):
        await self.http.close()
        for proc in self.procs:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        for server in self.servers:
            server.close()
        for runner in self.runners:
            await runner.cleanup()


@pytest.fixture
def run(tmp_path):
    """테스트 본문(코루틴 함수)을 제한 시간 안에서 실행한다."""
    def runner(body, timeout=45):
        async def main():
            env = Env(tmp_path)
            env.http = aiohttp.ClientSession(auto_decompress=False, cookie_jar=aiohttp.DummyCookieJar())
            try:
                await asyncio.wait_for(body(env), timeout)
            finally:
                await env.close()
        asyncio.run(main())
    return runner

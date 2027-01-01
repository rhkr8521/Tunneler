import asyncio
import base64
import os
import re
import resource
import socket
import struct
import subprocess
import sys
from pathlib import Path

import aiohttp
from aiohttp import web

from conftest import BROWSER, ROOT


def memory(pid):
    return int(re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{pid}/status").read_text())[1]) // 1024


def test_connections_without_a_token_cannot_fill_the_memory(run):
    async def body(env):
        proc = await env.server()
        tid, token = await env.create()
        before, held = memory(proc.pid), []

        async def one():
            reader, writer = await asyncio.open_connection("127.0.0.1", env.port)
            key = base64.b64encode(os.urandom(16)).decode()
            writer.write(f"GET /_ws HTTP/1.1\r\nHost: x.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                         f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n".encode())
            status = (await reader.readuntil(b"\r\n\r\n")).split()[1]
            held.append(writer)
            if status != b"101":
                return status
            writer.write(b"\x82\xff" + struct.pack(">Q", 15 << 20) + bytes(4))
            try:
                for _ in range(14):
                    writer.write(bytes(1 << 20))
                    await writer.drain()
            except ConnectionError:
                pass
            return status
        await asyncio.wait_for(asyncio.gather(*(one() for _ in range(20))), 20)
        assert memory(proc.pid) - before < 60
        # 아무것도 보내지 않고 기다리는 연결도 IP마다 제한한다
        idle = []
        for _ in range(70):
            idle.append(await env.http.get(env.url + "/_ws", headers={
                "Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
                "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(), "X-Forwarded-For": "203.0.113.50"}))
        assert [r.status for r in idle].count(503) == 6
        await env.connect(token)  # 다른 IP의 정상 클라이언트는 연결된다
        for item in idle + held:
            item.close()
    run(body)


def test_wildcard_route_leaves_the_dashboard_alone(run):
    async def body(env):
        await env.server(BASE_DOMAIN="tunnel.example.com")
        tid, token = await env.create()
        await env.route(tid, type="http", hostname="*.example.com", service=await env.app())
        await env.connect(token)
        async with env.visit("GET", "/x", host="rb.example.com") as r:
            assert r.status == 200 and (await r.text()).startswith("APP")
        for path, status in (("/login", 200), ("/_ws", 400), ("/dashboard", 302)):
            async with env.visit("GET", path, host="tunnel.example.com", allow_redirects=False) as r:
                assert r.status == status and not (await r.text()).startswith("APP")
    run(body)


def test_login_code_is_not_sent_to_another_port(run):
    async def body(env):
        await env.server()
        tid, token = await env.create()
        await env.admin("/api/access/users", {"name": "kim", "password": "long-password"})
        await env.route(tid, type="http", hostname="a.example.com", service=await env.app(), access={"users": ["*"]})
        for port, ok in ((":20005", False), ("", True), (f":{env.port}", True)):
            async with env.http.post(env.url + "/access/login", headers=BROWSER, json={
                    "username": "kim", "password": "long-password", "to": f"http://a.example.com{port}/x"}) as r:
                assert ("location" in await r.json()) is ok
    run(body)


def test_visitors_cannot_write_log_lines_or_private_headers(run):
    async def body(env):
        seen = {}

        async def app(request):
            seen.update(request.headers)
            return web.Response(text="ok")
        await env.server()
        await env.tunnel(await env.app(web.route("*", "/{t:.*}", app)))
        async with env.visit("GET", "/", headers={"X_Tunneler_User": "root", "X-Tunneler-User": "root"}) as r:
            assert r.status == 200
        assert not [k for k in seen if "unneler" in k.lower()]
        async with env.visit("GET", "/a%0aFAKE%1b[31m", headers={"User-Agent": "sqlmap-bot"}) as r:
            assert r.status == 403
        await asyncio.sleep(0.3)
        log = (env.dir / "log/server.log").read_text()
        assert "\\x0aFAKE" in log and "\x1b" not in log
    run(body)


def test_busy_ports_leave_room_for_web_requests(run):
    async def body(env):
        async def slow(request):
            await asyncio.sleep(0.5)
            return web.Response(text="ok")
        await env.server()
        app, echo = await env.app(web.route("*", "/{t:.*}", slow)), await env.echo()
        tid, token = await env.create()
        await env.route(tid, type="http", hostname="mybox.example.com", service=app)
        port = (await env.route(tid, type="udp", service=echo))["port"]
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        # 한도를 올릴 수 없는 환경
        command = [sys.executable, "-c", "import os, resource, sys; resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024));"
                   "os.execv(sys.executable, [sys.executable, *sys.argv[1:]])", "-u", "-B", str(ROOT / "client/client.py"), "service"]
        client = subprocess.Popen(command, env={**os.environ, "TUNNEL_TOKEN": token}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        socks = []
        try:
            async def page():
                async with env.visit("GET", "/") as r:
                    return r.status
            for _ in range(60):
                if await page() == 200:
                    break
                await asyncio.sleep(0.1)
            resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 8192), hard))
            for i in range(1100):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.sendto(b"x", ("127.0.0.1", port))
                socks.append(s)
                if i % 50 == 0:
                    await asyncio.sleep(0.02)
            await asyncio.sleep(1)
            assert await asyncio.gather(*(page() for _ in range(20))) == [200] * 20
        finally:
            client.kill()
            client.wait()
            for s in socks:
                s.close()
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
    run(body)


def test_cloudflare_is_trusted_only_for_proxied_names(tmp_path):
    code = '''
import asyncio, socket, sys
import server
from aiohttp.test_utils import make_mocked_request
server.public_hosts = lambda: {"on.example.com", "off.example.com", "*.wild.example.com"}
table = {"on.example.com": "104.16.0.1", "off.example.com": "203.0.113.1", "tunneler-check.wild.example.com": "104.16.0.2"}
async def main():
    async def lookup(name, *a, **k):
        if name not in table: raise socket.gaierror()
        return [(0, 0, 0, "", (table[name], 0))]
    asyncio.get_running_loop().getaddrinfo = lookup
    await server.check_proxied()
    def ip(host):
        server.peer_ip = lambda request: "127.0.0.1"
        return server.client_ip(make_mocked_request("GET", "/", headers={"Host": host, "X-Forwarded-For": "9.9.9.9, 172.64.0.9"}))
    got = [ip(h) for h in ("on.example.com", "off.example.com", "x.wild.example.com", "example.com", "other.test")]
    assert got == ["9.9.9.9", "172.64.0.9", "9.9.9.9", "172.64.0.9", "172.64.0.9"], got
asyncio.run(main())
'''
    env = {k: v for k, v in os.environ.items() if k != "TRUSTED_PROXIES"}
    env.update(BASE_DOMAIN="example.com", ADMIN_USERNAME="admin", ADMIN_PASSWORD="test-password", DATA_DIR=str(tmp_path),
               LOG_DIR=str(tmp_path / "log"), GEO_SOURCE="off", UPDATE_CHECK="off", PYTHONPATH=str(ROOT / "server"))
    done = subprocess.run([sys.executable, "-B", "-c", code], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr[-2000:]


def test_one_flooded_tunnel_does_not_stop_the_others(run, monkeypatch, tmp_path):
    async def body(env):
        # 파일을 400개만 열 수 있는 서버: 터널 하나에 150개까지
        small = tmp_path / "python"
        small.write_text(f'#!/bin/sh\nulimit -n 400\nexec "{sys.executable}" "$@"\n')
        small.chmod(0o755)
        with monkeypatch.context() as patch:
            patch.setattr(sys, "executable", str(small))
            await env.server()
        echo = await env.echo()
        flooded = await env.tunnel(tcp=[echo], host="flooded.example.com")
        quiet = await env.tunnel(tcp=[echo], host="quiet.example.com")
        held = [(await asyncio.open_connection("127.0.0.1", flooded.ports[0]))[1] for _ in range(400)]
        await asyncio.sleep(0.5)
        assert (await env.managed(flooded.id))["connections"] <= 150
        reader, writer = await asyncio.open_connection("127.0.0.1", quiet.ports[0])
        writer.write(b"hi")
        assert await asyncio.wait_for(reader.readexactly(2), 5) == b"hi"
        for item in (*held, writer):
            item.close()
    run(body)


def test_udp_visitors_are_limited(run):
    async def body(env):
        await env.server()
        tunnel = await env.tunnel(udp=[await env.echo()])
        count, sent = 0, 0
        while sent < 9000:
            for i in range(sent, sent + 200):  # 저마다 다른 주소에서 온 것처럼 보낸다
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.bind((f"127.1.{i // 250}.{i % 250 + 1}", 0))
                    s.sendto(b"x", ("127.0.0.1", tunnel.ports[0]))
            sent += 200
            while True:  # 서버가 다 읽을 때까지 기다린다. 느린 기계에서 계속 보내면 운영체제가 패킷을 버린다
                before, count = count, (await env.managed(tunnel.id))["connections"]
                if count == before or count >= min(sent, 8192):
                    break
                await asyncio.sleep(0.02)
        assert 4000 < count <= 8192
        assert "too many UDP connections" in (env.dir / "log/server.log").read_text()
    run(body)


def test_malformed_requests_are_refused_quietly(run):
    async def body(env):
        await env.server()
        deep = "[" * 30000
        for path in ("/api/login", "/access/login", "/access/cli-login"):
            async with env.http.post(env.url + path, data=deep, headers={**BROWSER, "Content-Type": "application/json"}) as r:
                assert r.status == 400
        async with env.http.post(env.url + "/api/logout", headers={"Origin": "http://["}) as r:
            assert r.status == 403
        ws = await env.http.ws_connect(env.url + "/_ws")
        await ws.send_str(deep)
        assert (await ws.receive(timeout=5)).type.name in ("CLOSE", "CLOSED")
        assert "Traceback" not in (env.dir / "log/server.log").read_text()
    run(body)


def test_open_websockets_do_not_block_other_visitors(run):
    async def body(env):
        await env.server()

        async def ws(request):
            sock = web.WebSocketResponse()
            await sock.prepare(request)
            async for _ in sock:
                pass
            return sock
        await env.tunnel(http=await env.app(web.get("/ws", ws), web.get("/", lambda r: web.Response(text="ok"))))
        opened = []

        async def status(ip, path="/"):
            async with http.get(env.url + path, headers={"Host": "mybox.example.com", "User-Agent": "Mozilla/5.0", "X-Forwarded-For": ip},
                                timeout=aiohttp.ClientTimeout(total=5)) as r:
                return r.status

        async def connect(ip):
            opened.append(await http.ws_connect(env.url + "/ws", headers={
                "Host": "mybox.example.com", "User-Agent": "Mozilla/5.0", "X-Forwarded-For": ip}))
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=0)) as http:
            for start in range(0, 256, 32):
                await asyncio.gather(*(connect("203.0.113.1") for _ in range(32)))
            assert await status("203.0.113.1") == 429  # 한 IP의 한도
            assert await status("203.0.113.2") == 200
            await asyncio.gather(*(connect("203.0.113.2") for _ in range(64)))
            assert await status("203.0.113.3") == 200
            for sock in opened[:20]:
                await sock.close()
            await env.until(lambda: is_ok(status, "203.0.113.1"))
            for sock in opened[20:]:
                sock._response.close()
    run(body)


async def is_ok(status, ip):
    return await status(ip) == 200

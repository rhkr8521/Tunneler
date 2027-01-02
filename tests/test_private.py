"""비공개 네트워크: 공개 포트 없이 인증한 컴퓨터만 들어간다."""
import asyncio
import os
import socket
import sys

import aiohttp

from conftest import AUTH, ROOT
from test_managed import http_route


async def setup(env, network="127.0.0.0/8", **rule):
    await env.server()
    echo = await env.echo()
    tid, token = await env.create()
    _, service = await env.admin("/api/access/tokens", {"name": "laptop"})
    route = await env.route(tid, type="private", network=network, access={"users": ["*"], "tokens": ["*"], **rule})
    await env.connect(token)
    return tid, route, echo, service


async def access(env, service, *args, wait="[OK]"):
    path = env.dir / f"access-{len(env.procs)}.out"
    with open(path, "wb") as out:
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-u", str(ROOT / "client/client.py"), "access", *args, stdout=out, stderr=out,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "HOME": str(env.dir), "TUNNELER_LANG": "ko",
                 "TUNNELER_ACCESS_ID": service["id"],
                 "TUNNELER_ACCESS_SECRET": service["secret"]})
    env.procs.append(proc)
    await env.until(lambda: wait in path.read_text(), path.read_text)
    return proc, path


async def echo_through(port, size=3_000_000):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    data = os.urandom(size)

    async def send():
        writer.write(data)
        await writer.drain()
        writer.write_eof()
    sending = asyncio.create_task(send())
    got = await asyncio.wait_for(reader.read(-1), 15)  # 한쪽을 닫아도 남은 데이터가 끝까지 온다
    await sending
    assert got == data
    writer.close()


def test_port_forward_and_socks(run):
    async def body(env):
        tid, route, echo, service = await setup(env)
        port, socks = env.port + 5, env.port + 6
        await access(env, service, "tcp", env.url, echo, "--listen", f"127.0.0.1:{port}")
        await asyncio.gather(*(echo_through(port) for _ in range(4)))
        await access(env, service, "socks", env.url, "--listen", f"127.0.0.1:{socks}")

        async def connect(ip, to):
            reader, writer = await asyncio.open_connection("127.0.0.1", socks)
            writer.write(b"\x05\x01\x00" + b"\x05\x01\x00\x01" + socket.inet_aton(ip) + to.to_bytes(2, "big"))
            assert await reader.readexactly(2) == b"\x05\x00"
            return (await reader.readexactly(10))[1], reader, writer
        code, reader, writer = await connect("127.0.0.1", env.echo_port)
        assert code == 0
        writer.write(b"hello")
        assert await asyncio.wait_for(reader.readexactly(5), 5) == b"hello"
        assert (await connect("10.1.1.1", 80))[0] == 2

        # 토큰을 지우면 열려 있던 연결도 바로 끊긴다
        await env.admin(f"/api/access/tokens/{service['id']}", None, "DELETE")
        assert await asyncio.wait_for(reader.read(1), 5) == b""
        assert (await connect("127.0.0.1", env.echo_port))[0] == 2
    run(body)


async def ask(env, to, headers):
    async with env.http.get(f"{env.url}/access/private", params={"to": to}, headers=headers) as r:
        return r.status


def test_who_can_reach_which_address(run):
    async def body(env):
        tid, route, echo, service = await setup(env, "10.0.0.0/8")
        for name in ("kim", "lee"):
            await env.admin("/api/access/users", {"name": name, "password": name + "-password"})
        await env.route(tid, type="private", network="10.5.0.0/16", access={"users": ["kim"], "tokens": []})
        await env.route(tid, type="private", network="nas.local", access={"users": ["lee"], "tokens": []})
        assert route["access"]["bypass"] == []

        async def session(name):
            async with env.http.post(env.url + "/access/cli-login", json={"username": name, "password": name + "-password"}) as r:
                return {"Authorization": "Bearer " + (await r.json())["session"]}
        kim, lee = await session("kim"), await session("lee")
        token = {"X-Tunneler-Client-Id": service["id"], "X-Tunneler-Client-Secret": service["secret"]}
        # 더 좁게 등록한 경로의 규칙이 우선한다
        assert [await ask(env, "10.1.1.1:80", h) for h in (kim, lee, token)] == [200, 200, 200]
        assert [await ask(env, "10.5.1.1:80", h) for h in (kim, lee, token)] == [200, 403, 403]
        assert [await ask(env, "nas.local:445", h) for h in (kim, lee, token)] == [403, 200, 403]
        for to in ("192.168.0.1:80", "127.0.0.1:22", "10.1.1.1", "10.1.1.1:0", ":80", "other.local:80", "::ffff:10.1.1.1:80"):
            assert await ask(env, to, kim) in (400, 403), to
        await env.admin("/api/access/users/kim/password", {"password": "new-password"})
        assert await ask(env, "10.1.1.1:80", kim) == 401
        assert await ask(env, "10.1.1.1:80", {}) == 401
        # 웹 로그인 세션은 이 용도로 쓸 수 없다
        web = await env.route(tid, **http_route("app.example.com", "http://127.0.0.1:1", access={"users": ["*"], "tokens": []}))
        async with env.http.post(env.url + "/access/login", json={"username": "lee", "password": "lee-password", "to": f"http://{web['hostname']}/"}) as r:
            web_session = (await r.json())["session"]
        assert await ask(env, "10.1.1.1:80", {"Authorization": "Bearer " + web_session}) == 401
    run(body)


def test_refusals_are_explained(run):
    async def body(env):
        _, _, echo, service = await setup(env, "10.0.0.0/8")
        proc, _ = await access(env, service, "tcp", env.url, echo, wait="권한이 없는 주소")
        assert await asyncio.wait_for(proc.wait(), 5) == 1
        proc, _ = await access(env, {"id": "", "secret": ""}, "socks", env.url, wait="로그인이 필요합니다")
        assert await asyncio.wait_for(proc.wait(), 5) == 1
        # 다른 사이트의 화면에서는 로그인 정보를 만들 수 없다
        async with aiohttp.ClientSession() as http:
            async with http.post(env.url + "/access/cli-login", json={}, headers={"Origin": "https://evil.example.net"}) as r:
                assert r.status == 403
            async with http.get(env.url + "/api/tunnels", auth=AUTH) as r:
                assert r.status == 200
    run(body)

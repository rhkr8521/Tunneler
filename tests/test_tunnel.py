import asyncio
import gzip
import os
import socket
import time

import aiohttp
import pytest
from aiohttp import web

def test_tcp_udp_http_roundtrip(run):
    async def body(env):
        async def post(request):
            return web.Response(text=f"{request.method} {request.path_qs} {len(await request.read())}")
        await env.server()
        udp_local = env.port + 3
        loop = asyncio.get_running_loop()

        class Echo(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                self.transport.sendto(b"re:" + data, addr)
        await loop.create_datagram_endpoint(Echo, local_addr=("127.0.0.1", udp_local))
        t = await env.tunnel(await env.app(web.route("*", "/{t:.*}", post)), [await env.echo()],
                             [f"127.0.0.1:{udp_local}"])
        payload = os.urandom(3_000_000)
        reader, writer = await asyncio.open_connection("127.0.0.1", t.ports[0])
        writer.write(payload)
        assert await reader.readexactly(len(payload)) == payload
        writer.close()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setblocking(False)
            s.connect(("127.0.0.1", t.ports[1]))
            for i in range(5):
                await loop.sock_sendall(s, b"m%d" % i)
                assert await asyncio.wait_for(loop.sock_recv(s, 100), 5) == b"re:m%d" % i
        async with env.visit("POST", "/a%2Fb?q=%20x", data=b"z" * 500_000) as r:
            assert (r.status, await r.text()) == (200, "POST /a%2Fb?q=%20x 500000")
    run(body)


def test_large_transfers_do_not_break_the_tunnel(run):
    async def body(env):
        blob = os.urandom(40_000_000)

        async def up(request):
            return web.Response(text=str(len(await request.read())))
        await env.server()
        t = await env.tunnel(await env.app(web.get("/d", lambda r: web.Response(body=blob)), web.post("/u", up)))
        before = (await env.managed(t.id))["replicas"]
        async with env.visit("GET", "/d") as r:
            assert r.headers["Content-Length"] == str(len(blob)) and await r.read() == blob
        async with env.visit("POST", "/u", data=blob) as r:
            assert await r.text() == str(len(blob))
        after = (await env.managed(t.id))["replicas"]
        assert [(r["connected_at"], r["links"]) for r in after] == [(r["connected_at"], 4) for r in before]
    run(body)


def test_http_responses_arrive_unmodified(run):
    async def body(env):
        packed = gzip.compress(b"hello" * 100)

        async def gz(request):
            if "gzip" not in request.headers.get("Accept-Encoding", ""):
                return web.Response(text="hello" * 100)
            return web.Response(body=packed, headers={"Content-Encoding": "gzip", "Content-Type": "text/plain"})

        async def cookies(request):
            response = web.HTTPFound("/home")
            response.set_cookie("a", "1")
            response.set_cookie("b", "2")
            return response
        await env.server()
        await env.tunnel(await env.app(web.get("/gz", gz), web.get("/c", cookies),
                                       web.get("/home", lambda r: web.Response(text="home"))))
        async with env.visit("GET", "/gz", headers={"Accept-Encoding": "gzip"}) as r:
            assert r.headers["Content-Encoding"] == "gzip" and await r.read() == packed
        async with env.visit("HEAD", "/home") as r:
            assert r.status == 200 and await r.read() == b""
        async with env.visit("GET", "/c", allow_redirects=False) as r:
            assert (r.status, r.headers["Location"]) == (302, "/home")
            assert len(r.headers.getall("Set-Cookie")) == 2
    run(body)


def test_streaming_response_is_not_buffered_and_cancel_reaches_the_app(run):
    async def body(env):
        gone = asyncio.Event()

        async def events(request):
            response = web.StreamResponse()
            await response.prepare(request)
            try:
                for i in range(1000):
                    await response.write(b"data: %d\n\n" % i)
                    await asyncio.sleep(0.1)
            except (ConnectionError, asyncio.CancelledError):
                gone.set()
                raise
            return response
        await env.server()
        await env.tunnel(await env.app(web.get("/e", events)))
        r = await env.visit("GET", "/e")
        assert await asyncio.wait_for(r.content.readany(), 2) == b"data: 0\n\n"
        r.close()
        await asyncio.wait_for(gone.wait(), 5)
    run(body)


def test_slow_request_and_slow_reader_do_not_block_others(run):
    async def body(env):
        async def slow(request):
            await asyncio.sleep(4)
            return web.Response(text="slow")

        async def flood(reader, writer):
            try:
                while True:
                    writer.write(b"z" * 65536)
                    await writer.drain()
            except (OSError, asyncio.CancelledError):
                pass
        env.servers.append(await asyncio.start_server(flood, "127.0.0.1", env.port + 4))
        await env.server()
        t = await env.tunnel(await env.app(web.get("/slow", slow)), [await env.echo(), f"127.0.0.1:{env.port + 4}"])
        _, stuck = await asyncio.open_connection("127.0.0.1", t.ports[1], limit=1024)  # 읽지 않는 방문자
        pending = asyncio.create_task(env.visit("GET", "/slow").__aenter__())
        await asyncio.sleep(1)
        reader, writer = await asyncio.open_connection("127.0.0.1", t.ports[0])
        worst = 0.0
        for _ in range(20):
            started = time.monotonic()
            writer.write(b"x")
            await asyncio.wait_for(reader.readexactly(1), 2)
            worst = max(worst, time.monotonic() - started)
        assert worst < 0.5
        assert (await pending).status == 200
    run(body)


def test_half_closed_connection_still_gets_the_reply(run):
    async def body(env):
        async def handle(reader, writer):
            data = await reader.read()  # 요청이 끝날 때까지 읽은 뒤 답한다
            writer.write(b"got %d" % len(data))
            await writer.drain()
            writer.close()
        env.servers.append(await asyncio.start_server(handle, "127.0.0.1", env.port + 4))
        await env.server()
        t = await env.tunnel(tcp=[f"127.0.0.1:{env.port + 4}"])
        reader, writer = await asyncio.open_connection("127.0.0.1", t.ports[0])
        writer.write(b"x" * 100_000)
        writer.write_eof()
        assert await asyncio.wait_for(reader.read(), 5) == b"got 100000"

        async def idle():
            return (await env.managed(t.id))["connections"] == 0
        await env.until(idle)
    run(body)


def test_usage_is_counted_once_and_in_the_right_direction(run):
    async def body(env):
        await env.server()
        t = await env.tunnel(await env.app(web.get("/d", lambda r: web.Response(body=b"z" * 50_000))), [await env.echo()])

        async def used():
            async with env.http.get(env.url + "/api/stats/usage/all?sub=" + t.id, auth=aiohttp.BasicAuth(
                    "admin", "test-password")) as r:
                rows = (await r.json())["daily"]
                return (rows[-1]["rx"], rows[-1]["tx"]) if rows else (0, 0)
        reader, writer = await asyncio.open_connection("127.0.0.1", t.ports[0])
        writer.write(b"x" * 100_000)
        await reader.readexactly(100_000)
        await asyncio.sleep(1.3)
        assert await used() == (100_000, 100_000)
        async with env.visit("GET", "/d") as r:
            await r.read()
        await asyncio.sleep(1.3)
        assert await used() == (100_000, 150_000)
    run(body)


def test_normal_browsing_is_not_a_bot_but_scanning_is(run):
    async def body(env):
        async def page(request):
            return web.Response(status=404 if "missing" in request.path else 200)
        await env.server()
        await env.tunnel(await env.app(web.get("/{t:.*}", page)))
        for i in range(40):
            async with env.visit("GET", f"/dir{i}/file") as r:
                assert r.status == 200
        for i in range(30):
            async with env.visit("GET", f"/missing{i}", ip="198.51.100.9") as r:
                last = r.status
        assert last == 403
        assert [f["ip"] for f in (await env.snapshot())["bot_flags"]] == ["198.51.100.9"]
        assert (await env.admin("/api/admin/bot-unblock", {"ip": "198.51.100.9"}))[0] == 200
        async with env.visit("GET", "/ok", ip="198.51.100.9") as r:
            assert r.status == 200
    run(body)


def test_processes_stop_quickly(run):
    async def body(env):
        server = await env.server()
        t = await env.tunnel(tcp=[await env.echo()])
        _, idle = await asyncio.open_connection("127.0.0.1", t.ports[0])  # 열어 둔 연결은 GRACE_PERIOD까지만 기다린다
        t.client.terminate()
        assert await asyncio.wait_for(t.client.wait(), 8) == 0
        await env.connect(t.token)
        _, writer = await asyncio.open_connection("127.0.0.1", t.ports[0])
        server.terminate()
        assert await asyncio.wait_for(server.wait(), 6) == 0
    run(body)


def test_deleting_a_route_closes_its_connections(run):
    async def body(env):
        await env.server()
        t = await env.tunnel(tcp=[await env.echo()])
        reader, writer = await asyncio.open_connection("127.0.0.1", t.ports[0])
        writer.write(b"hi")
        assert await reader.readexactly(2) == b"hi"
        route = (await env.managed(t.id))["routes"][0]["id"]
        assert (await env.admin(f"/api/managed/{t.id}/routes/{route}", None, "DELETE"))[0] == 200
        with pytest.raises((ConnectionError, asyncio.IncompleteReadError)):
            await asyncio.wait_for(reader.readexactly(1), 3)
        with pytest.raises(ConnectionError):
            await asyncio.open_connection("127.0.0.1", t.ports[0])
    run(body)


def test_blocking_an_ip_closes_its_connections(run):
    async def body(env):
        await env.server()
        t = await env.tunnel(tcp=[await env.echo()])
        reader, writer = await asyncio.open_connection("127.0.0.1", t.ports[0])
        writer.write(b"x")
        await reader.readexactly(1)
        status, result = await env.admin(f"/api/admin/clients/{t.id}/block-ip", {"ip": "127.0.0.1"})
        assert (status, result["closed"]) == (200, 1)
        with pytest.raises((ConnectionError, asyncio.IncompleteReadError)):
            await asyncio.wait_for(reader.readexactly(1), 3)
    run(body)

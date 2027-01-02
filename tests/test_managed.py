"""대시보드에서 만든 터널: 토큰으로 연결하고 경로는 서버에서 등록한다."""
import asyncio
import json
import os
import signal
import ssl
import subprocess

import aiohttp
import pytest
from aiohttp import web

from conftest import AUTH
from routes import RouteError, RouteTable, clean_route, normalize_path


def http_route(hostname, service, path="", **extra):
    return {"type": "http", "hostname": hostname, "service": service, "path": path, **extra}


def test_route_is_live_as_soon_as_it_is_saved(run):
    async def body(env):
        await env.server()
        base, echo = await env.app(), await env.echo()
        tid, token = await env.create("remote-browser")
        assert (await env.managed(tid))["status"] == "inactive"
        await env.connect(token)
        info = await env.managed(tid)
        assert info["status"] == "healthy" and len(info["replicas"]) == 1
        assert info["replicas"][0]["links"] == 4 and info["replicas"][0]["hostname"]

        async with env.visit("GET", "/x", host="app.example.com") as r:
            assert r.status == 404
        route = await env.route(tid, **http_route("app.example.com", base))
        async with env.visit("GET", "/x?q=1", host="app.example.com") as r:
            assert (r.status, await r.text()) == (200, "APP /x")

        tcp = await env.route(tid, type="tcp", service=echo)
        assert env.tcp[0] <= tcp["port"] <= env.tcp[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", tcp["port"])
        writer.write(b"hello")
        assert await asyncio.wait_for(reader.readexactly(5), 5) == b"hello"
        writer.close()

        status, _ = await env.admin(f"/api/managed/{tid}/routes/{route['id']}", None, "DELETE")
        assert status == 200
        async with env.visit("GET", "/x", host="app.example.com") as r:
            assert r.status == 404
    run(body)


def test_udp_route(run):
    async def body(env):
        await env.server()
        loop = asyncio.get_running_loop()

        class Echo(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                self.transport.sendto(b"re:" + data, addr)
        await loop.create_datagram_endpoint(Echo, local_addr=("127.0.0.1", env.port + 3))
        tid, token = await env.create()
        route = await env.route(tid, type="udp", service=f"127.0.0.1:{env.port + 3}")
        await env.connect(token)
        got = loop.create_future()

        class Visitor(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                got.done() or got.set_result(data)
        transport, _ = await loop.create_datagram_endpoint(Visitor, remote_addr=("127.0.0.1", route["port"]))
        transport.sendto(b"ping")
        assert await asyncio.wait_for(got, 5) == b"re:ping"
        transport.close()
    run(body)


def test_websocket_passes_through(run):
    async def body(env):
        await env.server()

        async def app(request):
            if request.headers.get("Upgrade", "").lower() != "websocket":
                return web.Response(text="plain")
            ws = web.WebSocketResponse(protocols=("chat",), max_msg_size=0, compress=True)
            await ws.prepare(request)
            await ws.send_str(f"{request.headers['Host']} {ws.ws_protocol} {bool(ws.compress)}")
            async for msg in ws:
                if msg.data == "bye":
                    await ws.close(code=4321, message=b"done")
                elif msg.type == aiohttp.WSMsgType.TEXT:
                    await ws.send_str(msg.data)
                else:
                    await ws.send_bytes(msg.data)
            return ws
        base = await env.app(web.get("/{t:.*}", app))
        await env.tunnel(base)
        ws = await env.http.ws_connect(env.url + "/chat", headers={"Host": "mybox.example.com"},
                                       protocols=("chat",), max_msg_size=0, compress=15)
        first = (await ws.receive(timeout=5)).data
        assert first == "mybox.example.com chat True"
        await ws.send_str("안녕")
        assert (await ws.receive(timeout=5)).data == "안녕"
        big = os.urandom(24 * 1024 * 1024)  # 터널 메시지 한도(16MB)보다 크다
        await ws.send_bytes(big)
        assert (await ws.receive(timeout=20)).data == big
        await ws.send_str("bye")
        assert (await ws.receive(timeout=5)).type == aiohttp.WSMsgType.CLOSE and ws.close_code == 4321
        async with env.visit("GET", "/chat") as r:
            assert await r.text() == "plain"
    run(body)


def test_paths_are_matched_in_order_and_cannot_be_bypassed(run):
    async def body(env):
        await env.server()
        base = await env.app()
        tid, token = await env.create()
        blocked = await env.route(tid, **http_route("app.example.com", "http_status:403", "^/admin"))
        rest = await env.route(tid, **http_route("app.example.com", base))
        await env.route(tid, **http_route("*.example.com", "hello_world"))
        await env.connect(token)

        async def status(path, host="app.example.com"):
            async with env.visit("GET", aiohttp.client.URL(path, encoded=True).raw_path, host=host) as r:
                return r.status, await r.text()
        for path in ("/admin", "/%61dmin/x", "//admin", "/x/../admin", "/./admin"):
            target = aiohttp.client.URL(env.url + path, encoded=True)
            async with env.http.get(target, headers={"Host": "app.example.com", "User-Agent": "Mozilla/5.0"}) as r:
                assert r.status == 403, path
        assert (await status("/public"))[0] == 200
        assert "Hello" in (await status("/", "other.example.com"))[1]
        await env.admin(f"/api/managed/{tid}/routes/order", {"ids": [
            rest["id"], blocked["id"], (await env.managed(tid))["routes"][2]["id"]]})
        assert (await status("/admin"))[0] == 200
    run(body)


def test_hostname_and_port_conflicts_are_refused(run):
    async def body(env):
        await env.server()
        a, _ = await env.create("a")
        b, _ = await env.create("b")
        assert (await env.admin("/api/managed", {"name": "A"}))[1]["reason"] == "duplicate_name"
        await env.route(a, **http_route("app.example.com", "localhost:80"))
        assert await env.route(b, 400, **http_route("app.example.com", "localhost:80")) == "hostname_taken"
        assert await env.route(a, 400, **http_route("app.example.com", "localhost:81")) == "duplicate_route"
        assert await env.route(a, 400, **http_route("example.com", "localhost:81")) == "hostname_is_dashboard"
        port = (await env.route(a, type="tcp", service="127.0.0.1:22"))["port"]
        assert await env.route(b, 400, type="tcp", service="127.0.0.1:22", port=port) == "port_unavailable"
    run(body)


def test_bad_token_is_refused_and_rotation_keeps_live_connections(run):
    async def body(env):
        await env.server()
        base = await env.app()
        tid, token = await env.create()
        await env.route(tid, **http_route("app.example.com", base))
        await env.connect(token)
        _, rotated = await env.admin(f"/api/managed/{tid}/token/rotate", {})
        assert rotated["token"] != token
        async with env.visit("GET", "/", host="app.example.com") as r:
            assert r.status == 200
        late = await env.connect(token, wait=0)
        await env.until(lambda: "bad_tunnel_token" in late.log.read_text(), late.log.read_text)
        assert len((await env.managed(tid))["replicas"]) == 1
        # 끊으면 이전 토큰을 쓰는 클라이언트는 돌아오지 못한다
        await env.admin(f"/api/managed/{tid}/disconnect", {})
        await asyncio.sleep(1.5)
        assert (await env.managed(tid))["status"] == "down"
        async with env.visit("GET", "/", host="app.example.com") as r:
            assert r.status == 502
        async with env.http.get(env.url + f"/api/managed/{tid}/token") as r:
            assert r.status == 401
    run(body)


def test_replicas_take_over_without_failed_requests(run):
    async def body(env):
        await env.server()
        base = await env.app()
        tid, token = await env.create()
        await env.route(tid, **http_route("app.example.com", base))
        first, second = await env.connect(token), await env.connect(token)
        assert len((await env.managed(tid))["replicas"]) == 2
        seen = []

        async def load():
            while len(seen) < 100000:
                async with env.visit("GET", "/x", host="app.example.com") as r:
                    seen.append(r.status)
        workers = [asyncio.create_task(load()) for _ in range(8)]
        await asyncio.sleep(0.5)
        first.send_signal(signal.SIGTERM)
        await asyncio.wait_for(first.wait(), 8)
        await asyncio.sleep(0.3)
        third = await env.connect(token)
        await asyncio.sleep(0.2)
        second.kill()  # 정상 종료가 아니어도 이미 보낸 GET은 다른 연결로 다시 보낸다
        await asyncio.sleep(0.5)
        for w in workers:
            w.cancel()
        assert third.returncode is None and len(seen) > 200 and set(seen) == {200}
    run(body)


def test_ports_and_routes_survive_restart(run):
    async def body(env):
        server = await env.server()
        base = await env.app()
        tid, token = await env.create()
        await env.route(tid, **http_route("app.example.com", base))
        port = (await env.route(tid, type="tcp", service=base[7:]))["port"]
        await env.connect(token)
        server.send_signal(signal.SIGTERM)
        await asyncio.wait_for(server.wait(), 10)
        await env.server()

        async def back():
            return (await env.managed(tid))["status"] == "healthy"
        await env.until(back, timeout=12)
        async with env.visit("GET", "/", host="app.example.com") as r:
            assert r.status == 200
        async with env.http.get(f"http://127.0.0.1:{port}/") as r:
            assert r.status == 200
        state = json.loads((env.dir / "admin_state.json").read_text())
        assert state["managed_tunnels"][tid]["last_seen"]
        assert (env.dir / "admin_state.json").stat().st_mode & 0o077 == 0
    run(body)


def test_https_unix_socket_and_host_header_origins(run):
    async def body(env):
        await env.server()
        crt, key = env.dir / "c.pem", env.dir / "k.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                        "-days", "1", "-subj", "/CN=nas.local"], check=True, capture_output=True)
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(crt, key)
        app = web.Application()
        app.router.add_get("/{t:.*}", lambda r: web.Response(text=f"{r.scheme} {r.host}"))
        runner = web.AppRunner(app)
        await runner.setup()
        env.runners.append(runner)
        await web.TCPSite(runner, "127.0.0.1", env.local, ssl_context=context).start()
        sock = f"/tmp/tnl-{env.port}.sock"
        await web.UnixSite(runner, sock).start()
        tid, token = await env.create()
        tls = f"https://127.0.0.1:{env.local}"
        await env.route(tid, **http_route("strict.example.com", tls))
        await env.route(tid, **http_route("nas.example.com", tls, options={"no_tls_verify": True}))
        await env.route(tid, **http_route("vhost.example.com", tls, options={"no_tls_verify": True,
                                                                             "host_header": "nas.local"}))
        await env.route(tid, **http_route("sock.example.com", "unix:" + sock))
        await env.connect(token)

        async def get(host):
            async with env.visit("GET", "/", host=host) as r:
                return r.status, await r.text()
        assert (await get("strict.example.com"))[0] == 502
        assert (await env.managed(tid))["routes"][0]["last_error"]["reason"] == "certificate_invalid"
        assert await get("nas.example.com") == (200, "https nas.example.com")
        assert await get("vhost.example.com") == (200, "https nas.local")
        assert await get("sock.example.com") == (200, "http sock.example.com")
    run(body)


def test_live_log_starts_with_recent_visits(run):
    async def body(env):
        await env.server()

        async def app(request):
            if request.path != "/ws":
                return web.Response(text="ok")
            chat = web.WebSocketResponse()
            await chat.prepare(request)
            async for _ in chat:
                pass
            return chat
        base = await env.app(web.get("/{t:.*}", app))
        tid, token = await env.create()
        await env.route(tid, **http_route("app.example.com", base))
        await env.connect(token)
        other = (await env.create("other"))[0]

        async def visit(path):
            async with env.visit("GET", path, host="app.example.com"):
                pass
        for n in range(205):
            await visit(f"/before/{n}?token=abc")
        ws = await env.http.ws_connect(env.url + "/admin_ws", auth=AUTH)

        async def wait_for(kind):
            while True:
                msg = json.loads((await ws.receive(timeout=5)).data)
                if msg["kind"] == kind:
                    return msg
        # 보기 전의 접속도 최근 200개까지 나온다. 주소의 물음표 뒤는 남기지 않는다
        await ws.send_json({"watch": tid})
        items = (await wait_for("events"))["items"]
        assert [e["kind"] for e in items].count("connected") == 1
        assert [e["path"] for e in items if e["kind"] == "http"] == [f"/before/{n}" for n in range(5, 205)]
        assert [e["t"] for e in items] == sorted(e["t"] for e in items)
        await visit("/secret?token=abc")
        event = (await wait_for("event"))["event"]
        assert (event["path"], event["status"], event["kind"]) == ("/secret", 200, "http")
        # 웹소켓은 끝날 때가 아니라 연결될 때 한 번 나온다
        chat = await env.http.ws_connect(env.url + "/ws", headers={"Host": "app.example.com"})
        event = (await wait_for("event"))["event"]
        assert (event["path"], event["status"]) == ("/ws", 101)
        await chat.close()
        await visit("/after")
        assert (await wait_for("event"))["event"]["path"] == "/after"
        # 다른 터널의 접속은 섞이지 않는다
        await ws.send_json({"watch": other})
        assert not [e for e in (await wait_for("events"))["items"] if e["kind"] == "http"]
        await ws.close()
    run(body)


@pytest.mark.parametrize("raw,path", [
    ("/%61dmin", "/admin"), ("//admin", "/admin"), ("/a/../admin", "/admin"), ("/admin;x=1/b", "/admin/b"),
    ("/a\\b", "/a/b"), ("/x/", "/x/"), ("/../..", "/")])
def test_normalize_path(raw, path):
    assert normalize_path(raw) == path


def test_most_specific_wildcard_wins():
    table = RouteTable([(t, [clean_route(http_route(h, "localhost:1"))]) for t, h in
                        (("A", "*.example.com"), ("B", "*.dev.example.com"), ("C", "x.dev.example.com"))])
    assert [table.match(h, "/")[0] for h in ("a.example.com", "a.dev.example.com", "x.dev.example.com", "example.com")
            ] == ["A", "B", "C", None]


@pytest.mark.parametrize("fields,reason", [
    (http_route("app", "localhost:1"), "bad_hostname"), (http_route("a b.com", "localhost:1"), "bad_hostname"),
    (http_route("10.0.0.1", "localhost:1"), "bad_hostname"), (http_route("a.com", "ftp://x"), "bad_service"),
    (http_route("a.com", "http://x/path"), "service_has_path"), (http_route("a.com", "localhost:1", "("), "bad_path"),
    ({"type": "tcp", "service": "127.0.0.1"}, "bad_target"), ({"type": "vpn"}, "bad_type"),
    (http_route("a.com", "localhost:1", options={"host_header": "a\r\nX: y"}), "bad_host_header")])
def test_bad_routes_are_refused(fields, reason):
    with pytest.raises(RouteError, match=reason):
        clean_route(fields)


def test_restarting_the_client_does_not_show_errors(run):
    async def body(env):
        await env.server()
        base = await env.app()
        tid, token = await env.create()
        proc = await env.connect(token)
        await env.route(tid, **http_route("app.example.com", base))
        seen, stop = [], asyncio.Event()

        async def visitor():
            while not stop.is_set():
                async with env.visit("GET", "/", host="app.example.com") as r:
                    seen.append(r.status)
                await asyncio.sleep(0.01)
        task = asyncio.create_task(visitor())
        await asyncio.sleep(0.2)
        proc.terminate()
        await proc.wait()
        await env.connect(token)
        await asyncio.sleep(0.2)
        stop.set()
        await task
        assert set(seen) == {200}, seen
        assert len(seen) > 20
    run(body)


def test_visitors_wait_while_the_client_finishes_its_last_request(run):
    """종료를 예고했지만 진행 중인 요청 때문에 아직 끊기지 않은 연결만 남은 때."""
    async def body(env):
        await env.server()
        started = asyncio.Event()

        async def slow(request):
            started.set()
            await asyncio.sleep(1)
            return web.Response(text="slow")
        base = await env.app(web.get("/slow", slow), web.get("/", lambda r: web.Response(text="ok")))
        tid, token = await env.create()
        proc = await env.connect(token, env={"CONNECTIONS": "1"}, wait=1)
        await env.route(tid, **http_route("app.example.com", base))

        async def get(path):
            async with env.visit("GET", path, host="app.example.com") as r:
                return r.status, await r.text()
        last = asyncio.create_task(get("/slow"))
        await started.wait()
        proc.terminate()
        await asyncio.sleep(0.2)
        early = [asyncio.create_task(get("/")) for _ in range(5)]
        assert await last == (200, "slow")
        await proc.wait()
        await env.connect(token, env={"CONNECTIONS": "1"}, wait=1)
        assert await asyncio.gather(*early) == [(200, "ok")] * 5
    run(body)


def test_installer_files_match_this_server(run):
    async def body(env):
        import io
        import tarfile
        await env.server()
        for name in ("install.sh", "install.ps1", "run.py"):
            async with env.http.get(f"{env.url}/{name}") as r:
                text = await r.text()
                assert r.status == 200 and "{{ORIGIN}}" not in text and env.url in text
        async with env.http.get(env.url + "/client.tar.gz") as r:
            names = tarfile.open(fileobj=io.BytesIO(await r.read())).getnames()
        assert {"client.py", "requirements.txt", "service.sh", "ui.sh", "VERSION", "tunneler-client"} == set(names)
        for name in ("TunnelerSetup.exe", "Tunneler.pkg"):
            async with env.http.get(f"{env.url}/{name}", allow_redirects=False) as r:
                assert r.status == 302 and r.headers["Location"].startswith("https://github.com/rhkr8521/Tunneler/releases/")
                assert r.headers["Location"].endswith("/" + name)
            (env.dir / name).write_bytes(b"local " + name.encode())
            async with env.http.get(f"{env.url}/{name}") as r:
                assert await r.read() == b"local " + name.encode()
        # 대시보드 주소가 아닌 터널 주소에서는 내려주지 않는다
        async with env.visit("GET", "/install.sh", host="app.example.com") as r:
            assert r.status == 404
    run(body)


def test_error_pages_show_where_it_is_blocked(run):
    async def body(env):
        await env.server()
        tid, token = await env.create()
        await env.route(tid, **http_route("*.example.com", f"http://127.0.0.1:{env.local}"))

        async def get(host="app.example.com", **headers):
            async with env.visit("GET", "/", host=host, headers=headers) as r:
                assert r.headers["Cache-Control"] == "no-store"
                return r.status, r.content_type, await r.text()

        page = {"Accept": "text/html"}
        status, kind, text = await get(**page, **{"Accept-Language": "ko-KR,ko;q=0.9"})
        assert (status, kind) == (502, "text/html") and "오프라인" in text
        await env.connect(token)
        status, kind, text = await get(**page, **{"Accept-Language": "ko-KR,ko;q=0.9"})
        assert (status, kind) == (502, "text/html") and "{" + "{" not in text and "{host}" not in text
        assert "<h1>서비스에 연결할 수 없습니다</h1><p>app.example.com에서 응답이 없습니다." in text
        assert text.count('class="ok"') == 2 and '<a href="">다시 시도</a>' in text
        assert "<h1>Service unreachable</h1>" in (await get(**page))[2]
        assert await get() == (502, "text/plain", "Service unreachable")
        # Host 헤더로 화면에 태그를 끼워 넣을 수 없다
        assert "<b>x" not in (await get("<b>x.example.com", **page))[2]
    run(body)


def test_tcp_visitor_address_is_passed_with_proxy_protocol(run):
    async def body(env):
        await env.server()
        echo = await env.echo()
        tid, token = await env.create()
        route = await env.route(tid, type="tcp", service=echo, options={"proxy_protocol": True})
        plain = await env.route(tid, type="tcp", service=echo)
        await env.connect(token)

        async def talk(port, size):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            mine = writer.get_extra_info("sockname")[1]
            writer.write(b"hello")
            data = await asyncio.wait_for(reader.readexactly(size(mine)), 5)
            writer.close()
            return data, mine
        line = lambda mine: f"PROXY TCP4 127.0.0.1 127.0.0.1 {mine} {route['port']}\r\n".encode()  # noqa: E731
        data, mine = await talk(route["port"], lambda m: len(line(m)) + 5)
        assert data == line(mine) + b"hello"
        assert (await talk(plain["port"], lambda m: 5))[0] == b"hello"
    run(body)

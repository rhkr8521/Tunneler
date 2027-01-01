"""국가별 접속 제한."""
import contextlib
import subprocess
import sys

import aiohttp
import pytest
from aiohttp import web

from conftest import ROOT
from geo import GeoDB, parse

KR, US, UNKNOWN, LAN = "168.126.63.1", "8.8.8.8", "9.9.9.9", "10.0.0.7"
V4 = "134744064,134744319,US\n2826845952,2826846207,KR\n"  # 8.8.8.0/24, 168.126.63.0/24
V6 = f"{0x2001 << 112},{(0x2001 << 112) + (1 << 80) - 1},JP\n"


async def source(env, broken=None):
    """데이터를 내려 주는 가짜 서버."""
    async def serve(request):
        if broken:
            return web.Response(status=broken)
        return web.Response(text=V4 if "ipv4" in request.path else V6)
    app = web.Application()
    app.router.add_get("/{t:.*}", serve)
    runner = web.AppRunner(app)
    await runner.setup()
    env.runners.append(runner)
    await web.TCPSite(runner, "127.0.0.1", env.port + 5).start()
    return f"http://127.0.0.1:{env.port + 5}"


async def setup(env, **kw):
    await env.server(GEO_SOURCE=await source(env, **kw))
    base, ids = await env.app(), []
    for name in ("one", "two"):
        tid, token = await env.create(name)
        await env.route(tid, type="http", hostname=f"{name}.example.com", service=base, path="")
        await env.connect(token)
        ids.append(tid)

    async def status(name, ip):
        async with env.visit("GET", "/x", host=f"{name}.example.com", ip=ip) as r:
            return r.status
    return ids, status


def test_global_and_per_tunnel_rules(run):
    async def body(env):
        (one, _), status = await setup(env)
        url = "/api/admin/countries"
        assert await status("one", KR) == await status("one", US) == 200

        code, reply = await env.admin(url, {"mode": "deny", "countries": ["US"]})
        assert code == 200 and not reply["blocks_me"]
        for name in ("one", "two"):
            assert [await status(name, ip) for ip in (KR, US, UNKNOWN, LAN)] == [200, 403, 200, 200]

        # 터널에 따로 정하면 전체 설정 대신 쓴다
        await env.admin(f"{url}/{one}", {"mode": "allow", "countries": ["US"]})
        assert [await status("one", ip) for ip in (KR, US, UNKNOWN, LAN)] == [403, 200, 403, 200]
        assert await status("two", US) == 403
        await env.admin(f"{url}/{one}", {"mode": "off"})
        assert await status("one", US) == await status("one", KR) == 200
        await env.admin(f"{url}/{one}", {"mode": "inherit"})
        assert await status("one", US) == 403

        # 대시보드는 막히지 않는다
        async with env.visit("GET", "/login", host="example.com", ip=US) as r:
            assert r.status == 200

        # 다시 시작해도 규칙과 데이터가 남는다
        env.procs[0].terminate()
        await env.procs[0].wait()
        await env.server(GEO_SOURCE="http://127.0.0.1:9")
        snap = await env.snapshot()
        assert snap["country_rule"] == {"mode": "deny", "countries": ["US"]} and snap["geo"]["ready"]
        assert await status("two", US) == 403
    run(body)


def test_saving_a_rule_closes_open_connections(run):
    async def body(env):
        async def echo(request):
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            async for m in ws:
                await ws.send_str(m.data)
            return ws
        await env.server(GEO_SOURCE=await source(env))
        app = web.Application()
        app.router.add_get("/ws", echo)
        runner = web.AppRunner(app)
        await runner.setup()
        env.runners.append(runner)
        await web.TCPSite(runner, "127.0.0.1", env.local).start()
        tid, token = await env.create()
        await env.route(tid, type="http", hostname="ws.example.com", service=f"http://127.0.0.1:{env.local}", path="")
        await env.connect(token)
        head = {"Host": "ws.example.com", "X-Forwarded-For": KR, "User-Agent": "Mozilla/5.0"}
        async with env.http.ws_connect(env.url + "/ws", headers=head) as ws:
            await ws.send_str("hi")
            assert (await ws.receive(timeout=5)).data == "hi"
            await env.admin("/api/admin/countries", {"mode": "deny", "countries": ["KR"]})
            assert (await ws.receive(timeout=5)).type in (aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.CLOSE,
                                                          aiohttp.WSMsgType.ERROR)
    run(body)


def test_bad_rules_are_refused(run):
    async def body(env):
        await env.server(GEO_SOURCE=await source(env, broken=500))
        for payload, reason in (({"mode": "deny", "countries": []}, "no_country"),
                                ({"mode": "deny", "countries": ["ZZ"]}, "bad_country_rule"),
                                ({"mode": "deny", "countries": "KR"}, "bad_country_rule"),
                                ({"mode": "inherit"}, "bad_country_rule"),
                                ({"mode": "allow", "countries": ["KR"]}, "geo_unavailable")):
            code, reply = await env.admin("/api/admin/countries", payload)
            assert code >= 400 and reply["reason"] == reason
        assert (await env.snapshot())["country_rule"] == {}
        assert (await env.admin("/api/admin/countries/nope", {"mode": "off"}))[0] == 404
    run(body)


def test_ports_use_the_same_rule(tmp_path):
    code = f"""
import sys; sys.path.insert(0, {str(ROOT / "server")!r})
import server
from types import SimpleNamespace
from geo import parse
server.GEO._use((parse({V4!r}, "I", 0), parse({V6!r}, "Q", 64)), 1.0)
server.STATE["country_rule"] = {{"mode": "allow", "countries": ["KR"]}}
events = []
tunnel = SimpleNamespace(sub="t", policy_ok=lambda: True, event=lambda kind, **d: events.append((kind, d["ip"])))
port = SimpleNamespace(port=20000, name="ssh")
ok = [server.Tunnel.visitor_ok(tunnel, ip, port, kind) for ip in ({KR!r}, {US!r}) for kind in ("tcp", "udp")]
assert ok == [True, True, False, False], ok
assert events == [("tcp", {US!r}), ("udp", {US!r})]
"""
    import os
    env = {**os.environ, "DATA_DIR": str(tmp_path), "LOG_DIR": str(tmp_path), "ADMIN_PASSWORD": "test-password"}
    done = subprocess.run([sys.executable, "-B", "-W", "ignore", "-c", code], env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_lookup_and_saved_file(tmp_path):
    path, logs = str(tmp_path / "c.bin"), []
    new = lambda: GeoDB(path, lambda: False, lambda: None, logs.append)  # noqa: E731
    db = new()
    assert db.country(KR) == "" and db.country(LAN) is None and db.country("100.64.0.1") is None
    tables = parse("1,5,KR\n6,9,KR\n20,29,US\n" + V4, "I", 0), parse(V6, "Q", 64)
    assert list(tables[0][0])[:2] == [1, 20] and list(tables[0][1])[:2] == [9, 29]
    db._save(tables, 5.0)
    db = new()
    assert (db.country(KR), db.country(US), db.country(UNKNOWN), db.updated_at) == ("KR", "US", "", 5.0)
    assert db.country("168.126.62.255") == db.country("168.126.64.0") == ""
    with open(path, "r+b") as f:
        f.truncate(200)
    assert new().tables is None and logs
    with pytest.raises(ValueError):
        parse("20,29,US\n1,5,KR\n", "I", 0)
    with contextlib.suppress(OSError):
        (tmp_path / "c.bin").unlink()

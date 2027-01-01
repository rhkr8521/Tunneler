"""지금 접속 중인 방문자와 차단한 IP."""
import asyncio

from aiohttp import web

from conftest import AUTH, BROWSER
from test_countries import KR, US, source
from test_login import cli


def test_web_and_port_visitors_are_listed(run):
    async def body(env):
        async def socket(request):
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            async for _ in ws:
                pass
            return ws
        await env.server(GEO_SOURCE=await source(env))
        await env.until(lambda: (env.dir / "countries.bin").exists())
        t = await env.tunnel(await env.app(web.get("/ws", socket), web.get("/", lambda r: web.Response(text="hi"))), [await env.echo()])
        assert (await env.managed(t.id))["visitors"] == []
        async with env.visit("GET", "/", ip=KR) as r:
            assert r.status == 200
        headers = {**BROWSER, "Host": "mybox.example.com", "X-Forwarded-For": US}
        ws = await env.http.ws_connect(env.url + "/ws", headers=headers)
        reader, writer = await asyncio.open_connection("127.0.0.1", t.ports[0])
        writer.write(b"x")
        await reader.readexactly(1)

        async def seen():
            now = await env.managed(t.id)
            return {(v["ip"], v["country"], v["kind"], v["place"], v["open"], v["sockets"]) for v in now["visitors"]}, now["visitor_count"]
        assert await seen() == ({(KR, "KR", "http", "mybox.example.com", 0, 0), (US, "US", "http", "mybox.example.com", 0, 1),
                                 ("127.0.0.1", "LAN", "tcp", str(t.ports[0]), 1, 0)}, 3)
        writer.close()
        await ws.close()

        async def only_web():
            return {(v[0], v[5]) for v in (await seen())[0]} == {(KR, 0), (US, 0)}
        await env.until(only_web)

        # 막으면 바로 목록에서 빠진다
        assert (await env.admin(f"/api/admin/blocks/add/{t.id}", {"ips": [US]}))[0] == 200
        assert {v[0] for v in (await seen())[0]} == {KR}
    run(body)


def test_blocking_closes_open_connections(run):
    async def body(env):
        await env.server()
        t = await env.tunnel(tcp=[await env.echo()])
        for url in (f"/api/admin/blocks/add/{t.id}", "/api/admin/blocks/add"):
            reader, writer = await asyncio.open_connection("127.0.0.1", t.ports[0])
            writer.write(b"x")
            await reader.readexactly(1)
            status, result = await env.admin(url, {"ips": ["127.0.0.1"]})
            assert (status, result["closed"]) == (200, 1)
            assert await asyncio.wait_for(reader.read(1), 3) == b""
            await env.admin(url.replace("/add", "/remove"), {"ips": ["127.0.0.1"]})
    run(body)


def test_block_list_keeps_notes_and_dates(run):
    async def body(env):
        await env.server()
        t = await env.tunnel(await env.app())
        url = "/api/admin/blocks/%s/" + t.id

        async def status(ip):
            async with env.visit("GET", "/", ip=ip) as r:
                return r.status
        code, reply = await env.admin(url % "add", {"ips": ["203.0.113.7", "198.51.100.9/24"], "note": " 포트\n스캔 "})
        assert code == 200 and not reply["blocks_me"]

        async def blocks(path="", query=""):
            return await (await env.http.get(f"{env.url}/api/admin/blocks{path}?{query}", auth=AUTH)).json()
        items = {i["ip"]: i for i in (await blocks("/" + t.id))["items"]}
        assert set(items) == {"203.0.113.7", "198.51.100.0/24"} and all(i["note"] == "포트 스캔" and i["at"] for i in items.values())
        assert [await status(ip) for ip in ("203.0.113.7", "198.51.100.200", "203.0.113.8")] == [403, 403, 200]

        await env.admin(url % "note", {"ips": ["203.0.113.7"], "note": "새 메모"})
        assert {i["ip"]: i["note"] for i in (await blocks("/" + t.id))["items"]} == {"203.0.113.7": "새 메모", "198.51.100.0/24": "포트 스캔"}
        assert (await env.admin(url % "add", {"ips": ["203.0.113.9", "한글"]})) == (400, {"ok": False, "reason": "bad_rule", "items": ["한글"]})
        assert (await env.admin("/api/admin/blocks/add/none", {"ips": ["203.0.113.9"]}))[0] == 404

        # 전체 차단은 다른 목록이고, 서버 명령은 모든 곳에서 푼다
        await env.admin("/api/admin/blocks/add", {"ips": ["203.0.113.7", "198.51.100.5"]})
        assert [i["ip"] for i in (await blocks())["items"]] == ["198.51.100.5", "203.0.113.7"]
        code, out = await cli(env, "blocked")
        assert code == 0 and "새 메모" in out and "Tunnel: mybox.example.com" in out
        code, out = await cli(env, "unblock", "203.0.113.7", "198.51.100.5")
        assert code == 0 and "still blocked by 198.51.100.0/24" in out
        assert [await status(ip) for ip in ("203.0.113.7", "198.51.100.5")] == [200, 403]
        await env.admin(url % "remove", {"ips": ["198.51.100.0/24"]})
        assert await status("198.51.100.5") == 200
        assert (await env.managed(t.id))["blocked"] == 0

        # 많아지면 쪽으로 나눈다
        assert (await env.admin(url % "add", {"ips": [f"192.0.2.{n}" for n in range(1, 46)], "note": "묶음"}))[0] == 200
        pages = [await blocks("/" + t.id, f"page={n}") for n in (1, 2, 3, 99)]
        assert [(p["page"], p["pages"], p["total"], len(p["items"])) for p in pages] == [(1, 3, 45, 20), (2, 3, 45, 20), (3, 3, 45, 5), (3, 3, 45, 5)]
        assert len({i["ip"] for p in pages[:3] for i in p["items"]}) == 45
        assert [i["ip"] for i in (await blocks("/" + t.id, "search=192.0.2.44"))["items"]] == ["192.0.2.44"]
        assert (await env.managed(t.id))["blocked"] == 45
        assert (await cli(env, "unblock", "nope"))[0] == 1
    run(body)

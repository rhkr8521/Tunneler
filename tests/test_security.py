import asyncio
import json

import aiohttp
import pytest

from conftest import BROWSER

COOKIE = "tunneler_admin_session"


async def login(env, headers=None, password="test-password"):
    return await env.http.post(env.url + "/api/login", json={"username": "admin", "password": password}, headers=headers)


def test_forwarding_headers_from_visitors_are_ignored(run):
    async def body(env):
        await env.server(state={"admin_ip_allow": ["203.0.113.7", "127.0.0.1"], "tunnel_ip_deny": ["198.51.100.5"]})
        await env.tunnel(await env.app())
        # nginx는 방문자 헤더를 그대로 두고 실제 IP를 X-Forwarded-For 끝에 덧붙인다
        for spoof in ({}, {"CF-Connecting-IP": "203.0.113.7"}, {"X-Real-IP": "203.0.113.7"}):
            headers = {"X-Forwarded-For": "203.0.113.7, 6.6.6.6", **spoof}
            async with env.http.get(env.url + "/login", headers=headers) as r:
                assert r.status == 403
        async with env.visit("GET", "/", ip="8.8.8.8, 198.51.100.5", headers={"CF-Connecting-IP": "8.8.8.8"}) as r:
            assert r.status == 403
        # Cloudflare를 거친 요청은 그 앞의 주소가 실제 방문자다
        async with env.http.get(env.url + "/login", headers={"X-Forwarded-For": "203.0.113.7, 173.245.48.9"}) as r:
            assert r.status == 200
        # 남의 IP를 봇으로 만들 수 없다
        async with env.visit("GET", "/", ip="77.7.7.7, 6.6.6.6", headers={"User-Agent": "wget"}) as r:
            assert r.status == 403
        async with env.visit("GET", "/", ip="77.7.7.7") as r:
            assert r.status == 200
    run(body)


def test_tunnel_content_never_shares_the_admin_origin(run):
    async def body(env):
        await env.server()
        await env.tunnel(await env.app(), host="evil.example.com")
        for path in ("/login", "/dashboard", "/logout", "/api/tunnels", "/api/login", "/admin_ws", "/assets/app.js"):
            async with env.visit("GET", path, host="evil.example.com", allow_redirects=False) as r:
                assert (r.status, await r.text()) == (200, "APP " + path)
        async with env.visit("GET", "/", host="offline.example.com") as r:
            assert r.status == 404
    run(body)


async def sign_in(env):
    """대시보드가 보내는 것: 쿠키와, 페이지의 저장소에만 있는 세션 키"""
    async with await login(env) as r:
        return {"Cookie": f"{COOKIE}={r.cookies[COOKIE].value}", "X-Tunneler-Key": (await r.json())["key"]}


def test_the_cookie_alone_does_not_open_the_dashboard(run):
    """쿠키는 포트를 가리지 않으므로 같은 주소의 TCP 포트에 있는 앱도 받는다."""
    async def body(env):
        await env.server()
        mine, other = await sign_in(env), await sign_in(env)
        stolen = {"Cookie": mine["Cookie"]}
        anonymous = aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar())
        try:
            for key in (None, "", "x", other["X-Tunneler-Key"], mine["Cookie"].split("=", 1)[1]):
                headers = {**stolen, **({} if key is None else {"X-Tunneler-Key": key})}
                for path in ("/api/tunnels", "/api/session", "/metrics", "/api/logs/get?name=server.log"):
                    async with anonymous.get(env.url + path, headers=headers) as r:
                        assert r.status == 401, (path, key)
                async with anonymous.post(env.url + "/api/managed", json={"name": "x"}, headers=headers) as r:
                    assert r.status == 401
                for offer in ((), ("tunneler-admin",), ("tunneler-admin", key or "none"), (key or "none",)):
                    with pytest.raises(aiohttp.WSServerHandshakeError) as failed:
                        await anonymous.ws_connect(env.url + "/admin_ws", headers=stolen, protocols=offer)
                    assert failed.value.status == 401
            async with anonymous.get(env.url + "/api/session", headers={"X-Tunneler-Key": mine["X-Tunneler-Key"]}) as r:
                assert r.status == 401
            async with anonymous.get(env.url + "/api/session", headers=mine) as r:
                assert r.status == 200
            ws = await anonymous.ws_connect(env.url + "/admin_ws", headers=stolen, protocols=("tunneler-admin", mine["X-Tunneler-Key"]))
            assert ws.protocol == "tunneler-admin"
            await ws.close()
            async with anonymous.post(env.url + "/api/logout", headers=mine) as r:
                assert r.status == 200
            async with anonymous.get(env.url + "/api/session", headers=mine) as r:
                assert r.status == 401
        finally:
            await anonymous.close()
    run(body)


def test_cross_origin_requests_with_admin_cookie_are_rejected(run):
    async def body(env):
        await env.server()
        mine = await sign_in(env)
        base = {**mine, "Host": "example.com"}
        evil = {**base, "Origin": "https://evil.example.com"}
        async with env.http.post(env.url + "/api/managed", data=json.dumps({"name": "attacker"}),
                                 headers={**evil, "Content-Type": "text/plain"}) as r:
            assert r.status == 403
        async with env.http.get(env.url + "/admin_ws", headers=evil) as r:
            assert r.status == 403
        async with env.http.get(env.url + "/admin_ws", headers={**base, "Sec-Fetch-Site": "same-site"}) as r:
            assert r.status == 403
        ws = await env.http.ws_connect(env.url + "/admin_ws", headers={**base, "Origin": "https://example.com"},
                                       protocols=("tunneler-admin", mine["X-Tunneler-Key"]))
        assert json.loads((await ws.receive(timeout=5)).data)["kind"] == "logs"
        assert not (await env.snapshot())["tunnels"]
    run(body)


def test_admin_cookie_is_not_forwarded_and_cannot_be_overwritten(run):
    async def body(env):
        from aiohttp import web

        async def show(request):
            response = web.Response(text=request.headers.get("Cookie", ""))
            response.headers.add("Set-Cookie", f"{COOKIE}=x; Domain=example.com")
            response.headers.add("Set-Cookie", "mine=1")
            return response
        await env.server()
        await env.tunnel(await env.app(web.get("/", show)))
        async with env.visit("GET", "/", headers={"Cookie": f"a=1; {COOKIE}=secret; b=2"}) as r:
            assert await r.text() == "a=1; b=2"
            assert r.headers.getall("Set-Cookie") == ["mine=1"]
    run(body)


def test_session_cookie_is_secure_behind_https(run):
    async def body(env):
        await env.server()
        assert "Secure" in (await login(env, {"X-Forwarded-Proto": "https"})).headers["Set-Cookie"]
        assert "Secure" not in (await login(env)).headers["Set-Cookie"]
    run(body)


def test_damaged_policy_file_never_opens_the_server(run):
    async def body(env):
        damaged = '{"admin_ip_allow":["203.0.113.7"],"managed_tun'
        proc = await env.server(state=damaged)
        assert await asyncio.wait_for(proc.wait(), 5) != 0
        (env.dir / "admin_state.json.bak").write_text('{"admin_ip_allow":["203.0.113.7"]}')
        await env.server(state=damaged)
        async with env.http.get(env.url + "/login", headers={**BROWSER, "X-Forwarded-For": "6.6.6.6"}) as r:
            assert r.status == 403
    run(body)


def test_unauthenticated_connections_leave_no_state(run):
    async def body(env):
        proc = await env.server()
        tid, _ = await env.create()
        for i in range(30):
            ws, result = await env.knock(tunnel=tid if i % 2 else f"junk{i}", secret="bad-secret-value")
            assert (result["ok"], result["reason"]) == (False, "bad_tunnel_token")
            await ws.close()
        ws, result = await env.knock(type="register", subdomain="box", auth_token="bad-secret-value")  # 1.x 클라이언트
        assert result["reason"] == "bad_tunnel_token"
        await ws.close()
        snapshot = await env.snapshot()
        assert snapshot["tunnels"][0]["status"] == "inactive" and "bad-secret-value" not in json.dumps(snapshot)
        proc.terminate()
        await asyncio.wait_for(proc.wait(), 8)
        saved = json.loads((env.dir / "admin_state.json").read_text())
        assert list(saved["managed_tunnels"]) == [tid]
        assert (env.dir / "admin_state.json").stat().st_mode & 0o077 == 0
    run(body)


def test_allowlist_rejects_bad_rules_and_self_lockout(run):
    async def body(env):
        await env.server()
        assert (await env.admin("/api/admin/ip-allow", {"allow": ["nonsense"]}))[1]["reason"] == "bad_rule"
        assert (await env.admin("/api/admin/ip-allow", {"allow": ["203.0.113.7"]}))[1]["reason"] == "would_lock_out"
        assert (await env.admin("/api/admin/ip-allow", {"allow": ["127.0.0.0/8"]}))[0] == 200
    run(body)


def test_admin_pages_only_load_their_own_assets(run):
    async def scenario(env):
        await env.server()
        for page in ("/login", "/assets/app.js", "/assets/app.css", "/assets/login.js", "/assets/favicon.svg"):
            async with env.http.get(env.url + page) as r:
                body = await r.text()
                assert r.status == 200 and "placeholder" not in body.split("\n")[0], page
        async with env.http.get(env.url + "/login") as r:
            body, policy = await r.text(), r.headers["Content-Security-Policy"]
        assert "script-src 'self'" in policy and "<script>" not in body and "//" not in body.replace("<!doctype", "")
        async with env.http.get(env.url + "/assets/..%2f..%2fserver.py") as r:
            assert r.status == 404
    run(scenario)

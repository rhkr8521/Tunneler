"""로그인해야 들어갈 수 있는 경로, 서비스 토큰, 상태 지표."""
import asyncio
import re
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from aiohttp import web
from yarl import URL

from conftest import AUTH
from routes import RouteError, clean_route

HOST, MAIN = "app.example.com", "example.com"
RULE = {"users": ["*"], "tokens": [], "hours": 24, "bypass": []}


def cookie(response):
    return response.cookies["tunneler_access"].value


async def setup(env, **rule):
    env.main = await env.server()

    async def show(request):
        return web.json_response({"path": request.path, "headers": {k.lower(): v for k, v in request.headers.items()}})
    base = await env.app(web.route("*", "/{t:.*}", show))
    tid, token = await env.create()
    for name in ("kim", "lee"):
        assert (await env.admin("/api/access/users", {"name": name, "password": name + "-password"}))[0] == 200
    route = await env.route(tid, type="http", hostname=HOST, service=base, access={**RULE, **rule})
    await env.connect(token)
    return tid, route, base


async def login(env, name="kim", password=None, to=f"http://{HOST}/docs?a=1", **kw):
    async with env.visit("POST", "/access/login", host=MAIN, json={
            "username": name, "password": password or name + "-password", "to": to}, **kw) as r:
        assert "tunneler_access" not in r.cookies  # 로그인 화면의 세션은 쿠키로 주지 않는다
        data = await r.json()
        return r.status, data, data.get("session")


async def resume(env, session, to):
    """이미 로그인한 브라우저가 다른 주소를 열 때"""
    async with env.visit("POST", "/access/session", host=MAIN, json={"session": session, "to": to}) as r:
        return r.status, await r.json()


async def enter(env, name="kim"):
    """로그인하고 앱 주소로 돌아와 세션 쿠키를 받는다."""
    _, data, _ = await login(env, name)
    target = urlsplit(data["location"])
    async with env.visit("GET", f"{target.path}?{target.query}", host=HOST, allow_redirects=False) as r:
        assert r.status == 302 and r.headers["Location"] == "/docs?a=1"
        return cookie(r), f"{target.path}?{target.query}"


def test_login_flow(run):
    async def body(env):
        await setup(env)
        async with env.visit("GET", "/docs?a=1", host=HOST, headers={"Accept": "text/html"}, allow_redirects=False) as r:
            assert r.status == 302
            where = urlsplit(r.headers["Location"])
            assert (where.netloc, where.path) == (urlsplit(env.url).netloc, "/access")
            assert parse_qs(where.query)["to"] == [f"http://{HOST}/docs?a=1"]
        async with env.visit("GET", f"{where.path}?{where.query}", host=MAIN) as r:
            assert r.status == 200 and HOST in await r.text()
        async with env.visit("GET", "/api", host=HOST, headers={"Accept": "application/json"}) as r:
            assert r.status == 401
        assert (await login(env, password="wrong-password"))[0] == 401
        session, callback = await enter(env)
        seen = {"Cookie": f"tunneler_access={session}; own=1", "X-Tunneler-User": "admin", "X-Tunneler-Client-Secret": "x"}
        async with env.visit("GET", "/docs", host=HOST, headers=seen) as r:
            got = (await r.json())["headers"]
            assert got["x-tunneler-user"] == "kim" and got["cookie"] == "own=1" and "x-tunneler-client-secret" not in got
        # 앱 주소의 쿠키는 다른 주소나 로그인 화면에서 쓸 수 없고, 돌아올 때 쓴 코드는 한 번만 통한다
        async with env.visit("GET", callback, host=HOST, allow_redirects=False) as r:
            assert r.status == 302 and "tunneler_access" not in r.cookies
        assert (await resume(env, session, f"http://{HOST}/"))[0] == 401
        bad = session[:-2] + ("aa" if session[-2:] != "aa" else "bb")
        for value in (bad, "x", "x.y", "é.é", ""):
            async with env.visit("GET", "/", host=HOST, headers={"Cookie": f"tunneler_access={value}", "Accept": "*/*"}) as r:
                assert r.status == 401
    run(body)


def test_single_sign_on_and_revocation(run):
    async def body(env):
        tid, route, base = await setup(env, users=["kim"])
        await env.route(tid, type="http", hostname="wiki.example.com", service=base, access=RULE)
        _, _, main = await login(env)
        status, data = await resume(env, main, "http://wiki.example.com/")
        assert status == 200 and data["location"].startswith("http://wiki.example.com/.tunneler/callback?code=")
        _, data, other = await login(env, "lee", to="http://wiki.example.com/")
        status, data = await resume(env, other, f"http://{HOST}/")
        assert (status, data["reason"], data["user"]) == (403, "not_allowed", "lee")
        status, data, _ = await login(env, "lee")
        assert (status, data["reason"]) == (403, "not_allowed")
        session, _ = await enter(env)
        headers = {"Cookie": f"tunneler_access={session}", "Accept": "*/*"}

        async def status_now():
            async with env.visit("GET", "/", host=HOST, headers=headers) as r:
                return r.status
        assert await status_now() == 200
        env.main.terminate()
        await env.main.wait()
        await env.server()
        await env.until(lambda: status_is(status_now, 200))
        # 규칙에서 빼거나 비밀번호를 바꾸면 이미 로그인한 사람도 바로 막힌다
        await env.admin(f"/api/managed/{tid}/routes/{route['id']}", {**route, "access": {**RULE, "users": ["lee"]}})
        assert await status_now() == 401
        await env.admin(f"/api/managed/{tid}/routes/{route['id']}", route)
        assert await status_now() == 200
        await env.admin("/api/access/users/kim/password", {"password": "another-password"})
        assert await status_now() == 401
    run(body)


def test_letter_case_never_loosens_a_login_rule(run):
    async def body(env):
        await env.server()
        base = await env.app(web.get("/{tail:.*}", lambda r: web.Response(text=r.path)))
        tid, token = await env.create()
        await env.admin("/api/access/users", {"name": "kim", "password": "kim-password"})
        await env.route(tid, type="http", hostname=HOST, service=base, path="^/Docs")  # 공개 규칙은 적은 그대로만 맞는다
        await env.route(tid, type="http", hostname=HOST, service=base, path="^/(?!public)", access=RULE)
        await env.route(tid, type="http", hostname=HOST, service=base)
        await env.connect(token)
        for path, want in (("/Docs", 200), ("/docs", 401), ("/public", 200), ("/Public", 401), ("/secret", 401)):
            async with env.visit("GET", path, host=HOST, headers={"Accept": "*/*"}) as r:
                assert r.status == want, path
    run(body)


def test_stolen_cookie_is_useless_on_another_network(run):
    """브라우저는 같은 이름의 다른 포트에 있는 앱에도 쿠키를 보낸다."""
    async def body(env):
        await setup(env)
        session, _ = await enter(env)
        headers = {"Cookie": f"tunneler_access={session}", "Accept": "*/*"}
        for ip, want in (("203.0.113.10", 200), ("203.0.113.77", 200), ("203.0.114.10", 401), ("2001:db8::1", 401)):
            async with env.visit("GET", "/", host=HOST, headers=headers, ip=ip) as r:
                assert r.status == want, ip
    run(body)


def test_guesses_sent_together_still_lock(run):
    async def body(env):
        await setup(env)

        async def guess(path, i):
            async with env.visit("POST", path, host=MAIN, ip="203.0.113.60", json={
                    "username": "kim", "password": "kim-password" if i == 40 else f"guess-{i}", "to": f"http://{HOST}/"}) as r:
                return r.status
        for path in ("/access/cli-login", "/access/login"):
            got = await asyncio.gather(*(guess(path, i) for i in range(60)))
            assert 200 not in got and got.count(401) <= 5, path
    run(body)


async def status_is(read, want):
    return await read() == want


def test_service_token_bypass_and_lockout(run):
    async def body(env):
        tid, route, _ = await setup(env)
        _, token = await env.admin("/api/access/tokens", {"name": "deploy"})
        headers = {"X-Tunneler-Client-Id": token["id"], "X-Tunneler-Client-Secret": token["secret"], "Accept": "*/*"}

        async def status_now(ip="203.0.113.10", extra=headers):
            async with env.visit("GET", "/", host=HOST, headers=extra, ip=ip) as r:
                return r.status
        assert await status_now() == 401  # 규칙에 넣지 않은 토큰
        await env.admin(f"/api/managed/{tid}/routes/{route['id']}",
                        {**route, "access": {**RULE, "tokens": [token["id"]], "bypass": ["198.51.100.0/24"]}})
        assert await status_now() == 200
        assert await status_now("198.51.100.7", {"Accept": "*/*"}) == 200
        wrong = {**headers, "X-Tunneler-Client-Secret": "nope"}
        for _ in range(12):
            assert await status_now("203.0.113.99", wrong) == 401
        assert await status_now("203.0.113.99") == 401  # 여러 번 틀린 IP는 잠긴다
        assert await status_now() == 200
        await env.admin(f"/api/access/tokens/{token['id']}", None, "DELETE")
        assert await status_now() == 401
    run(body)


def test_protected_path_cannot_be_reached_by_other_spellings(run):
    async def body(env):
        await env.server()
        base = await env.app()
        tid, token = await env.create()
        await env.route(tid, type="http", hostname=HOST, service=base, path="^/admin", access=RULE)
        await env.route(tid, type="http", hostname=HOST, service=base)
        await env.connect(token)
        for path in ("/admin", "//admin", "/%61dmin", "/x/../admin", "/x/%2e%2e/admin", "/x%2f..%2fadmin", "/./admin", "/admin;x", "/%5cadmin",
                     "/Admin", "/ADMIN/x", "/%41dmin", "/x/../aDmin"):
            reader, writer = await asyncio.open_connection("127.0.0.1", URL(env.url).port)
            writer.write(f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: 203.0.113.10\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode())
            assert b" 401 " in (await reader.read(200)).split(b"\r\n")[0], path
            writer.close()
        async with env.visit("GET", "/open", host=HOST) as r:
            assert r.status == 200
    run(body)


def test_login_never_redirects_elsewhere(run):
    async def body(env):
        await setup(env)
        for to in ("http://evil.example.net/", "//evil.example.net", f"http://{HOST}@evil.example.net/", "javascript:alert(1)",
                   f"http://evil.example.net\\@{HOST}/", "", "http://[", f"http://{MAIN}/"):
            async with env.visit("GET", "/access?to=" + quote(to, safe=""), host=MAIN, allow_redirects=False) as r:
                assert r.status == 404, to
            assert (await login(env, to=to))[1]["reason"] == "bad_target", to
        for target in ("//evil.example.net", "/\\evil.example.net", "https://evil.example.net", "/\tx"):
            async with env.visit("GET", "/.tunneler/callback?code=x&next=" + quote(target, safe=""), host=HOST, allow_redirects=False) as r:
                assert r.headers["Location"] == "/", target
    run(body)


def test_access_settings_need_admin_and_metrics(run):
    async def body(env):
        await setup(env)
        for method, path in (("POST", "/api/access/users"), ("POST", "/api/access/tokens"), ("GET", "/metrics")):
            async with env.visit(method, path, host=MAIN, json={} if method == "POST" else None, allow_redirects=False) as r:
                assert r.status in (302, 401, 403), path
        session, _ = await enter(env)
        async with env.visit("GET", "/", host=HOST, headers={"Cookie": f"tunneler_access={session}"}) as r:
            assert r.status == 200 and await r.read()  # 다 읽어야 같은 연결로 이어져, 집계된 뒤에 지표를 읽는다
        async with env.http.get(env.url + "/metrics", auth=AUTH) as r:
            text = await r.text()
        assert re.search(r'^tunneler_tunnel_up\{tunnel="web",id="[^"]+"\} 1$', text, re.M)
        assert re.search(r'^tunneler_tunnel_http_responses_total\{.*code="2xx"\} 1$', text, re.M)
        assert re.search(r'^tunneler_tunnel_links\{.*\} 4$', text, re.M)
        assert "hash" not in str((await env.snapshot())["access"])
    run(body)


@pytest.mark.parametrize("bad", ["yes", {"users": "kim"}, {"hours": 0.5}, {"hours": 9999}, {"bypass": ["nope"]}, {"users": [1]}])
def test_bad_access_rules(bad):
    with pytest.raises(RouteError):
        clean_route({"type": "http", "hostname": "a.example.com", "service": "http://localhost:1", "access": bad}, "example.com")

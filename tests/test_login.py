"""대시보드 로그인: 실패한 IP 차단, 2차 인증, 서버 관리 명령."""
import asyncio
import json
import os
import re
import stat
import sys
import time

import aiohttp
import pytest

import twofactor
from conftest import AUTH, ROOT
from test_security import sign_in

ADMIN = {"Authorization": AUTH.encode()}


async def attempt(env, ip, password="wrong", code=""):
    async with env.http.post(env.url + "/api/login", json={"username": "admin", "password": password, "code": code},
                             headers={"X-Forwarded-For": ip}) as r:
        return r.status, await r.json()


async def cli(env, *args, typed="", lang="en"):
    proc = await asyncio.create_subprocess_exec(
        sys.executable, str(ROOT / "server/admin_cli.py"), *args, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        env={**os.environ, "DATA_DIR": str(env.dir), "UI_LANG": lang, "PYTHONIOENCODING": "utf-8"})
    out, _ = await asyncio.wait_for(proc.communicate(typed.encode()), 20)
    return proc.returncode, out.decode()


def test_five_failures_block_the_address_until_released(run):
    async def body(env):
        await env.server()
        bad = "203.0.113.50"
        assert [(await attempt(env, bad))[1].get("left") for _ in range(4)] == [4, 3, 2, 1]
        assert await attempt(env, bad) == (403, {"ok": False, "reason": "ip_blocked", "ip": bad})
        # 비밀번호가 맞아도, 다른 방법으로도 들어올 수 없다. 다른 IP는 영향이 없다
        assert (await attempt(env, bad, "test-password"))[0] == 403
        async with env.http.get(env.url + "/api/tunnels", headers={**ADMIN, "X-Forwarded-For": bad}) as r:
            assert r.status == 401
        assert (await attempt(env, "203.0.113.51", "test-password"))[0] == 200
        assert [b["ip"] for b in (await env.snapshot())["login_blocks"]] == [bad]

        # 서버를 다시 시작해도 남는다
        env.procs[0].terminate()
        await env.procs[0].wait()
        await env.server()
        assert (await attempt(env, bad, "test-password"))[0] == 403
        code, out = await cli(env, "blocked")
        assert code == 0 and bad in out and "Failed sign-ins" in out
        code, out = await cli(env, "unblock", bad)
        assert code == 0 and "released" in out
        assert (await attempt(env, bad, "test-password"))[0] == 200
        assert (await cli(env, "unblock", bad))[0] == 1

        # IPv6는 /64 단위로 막는다. 대시보드에서도 풀 수 있다
        for n in range(5):
            await attempt(env, f"2001:db8:1:2::{n + 1}")
        assert (await attempt(env, "2001:db8:1:2::ffff", "test-password"))[0] == 403
        listed = (await env.snapshot())["login_blocks"][0]["ip"]
        assert (await env.admin("/api/admin/login-unblock", {"ip": listed}))[0] == 200
        assert (await attempt(env, "2001:db8:1:2::ffff", "test-password"))[0] == 200
    run(body)


def test_success_resets_the_count(run):
    async def body(env):
        await env.server()
        for _ in range(3):
            for _ in range(4):
                assert (await attempt(env, "203.0.113.52"))[0] == 401
            assert (await attempt(env, "203.0.113.52", "test-password"))[0] == 200
    run(body)


def test_two_factor(run):
    async def body(env):
        await env.server()
        cookie = await sign_in(env)
        ws = await env.http.ws_connect(env.url + "/admin_ws", headers=cookie, protocols=("tunneler-admin", cookie["X-Tunneler-Key"]))
        assert (await cli(env, "2fa", "status"))[1].count("off") == 1

        # 등록: 화면에 나온 키로 만든 번호를 넣어야 켜진다
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-u", str(ROOT / "server/admin_cli.py"), "2fa", "enable", stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, env={**os.environ, "DATA_DIR": str(env.dir), "PYTHONIOENCODING": "utf-8"})
        out = (await asyncio.wait_for(proc.stdout.readuntil(b"from the app: "), 10)).decode()
        secret = re.search(r"instead: ([A-Z2-7 ]+)", out)[1].replace(" ", "")
        assert "█" in out or "▀" in out
        proc.stdin.write(b"000\n")
        await proc.stdin.drain()
        await asyncio.wait_for(proc.stdout.readuntil(b"from the app: "), 10)
        assert not (await env.snapshot())["two_factor"]
        step = int(time.time() // 30)
        proc.stdin.write(twofactor.code_at(secret, step - 1).encode() + b"\n")
        assert "is on" in (await asyncio.wait_for(proc.stdout.read(), 10)).decode() and await proc.wait() == 0

        # 로그인되어 있던 화면은 끊기고, 비밀번호만으로는 들어올 수 없다
        assert await closed(ws) == 4401
        async with env.http.get(env.url + "/api/tunnels", headers=cookie) as r:
            assert r.status == 401
        async with env.http.get(env.url + "/api/tunnels", auth=AUTH) as r:
            assert r.status == 401
        async with env.http.get(env.url + "/metrics", auth=AUTH) as r:
            assert r.status == 200
        ip = "203.0.113.60"
        assert (await attempt(env, ip, "test-password"))[1]["reason"] == "code_required"
        # 등록할 때 쓴 번호와 이미 쓴 번호는 다시 쓸 수 없다
        assert (await attempt(env, ip, "test-password", twofactor.code_at(secret, step - 1)))[1]["reason"] == "invalid_code"
        good = twofactor.code_at(secret, step)
        assert (await attempt(env, ip, "test-password", good))[0] == 200
        assert (await attempt(env, ip, "test-password", good))[1]["left"] == 4

        # 비밀번호를 알아도 번호를 5번 틀리면 막힌다. 중간에 비밀번호만 맞혀도 횟수는 줄지 않는다
        ip = "203.0.113.61"
        for left in (4, 3, 2, 1):
            assert (await attempt(env, ip, "test-password", "abcdef"))[1]["left"] == left
            await attempt(env, ip, "test-password")
            async with env.http.get(env.url + "/metrics", headers={**ADMIN, "X-Forwarded-For": ip}) as r:
                assert r.status == 200
        assert (await attempt(env, ip, "test-password", "abcdef"))[1]["reason"] == "ip_blocked"

        # 비밀 키는 대시보드로 나가지 않는다. 서버에서 끄면 비밀번호만으로 들어온다
        assert (await cli(env, "2fa", "disable"))[0] == 0
        assert (await attempt(env, "203.0.113.62", "test-password"))[0] == 200
        assert secret not in json.dumps(await env.snapshot())
    run(body)


def test_control_socket_is_private(run):
    async def body(env):
        await env.server()
        assert stat.S_IMODE(os.stat(env.dir / "control.sock").st_mode) == 0o600
        for path in ("/2fa", "/blocked"):  # 웹으로는 열리지 않는다
            async with env.http.get(env.url + path, auth=AUTH) as r:
                assert r.status == 404
        env.procs[0].terminate()
        await env.procs[0].wait()
        code, out = await cli(env, "blocked", lang="ko")
        assert code == 1 and "실행 중이 아닙니다" in out
    run(body)


@pytest.mark.parametrize("at,code", [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")])
def test_codes_match_rfc6238(at, code):
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert twofactor.code_at(secret, at // 30) == code
    assert twofactor.matching_step(secret, f"{code[:3]} {code[3:]}", at) == at // 30
    assert twofactor.matching_step(secret, code, at + 30) == at // 30
    assert twofactor.matching_step(secret, code, at + 90) is None
    assert twofactor.matching_step(secret, code, at, at // 30) is None


async def feed(env, mine):
    ws = await env.http.ws_connect(env.url + "/admin_ws", headers={"Cookie": mine["Cookie"]},
                                   protocols=("tunneler-admin", mine["X-Tunneler-Key"]))
    while json.loads((await ws.receive(timeout=5)).data)["kind"] != "snapshot":
        pass
    return ws


async def closed(ws, within=5):
    """서버가 보낸 종료 코드. ws.close_code는 답을 보내기 전에 연결이 닫히면 1006으로 바뀐다."""
    async def wait():
        while True:
            msg = await ws.receive()
            if msg.type not in (aiohttp.WSMsgType.TEXT, aiohttp.WSMsgType.BINARY):
                return msg.data
    return await asyncio.wait_for(wait(), within)


def test_open_dashboards_are_told_as_soon_as_the_sign_in_ends(run):
    async def body(env):
        await env.server()
        one, two = await sign_in(env), await sign_in(env)
        first, same, other = await feed(env, one), await feed(env, one), await feed(env, two)
        # 로그아웃하면 그 로그인으로 연 화면만 끝난다. 다른 곳에서 한 로그인은 그대로다
        async with env.http.post(env.url + "/api/logout", headers=one) as r:
            assert r.status == 200
        assert await closed(first) == await closed(same) == 4401
        assert json.loads((await other.receive(timeout=5)).data)["kind"]
        await other.close()
    run(body)


def test_dashboard_sign_ins_are_recorded(run):
    async def body(env):
        await env.server()
        mine = await sign_in(env)

        async def logins(query=""):
            async with env.http.get(env.url + "/api/admin/logins" + query, headers=mine) as r:
                assert r.status == 200
                return await r.json()
        for _ in range(5):
            await attempt(env, "203.0.113.60")
        await attempt(env, "203.0.113.60")  # 이미 차단된 뒤의 시도는 쌓지 않는다
        await attempt(env, "203.0.113.61", "test-password")
        data = await logins()
        assert [(i["result"], i["ip"]) for i in data["items"]] == [
            ("ok", "203.0.113.61"), ("blocked", "203.0.113.60"), *[("password", "203.0.113.60")] * 4, ("ok", "127.0.0.1")]
        assert [(i["active"], i["mine"]) for i in data["items"]] == [(True, False), *[(False, False)] * 5, (True, True)]
        assert data["items"][1]["blocked"] and "session" not in data["items"][0]
        assert {i["result"] for i in (await logins("?failed=1"))["items"]} == {"password", "blocked"}
        assert b"wrong" not in (env.dir / "history.db").read_bytes()
        async with env.http.get(env.url + "/api/admin/logins") as r:
            assert r.status == 401
        # 서버를 다시 시작하면 로그인은 끝나지만 기록은 남는다
        env.procs[0].terminate()
        await env.procs[0].wait()
        await env.server()
        mine = await sign_in(env)
        data = await logins()
        assert len(data["items"]) == 8 and [i["active"] for i in data["items"]] == [True] + [False] * 7
        assert (await env.snapshot())["logins"]["at"] == data["items"][0]["at"]
    run(body)


def test_a_flood_of_failures_does_not_push_out_successes(tmp_path, monkeypatch):
    import history
    monkeypatch.setattr(history, "MAX_LOGINS", 3)
    store = history.History(str(tmp_path / "h.db"), 90, print)
    now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    store.login(now, "1.1.1.1", "", "ok", "a")
    store.login("2001-01-01T00:00:00+00:00", "1.1.1.1", "", "ok", "a")
    for n in range(10):
        store.login(now, f"2.2.2.{n}", "", "password", "")

    async def read():
        await store.prune()
        return (await store.logins(False, 1, 20))[0]
    items = asyncio.run(read())
    store.close()
    assert [i["ip"] for i in items] == ["2.2.2.9", "2.2.2.8", "2.2.2.7", "1.1.1.1"]

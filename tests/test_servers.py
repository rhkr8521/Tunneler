"""서버 여러 대: 참가, 설정 복사, 나눠 받기, 장애 전환, 메인 바꾸기, 그리고 서버 사이의 인증."""
import asyncio
import base64
import contextlib
import json
import os
import sqlite3
import sys
import time

import pytest
from aiohttp import web

from cluster import Cluster, Hooks, decode_code, encode_code, signed_headers
from conftest import AUTH, BROWSER, ROOT, Env
from fakecf import TOKEN, FakeCloudflare
from test_login import closed

SHARED, IPS = "tunnel.example.com", ("127.0.0.1", "127.0.0.2", "127.0.0.3")
FAST = {"CLUSTER_INTERVAL": "0.3", "CLUSTER_DOWN_SECONDS": "1.5", "CLUSTER_UP_SECONDS": "0.5"}


class Pair:
    """서버 a(메인)와 b. 같은 컴퓨터에서 포트만 다르게 띄운다."""

    def __init__(self, env):
        self.a, self.b, self.nodes = env, Env(env.dir / "b"), [env]
        self.b.dir.mkdir()
        self.b.http = env.http

    async def start(self, join=True):
        a = self.a
        a.cf = FakeCloudflare("example.com")
        a.cf.add(SHARED, "A", IPS[0])
        runner = web.AppRunner(a.cf.app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", a.port + 5).start()
        a.runners.append(runner)
        a.extra = {"CLOUDFLARE_API": f"http://127.0.0.1:{a.port + 5}", "BASE_DOMAIN": SHARED, **FAST}
        a.main = await a.server(**a.extra)
        assert await a.admin("/api/cloudflare/connect", {"token": TOKEN}) == (200, {"ok": True})
        if join:
            await self.join(self.b, IPS[1])
        return self

    async def add(self, name="서울 2", host="tunnel-2.example.com", want=200):
        status, data = await self.a.admin("/api/servers", {"name": name, "host": host})
        assert status == want, data
        return data

    async def enter(self, node, code, ip, api="", url=""):
        proc = await asyncio.create_subprocess_exec(
            sys.executable, str(ROOT / "server/cluster.py"), "join", str(node.dir), stdout=-1, stderr=-1,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "TUNNELER_JOIN": code,
                 "CLOUDFLARE_API": api or self.a.extra["CLOUDFLARE_API"],
                 "TUNNELER_JOIN_EXTRA": json.dumps({"ip": ip, "url": url or node.url})})
        out, err = await proc.communicate()
        return proc.returncode, (out or err).decode()

    async def launch(self, node, api=""):
        """참가한 서버. 관리자 비밀번호는 이 서버의 설정 파일에 없다."""
        node.extra = {"CLOUDFLARE_API": api or self.a.extra["CLOUDFLARE_API"], "BASE_DOMAIN": SHARED, "ADMIN_USERNAME": "",
                      "ADMIN_PASSWORD": "", "TCP_PORT_RANGE": "%d-%d" % self.a.tcp, **FAST}
        node.main = await node.server(**node.extra)

    async def join(self, node, ip, **kw):
        made = await self.add(**kw)
        node.id = made["id"]
        code, text = await self.enter(node, made["code"], ip)
        assert code == 0, text
        # 한 컴퓨터에서는 같은 포트를 두 번 열 수 없으므로 포트 경로는 시험마다 따로 확인한다
        await self.launch(node)
        self.nodes.append(node)
        await self.a.until(lambda: self.state(node.id, state="ok", synced=True), lambda: (node.dir / "server.out").read_text()[-3000:])

    async def servers(self, via=None):
        return (await (via or self.a).snapshot())["servers"]

    async def state(self, server, via=None, **want):
        item = next((i for i in (await self.servers(via))["items"] if i["id"] == server), {})
        return all(item.get(k) == v for k, v in want.items())

    async def serve(self, node, on=True):
        return await self.a.admin(f"/api/servers/{node.id}/serve", {"on": on})

    def dns(self, name=SHARED):
        return sorted(r["content"] for r in self.a.cf.named(name) if r["type"] == "A")

    async def close(self):
        for node in self.nodes[1:]:
            for proc in node.procs:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()


@pytest.fixture
def pair(run):
    def runner(body, join=True, **kw):
        async def main(env):
            p = Pair(env)
            p.nodes.append(p.b)
            p.nodes.pop()
            try:
                await p.start(join)
                await body(p)
            finally:
                await p.close()
                for node in (p.a, p.b):
                    with contextlib.suppress(OSError):
                        text = (node.dir / "server.out").read_text()
                        assert "Traceback" not in text, text[-3000:]
        run(main, **kw)
    return runner


def test_live_log_includes_recent_visits_of_other_servers(pair):
    async def body(p):
        a, b = p.a, p.b
        t = await a.tunnel(http=await a.app(), host="rb.example.com")

        async def linked():
            replicas = (await a.managed(t.id))["replicas"]
            return len(replicas) == 1 and replicas[0]["links"] == 8
        await a.until(linked, timeout=12)

        async def visit(node, path):
            async with node.visit("GET", path, host="rb.example.com", ip="203.0.113.9") as r:
                assert r.status == 200
        await visit(b, "/b1")
        await visit(a, "/a1")
        seen = []

        async def watch():
            ws = await a.http.ws_connect(a.url + "/admin_ws", auth=AUTH)
            await ws.send_json({"watch": t.id})
            while True:
                msg = json.loads((await ws.receive(timeout=5)).data)
                if msg["kind"] == "events":
                    seen.append((bool(msg.get("more")), [(e["path"], e.get("server")) for e in msg["items"] if e["kind"] == "http"]))
                    if msg.get("more"):
                        return ws
        ws = await watch()
        assert seen == [(False, [("/a1", None)]), (True, [("/b1", b.id)])]
        # 이어서 생긴 접속은 기다리지 않고 바로 온다
        await visit(b, "/b2")
        while True:
            msg = json.loads((await ws.receive(timeout=5)).data)
            if msg["kind"] == "event":
                assert (msg["event"]["path"], msg["event"]["server"]) == ("/b2", b.id)
                break
        await ws.close()
    pair(body)


def test_joined_server_copies_everything_and_takes_visitors(pair):
    async def body(p):
        a, b = p.a, p.b
        assert p.dns("tunnel-1.example.com") == [IPS[0]] and p.dns("tunnel-2.example.com") == [IPS[1]]
        assert p.dns() == [IPS[0]]  # 아직 방문자를 받지 않는다
        t = await a.tunnel(http=await a.app(), host="rb.example.com")
        both = lambda: a.until(lambda: p.state(b.id, synced=True))
        await both()
        # 클라이언트는 두 서버에 네 개씩 연결하고, 대시보드에는 한 대로 나온다
        async def linked():
            replicas = (await a.managed(t.id))["replicas"]
            return len(replicas) == 1 and replicas[0]["links"] == 8 and len(replicas[0]["servers"]) == 2
        await a.until(linked, t.client.log.read_text, timeout=12)
        for node in (a, b):
            async with node.visit("GET", "/hi", host="rb.example.com") as r:
                assert (r.status, await r.text()) == (200, "APP /hi")
        items = [i["key"] for i in (await a.http.get(f"{a.url}/api/servers/{b.id}/check", auth=AUTH)).headers and
                 (await (await a.http.get(f"{a.url}/api/servers/{b.id}/check", auth=AUTH)).json())["items"] if not i["ok"]]
        assert items == [], items
        assert await p.serve(b) == (200, {"ok": True})
        assert p.dns() == [IPS[0], IPS[1]]
        assert all(r["ttl"] == 60 and not r["proxied"] for r in a.cf.named(SHARED))
        # 차단은 두 서버에 모두 적용된다
        assert (await a.admin("/api/admin/blocks/add", {"ips": ["203.0.113.66"]}))[0] == 200
        await both()
        async with b.visit("GET", "/", host="rb.example.com", ip="203.0.113.66") as r:
            assert r.status == 403
        # 다른 서버로 들어온 방문자도 메인의 대시보드와 통계에 나온다
        async with b.visit("GET", "/big", host="rb.example.com", ip="203.0.113.77") as r:
            await r.read()

        async def counted():
            async with a.http.get(f"{a.url}/api/admin/clients/{t.id}/history", auth=AUTH) as r:
                return any(i["ip"] == "203.0.113.77" for i in (await r.json())["items"])
        await a.until(counted, timeout=12)
        # 파일 권한과, 비밀번호가 평문으로 복사되지 않는지
        for name in ("cluster.json", "cloudflare.json", "admin_state.json"):
            path = b.dir / name
            assert path.stat().st_mode & 0o077 == 0, name
            assert "test-password" not in path.read_text()
        # 메인이 늦게 연결하면 인증서를 다시 시도하라는 "#retry" 줄이 함께 있을 수 있다
        hosts = [line for line in (b.dir / "hostnames").read_text().splitlines() if not line.startswith("#")]
        assert sorted(" ".join(hosts).split()) == sorted(
            "rb.example.com example.com tunnel.example.com example.com tunnel-1.example.com example.com "
            "tunnel-2.example.com example.com".split())
    pair(body)


def test_dashboard_through_the_other_server_is_the_main_one(pair):
    async def body(p):
        a, b = p.a, p.b
        host = {"Host": SHARED, "X-Forwarded-For": "198.51.100.7", **BROWSER}
        async with b.http.get(b.url + "/login", headers=host) as r:
            assert r.status == 200 and "login.js" in await r.text()
        async with b.http.post(b.url + "/api/login", headers=host, json={"username": "admin", "password": "test-password"}) as r:
            assert r.status == 200, await r.text()
            cookie, key = r.cookies["tunneler_admin_session"].value, (await r.json())["key"]
        signed_in = {**host, "Cookie": f"tunneler_admin_session={cookie}"}
        for node in (a, b):  # 어느 서버로 들어와도 같은 세션이다
            async with node.http.get(node.url + "/api/tunnels", headers={**signed_in, "X-Tunneler-Key": key}) as r:
                assert r.status == 200 and (await r.json())["servers"]["me"] == (await p.servers())["main"]
        async with b.http.ws_connect(b.url + "/admin_ws", headers=signed_in, protocols=("tunneler-admin", key)) as ws:
            kinds = []
            while "snapshot" not in kinds:
                msg = json.loads((await ws.receive(timeout=5)).data)
                kinds.append(msg["kind"])
            assert msg["me"] == "198.51.100.7"  # 다른 서버를 거쳐도 접속자의 IP는 그대로다
            # 로그아웃은 다른 서버를 거쳐 연 화면에도 바로 전해진다
            async with a.http.post(a.url + "/api/logout", headers={**signed_in, "X-Tunneler-Key": key}) as r:
                assert r.status == 200
            assert await closed(ws) == 4401
        async with a.http.get(a.url + "/api/admin/logins", auth=AUTH) as r:
            assert (await r.json())["items"][0]["ip"] == "198.51.100.7"

        async def copied():  # 메인이 바뀌어도 기록이 이어지도록 다른 서버에도 남긴다
            with contextlib.closing(sqlite3.connect(b.dir / "history.db")) as db:
                return db.execute("SELECT ip, result FROM logins").fetchall() == [("198.51.100.7", "ok")]
        await a.until(copied)
        # 다른 서버로 여러 번 틀려도 그 사람만 막힌다
        for left in (4, 3, 2, 1, None):
            async with b.http.post(b.url + "/api/login", headers={**host, "X-Forwarded-For": "198.51.100.8"},
                                   json={"username": "admin", "password": "no"}) as r:
                assert (await r.json()).get("left") == left
        blocks = [i["ip"] for i in (await a.snapshot())["login_blocks"]]
        assert blocks == ["198.51.100.8"]
        # 방문자가 서버인 척 IP를 속이지 못한다
        fake = {**host, "X-Tunneler-Server": "x", "X-Tunneler-Time": str(int(time.time())), "X-Tunneler-Nonce": "n", "X-Tunneler-Sign": "0" * 64,
                "X-Tunneler-Visitor": base64.b64encode(b'{"ip":"10.0.0.1","https":true,"host":"x"}').decode()}
        for node in (a, b):
            async with node.http.get(node.url + "/login", headers=fake) as r:
                assert r.status == 403
    pair(body)


def test_dead_server_leaves_dns_and_comes_back(pair):
    async def body(p):
        a, b = p.a, p.b
        t = await a.tunnel(http=await a.app(), host="rb.example.com")
        await a.until(lambda: p.state(b.id, synced=True))
        assert (await p.serve(b))[0] == 200
        b.main.kill()
        await b.main.wait()
        await a.until(lambda: p.dns() == [IPS[0]], lambda: (a.dir / "server.out").read_text()[-2000:], timeout=15)
        assert p.dns("tunnel-2.example.com") == [IPS[1]]  # 서버마다의 이름은 그대로 둔다
        assert await p.state(b.id, state="down", taking=False)
        await p.launch(b)
        await a.until(lambda: p.dns() == [IPS[0], IPS[1]], lambda: (a.dir / "server.out").read_text()[-2000:], timeout=30)
        async with b.visit("GET", "/hi", host="rb.example.com") as r:
            assert await r.text() == "APP /hi"
        assert t.client.returncode is None
    pair(body, timeout=80)


def test_other_server_takes_over_when_the_main_dies(pair):
    async def body(p):
        a, b = p.a, p.b
        await a.tunnel(http=await a.app(), host="rb.example.com")
        await a.until(lambda: p.state(b.id, synced=True))
        assert (await p.serve(b))[0] == 200
        old = (await p.servers())["main"]
        await a.until(lambda: p.state(b.id, synced=True))
        # 메인이 살아 있으면 마음대로 메인이 될 수 없다
        a.main.kill()
        await a.main.wait()
        await b.until(lambda: p.dns() == [IPS[1]], lambda: (b.dir / "server.out").read_text()[-2000:], timeout=15)

        async def view():
            s = await p.servers(b)
            return s["me"] == b.id and not s["main_ok"]
        await b.until(view)
        async with b.visit("GET", "/hi", host="rb.example.com") as r:
            assert await r.text() == "APP /hi"
        # 메인이 없으면 볼 수만 있다
        assert await b.admin("/api/managed", {"name": "x"}) == (503, {"ok": False, "reason": "main_down"})
        assert (await b.admin(f"/api/servers/{b.id}/promote", {}))[0] == 200
        tid = (await b.admin("/api/managed", {"name": "after"}))[1]["id"]
        # 이전 메인이 돌아오면 새 메인의 설정을 따르고, 제 설정은 따로 보관한다
        a.main = await a.server(**a.extra)
        await b.until(lambda: p.state(old, via=b, state="ok", synced=True), timeout=15)
        assert (await p.servers(a))["main"] == b.id
        assert any(x["id"] == tid for x in (await a.snapshot())["tunnels"])
        assert list(a.dir.glob("admin_state.json.before-*"))
        await b.until(lambda: p.dns() == [IPS[0], IPS[1]], lambda: (b.dir / "server.out").read_text()[-2000:], timeout=25)
        # 둘 다 살아 있으면 메인의 대시보드에서 넘긴다
        assert (await a.admin(f"/api/servers/{old}/promote", {}))[0] == 200
        await a.until(lambda: p.state(b.id, via=a, state="ok"))
        assert (await p.servers(a))["main"] == old
    pair(body, timeout=90)


def test_join_code_works_once_and_expires(pair):
    async def body(p):
        a, b = p.a, p.b
        await p.add(name="", want=400)
        await p.add(host="tunnel.other.net", want=400)
        await p.add(host=SHARED, want=400)
        made = await p.add()
        b.id = made["id"]
        found = decode_code(made["code"])
        assert found["secret"] not in (a.dir / "cluster.json").read_text()
        wrong = encode_code({"u": found["url"], "i": found["id"], "s": "x" * 43})
        assert (await p.enter(b, wrong, IPS[1]))[0] != 0
        assert not (b.dir / "cluster.json").exists()
        # 새 코드를 만들면 이전 코드는 쓸 수 없다
        fresh = (await a.admin(f"/api/servers/{b.id}/code", {}))[1]["code"]
        assert (await p.enter(b, made["code"], IPS[1]))[0] != 0
        assert "same_address" in (await p.enter(b, fresh, IPS[0]))[1]
        assert (await p.enter(b, fresh, IPS[1]))[0] == 0
        await p.launch(b)
        p.nodes.append(b)
        await a.until(lambda: p.state(b.id, state="ok"))
        # 연결된 뒤에는 같은 코드로 다시 참가할 수 없다
        assert "bad_code" in (await p.enter(Env(a.dir / "c"), fresh, IPS[2]))[1]
        assert (await a.admin(f"/api/servers/{b.id}/code", {}))[0] == 404
        # 여러 번 틀리면 잠긴다
        for _ in range(6):
            text = (await p.enter(Env(a.dir / "c"), wrong, IPS[2]))[1]
        assert "too_many_attempts" in text
        for bad in ("http://tunnel.example.com", "https://x/y", "ftp://x"):
            with pytest.raises(Exception):
                decode_code(encode_code({"u": bad, "i": "a", "s": "b"}))
    pair(body, join=False)


def test_requests_between_servers_are_authenticated(pair):
    async def body(p):
        a, b = p.a, p.b
        data = json.loads((b.dir / "cluster.json").read_text())
        key, main = data["key"], data["main"]

        async def ask(headers, path="/_cluster/state", method="GET", body=None):
            async with a.http.request(method, a.url + path, headers=headers, data=body) as r:
                return r.status, (await r.json())
        good = signed_headers(key, b.id, main, "GET", "/_cluster/state", b"")
        status, reply = await ask(good)
        assert status == 200 and reply["state"]["cloudflare"]["token"] == TOKEN
        assert (await ask(good))[1]["reason"] == "replayed"
        refused = {
            "not_signed": {},
            "bad_signature": signed_headers("0" * 64, b.id, main, "GET", "/_cluster/state", b""),
        }
        for reason, headers in refused.items():
            status, reply = await ask(headers)
            assert (status, reply["reason"]) == (403, reason) and "state" not in reply
        # 다른 서버 앞으로 보낸 것, 다른 주소나 내용에 쓴 서명, 오래된 것은 받지 않는다
        assert (await ask(signed_headers(key, b.id, b.id, "GET", "/_cluster/state", b"")))[1]["reason"] == "bad_signature"
        assert (await ask(signed_headers(key, b.id, main, "GET", "/_cluster/status", b"")))[1]["reason"] == "bad_signature"
        assert (await ask(signed_headers(key, b.id, main, "POST", "/_cluster/rekey", b"{}"), "/_cluster/rekey", "POST",
                          json.dumps({"key": "1" * 64})))[1]["reason"] == "bad_signature"
        old = signed_headers(key, b.id, main, "GET", "/_cluster/state", b"")
        old["X-Tunneler-Time"] = str(int(time.time()) - 600)
        assert (await ask(old))[1]["reason"] == "bad_signature"
        # 메인이 아닌 서버는 메인에게 키를 바꾸거나 나가라고 할 수 없다
        for path, content in (("/_cluster/rekey", json.dumps({"key": "1" * 64}).encode()), ("/_cluster/leave", b"{}")):
            status, reply = await ask(signed_headers(key, b.id, main, "POST", path, content), path, "POST", content)
            assert (status, reply["reason"]) == (409, "not_main")
        # 서명이 맞지 않으면 내용을 받지도 않는다. 큰 내용으로 메모리를 채울 수 없다
        for headers in ({}, signed_headers("0" * 64, b.id, main, "POST", "/_cluster/status", b"x")):
            reader, writer = await asyncio.open_connection("127.0.0.1", a.port)
            writer.write("".join(["POST /_cluster/status HTTP/1.1\r\nHost: x\r\nContent-Length: 30000000\r\n",
                                  *(f"{k}: {v}\r\n" for k, v in headers.items()), "\r\n"]).encode())
            assert b" 403 " in await asyncio.wait_for(reader.readline(), 3)
            writer.close()
        # 대시보드 요청에 쓰는 서명으로 내용을 확인하지 않는 길을 만들 수 없다
        assert (await ask(signed_headers(key, b.id, main, "POST", "/_cluster/rekey", None), "/_cluster/rekey", "POST", b"{}"))[0] == 403
    pair(body)


def test_removed_server_forgets_and_cannot_return(pair):
    async def body(p):
        a, b = p.a, p.b
        await a.create("secret tunnel")
        await a.until(lambda: p.state(b.id, synced=True))
        assert (await p.serve(b))[0] == 200
        saved = (b.dir / "cluster.json").read_text()
        kept = b.dir / "admin_state.json.before-1"  # 메인이었다가 물러날 때 보관한 설정
        kept.write_text("old secrets")
        assert (await a.admin(f"/api/servers/{(await p.servers())['main']}", None, "DELETE"))[0] == 409
        assert (await a.admin(f"/api/servers/{b.id}", None, "DELETE"))[0] == 200
        assert p.dns() == [IPS[0]] and p.dns("tunnel-2.example.com") == []
        await a.until(lambda: not (b.dir / "cluster.json").exists())
        await a.until(lambda: "secret tunnel" not in (b.dir / "admin_state.json").read_text())
        await a.until(lambda: not any(f.exists() for f in (kept, b.dir / "cloudflare.json", b.dir / "admin_state.json.bak")))
        assert json.loads(saved)["key"] != json.loads((a.dir / "cluster.json").read_text())["key"]
        # 예전 설정을 되살려도 다시 들어올 수 없고, 가지고 있던 것을 지운다
        b.main.kill()
        await b.main.wait()
        (b.dir / "cluster.json").write_text(saved)
        await p.launch(b)
        await a.until(lambda: not (b.dir / "cluster.json").exists(), lambda: (b.dir / "server.out").read_text()[-1500:])
        assert [i["name"] for i in (await p.servers())["items"]] == ["tunnel 1"]
    pair(body)


def test_login_code_is_used_once_across_servers(pair):
    async def body(p):
        a, b = p.a, p.b
        tid, _ = await a.create()
        assert (await a.admin("/api/access/users", {"name": "kim", "password": "long-password"}))[0] == 200
        await a.route(tid, type="http", hostname="app.example.com", service=await a.app(),
                      access={"users": ["*"], "tokens": [], "bypass": [], "hours": 24})
        await a.until(lambda: p.state(b.id, synced=True))
        to = f"http://app.example.com:{a.port}/"
        async with b.http.post(b.url + "/access/login", headers={"Host": SHARED, **BROWSER}, json={
                "to": f"http://app.example.com:{b.port}/", "username": "kim", "password": "long-password"}) as r:
            location = (await r.json())["location"]
        assert to != location
        path = location[location.index("/.tunneler"):]
        cookies = []
        for node in (a, b, a):  # 로그인은 b에서, 돌아온 곳은 a
            async with node.visit("GET", path, host="app.example.com", allow_redirects=False) as r:
                cookies.append("tunneler_access" in r.cookies)
        assert cookies == [True, False, False]
    pair(body)


def test_user_records_are_kept_and_shared_name_must_be_plain(pair):
    async def body(p):
        a = p.a
        a.cf.add("tunnel-2.example.com", "A", "192.0.2.50")
        assert (await p.add(want=400))["reason"] == "dns_record_exists"
        assert p.dns("tunnel-2.example.com") == ["192.0.2.50"]
        a.cf.named(SHARED)[0]["proxied"] = True
        assert (await p.add(host="tunnel-3.example.com", want=400))["reason"] in ("shared_is_proxied",)
    pair(body, join=False)


def test_computers_cannot_take_a_live_server_out(tmp_path):
    """연결한 컴퓨터의 말은 서버끼리 아무도 연결하지 못할 때만 듣는다."""
    async def body():
        hooks, votes = Hooks(), {"b": (0, 99)}
        hooks.reports = lambda: votes
        cluster = Cluster(str(tmp_path / "cluster.json"), "1", SHARED, None, hooks, lambda *a: None, print)
        cluster.data = {"me": "a", "main": "a", "term": 1, "servers": {k: {"name": k, "host": k, "ips": []} for k in "abc"}}
        from cluster import Peer
        cluster.peers = {"b": Peer(), "c": Peer()}
        now = time.monotonic()
        cluster.peers["b"].seen = cluster.peers["c"].sees_at = now
        assert cluster.reachable("b")  # 모두 죽었다고 해도 내가 연결할 수 있으면 살아 있다
        cluster.peers["b"].seen = float("-inf")
        cluster.peers["c"].sees = {"b": True}
        assert cluster.reachable("b")  # 다른 서버가 연결할 수 있어도 살아 있다
        cluster.peers["c"].sees = {"b": False}
        assert not cluster.reachable("b")
        votes["b"] = (3, 1)
        assert cluster.reachable("b")  # 서버끼리의 회선만 끊겼다
    asyncio.run(body())


def test_client_keeps_its_secret_on_encrypted_connections(monkeypatch):
    sys.path.insert(0, str(ROOT / "client"))
    import client

    def config(url):
        c = client.Config.__new__(client.Config)
        c.ws_url, c.servers, c.stamp, c.sessions = url, {}, [0, 0], []
        c.news = type("News", (), {"set": lambda self: None})()
        return c
    good = [{"id": "a", "url": "wss://tunnel-1.example.com/_ws"}, {"id": "b", "url": "wss://tunnel-2.example.com/_ws"}]
    c = config("wss://tunnel.example.com/_ws")
    for bad in ("ws://tunnel-2.example.com/_ws", "http://tunnel-2.example.com/_ws"):
        c.learn({"servers": [good[0], {"id": "b", "url": bad}], "stamp": [9, 9]})
        assert c.servers == {} and c.stamp == [0, 0]
    c.learn({"servers": good, "stamp": [2, 5]})
    assert len(c.servers) == 2
    c.sessions = [type("S", (), {"registered": True, "server": "a"})()]
    c.learn({"servers": good[:1], "stamp": [1, 99]})  # 뺀 서버가 가진 옛 목록
    assert len(c.servers) == 2
    for junk in ({}, {"servers": "x", "stamp": [3, 0]}, {"servers": good, "stamp": None}):
        c.learn(junk)
    assert len(c.servers) == 2 and c.stamp == [2, 5]


def test_token_limited_to_other_addresses_is_explained(pair):
    """Cloudflare 토큰에 IP 제한이 있어 새 서버에서만 거절될 때"""
    async def body(p):
        a, b = p.a, p.b
        other = FakeCloudflare("example.com")  # 새 서버에서 보이는 Cloudflare
        other.deny = "GET POST PUT PATCH DELETE"
        runner = web.AppRunner(other.app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", a.port + 6).start()
        a.runners.append(runner)
        api = f"http://127.0.0.1:{a.port + 6}"
        made = await p.add()
        b.id = made["id"]
        # 추가할 IP를 알려 주고, 아무것도 남기지 않고 멈춘다
        code, text = await p.enter(b, made["code"], IPS[1], api)
        assert code != 0 and "token_refused 203.0.113.9" in text
        assert not (b.dir / "cluster.json").exists() and not (b.dir / "cloudflare.json").exists()
        # 고친 뒤에는 같은 명령을 다시 쓸 수 있다
        other.deny = ""
        assert (await p.enter(b, made["code"], IPS[1], api))[0] == 0
        other.deny = "GET POST PUT PATCH DELETE"
        await p.launch(b, api)
        p.nodes.append(b)

        async def problem():
            return next(i for i in (await p.servers())["items"] if i["id"] == b.id)["problem"]

        async def refused():
            return await problem() == {"code": "token_refused", "ips": ["203.0.113.9"]}
        await a.until(refused, lambda: (b.dir / "server.out").read_text()[-2000:])
        hosts = b.dir / "hostnames"
        before = hosts.read_text()
        other.deny = ""  # 토큰을 고치면 알아채고 인증서를 다시 받게 한다

        async def fixed():
            return await problem() == {}
        await a.until(fixed, timeout=12)
        assert "#retry" in hosts.read_text() and hosts.read_text() != before
    pair(body, join=False)


def test_server_that_cannot_be_reached_still_follows_the_rules(pair):
    """새 서버의 443이 막혔거나 인증서가 없을 때: 메인은 연결하지 못하지만 그 서버는 메인에 연결한다"""
    async def body(p):
        a, b = p.a, p.b
        made = await p.add()
        b.id = made["id"]
        assert (await p.enter(b, made["code"], IPS[1], url=f"http://127.0.0.1:{a.port + 7}"))[0] == 0
        await p.launch(b)
        p.nodes.append(b)

        async def told():
            item = next(i for i in (await p.servers())["items"] if i["id"] == b.id)
            return item["state"] == "down" and item["problem"] == {"code": "not_reachable", "ips": []}
        await a.until(told, lambda: (b.dir / "server.out").read_text()[-2000:])
        tunnel, _ = await a.create("later")
        await a.until(lambda: tunnel in (b.dir / "admin_state.json").read_text())
    pair(body, join=False)

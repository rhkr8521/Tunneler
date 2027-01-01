"""서버 여러 대에서 TURN 인증을 함께 쓰기: 등록, 폐기, 장애, 그리고 다른 서버가 보낸 내용의 확인."""
import asyncio
import sqlite3
import time

import pytest

from conftest import AUTH, ROOT
from test_servers import pair  # noqa: F401  (pair는 픽스처)
from test_turn import TURNSERVER, generate, key, my_ip, needs_coturn
from turn import TurnService
from turnclient import Relay, TurnFailed

FAKE = str(ROOT / "tests/fake_turnserver.py")


def ports(p, node):
    base = p.a.tcp[1] + (60 if node is p.a else 80)
    return {"TURN_ENABLED": "1", "TURN_PORT": str(base), "TURN_TLS_PORT": str(base + 1), "TURN_RELAY_RANGE": f"{base + 2}-{base + 18}"}


async def restart(p, node, **extra):
    if node.main.returncode is None:
        node.main.terminate()
        await node.main.wait()
    node.extra = {**node.extra, **extra}
    node.main = await node.server(**node.extra)


async def both_on(p, binary=FAKE, **b_extra):
    """두 서버에서 TURN을 켜고, 서로를 알 때까지 기다린다."""
    await asyncio.gather(*(restart(p, n, **ports(p, n), TURN_BINARY=binary, **(b_extra if n is p.b else {})) for n in (p.a, p.b)))
    assert (await p.serve(p.b))[0] == 200
    await p.a.until(lambda: seen(p), timeout=15)
    made = await key(p.a)
    await p.a.until(lambda: p.state(p.b.id, state="ok", synced=True), timeout=15)
    return made


async def seen(p):
    for node in (p.a, p.b):
        item = (await node.snapshot())["turn"]
        if not item["running"] or not all(o.get("host") for o in item["others"]):
            return False
    return True


def users(node):
    with sqlite3.connect(node.dir / "turn/users.db") as db:
        return {r[0] for r in db.execute("SELECT name FROM turnusers_lt")} & {r[0] for r in db.execute("SELECT name FROM tunneler_credentials")}


async def revoke(node, key_id, token, user):
    async with node.http.post(f"{node.url}/v1/turn/keys/{key_id}/credentials/{user}/revoke", headers={"Authorization": f"Bearer {token}"}) as r:
        return r.status


def test_credentials_work_on_both_servers_and_revoke_everywhere(pair):  # noqa: F811
    async def body(p):
        a, b = p.a, p.b
        key_id, token = await both_on(p, TURN_HOST="turn-b.example.com")  # 서버마다 realm이 달라도 된다
        issued = []
        for node in (a, b):
            status, data = await generate(node, key_id, token, {"ttl": 600, "customIdentifier": "u"})
            assert status == 201
            stun, turn = data["iceServers"]
            hosts = [u.split(":")[1] for u in turn["urls"]]
            assert sorted(set(hosts)) == ["tunnel-1.example.com", "turn-b.example.com"]
            assert hosts[0] == ("tunnel-1.example.com" if node is a else "turn-b.example.com") and len(stun["urls"]) == 2
            issued.append(turn["username"])
            for other in (a, b):
                assert turn["username"] in users(other)
            assert turn["credential"] not in (b.dir / "server.out").read_text() + (a.dir / "server.out").read_text()
        with sqlite3.connect(b.dir / "turn/users.db") as db:
            assert {r[0] for r in db.execute("SELECT realm FROM turnusers_lt")} == {"turn-b.example.com"}

        # 한꺼번에 많이 발급해도 모두 두 서버에 들어간다
        many = await asyncio.gather(*(generate(a, key_id, token, {"ttl": 600}) for _ in range(60)))
        assert all(len({u.split(":")[1] for u in d["iceServers"][1]["urls"]}) == 2 for _, d in many)
        assert users(a) == users(b) and len(users(a)) == 62

        async with a.http.get(f"{a.url}/api/turn/keys/{key_id}/credentials", auth=AUTH) as r:
            assert len((await r.json())["items"]) == 62  # 같은 인증은 한 번만 나온다
        # 발급하지 않은 서버에 폐기를 요청해도 두 서버에서 모두 사라진다
        assert await revoke(a, key_id, token, issued[1]) == 204
        assert issued[1] not in users(a) | users(b)
        assert (await a.admin(f"/api/turn/keys/{key_id}/credentials/{issued[0]}/revoke", {}))[0] == 200
        assert issued[0] not in users(a) | users(b)
        assert await revoke(a, key_id, token, issued[0]) == 404
        # 다른 키로는 폐기할 수 없다
        other_id, other = await key(a, "다른 앱")
        await a.until(lambda: p.state(b.id, synced=True))
        target = next(iter(users(a)))
        assert await revoke(a, other_id, other, target) == 404 and target in users(b)
        # 연결 시험은 두 서버의 주소를 모두 준다
        _, test = await a.admin("/api/turn/test", {})
        assert len(test["iceServers"][1]["urls"]) == 4 and test["missing"] == []
        # 키를 지우면 두 서버의 인증이 모두 사라진다
        assert (await a.admin(f"/api/turn/keys/{key_id}", None, "DELETE"))[0] == 200
        await a.until(lambda: target not in users(a) | users(b))
    pair(body)


def test_server_that_was_down_learns_of_revocations(pair):  # noqa: F811
    async def body(p):
        a, b = p.a, p.b
        key_id, token = await both_on(p)
        names = [(await generate(a, key_id, token, {"ttl": 600}))[1]["iceServers"][1]["username"] for _ in range(3)]
        b.main.kill()
        await b.main.wait()
        # 꺼진 서버의 주소는 주지 않고, 발급도 오래 걸리지 않는다
        for _ in range(2):
            began = time.monotonic()
            status, data = await generate(a, key_id, token, {"ttl": 600})
            assert status == 201 and time.monotonic() - began < 2.5
        assert {u.split(":")[1] for u in data["iceServers"][1]["urls"]} == {"tunnel-1.example.com"}
        assert await revoke(a, key_id, token, names[0]) == 204
        assert names[0] in users(b)
        await restart(p, a)  # 폐기한 서버가 그 사이 다시 시작해도 잊지 않는다
        await restart(p, b)
        await a.until(lambda: names[0] not in users(b), timeout=25)
        assert set(names[1:]) <= users(b)
    pair(body)


def test_servers_without_turn_or_visitors_are_left_out(pair):  # noqa: F811
    async def body(p):
        a, b = p.a, p.b
        key_id, token = await both_on(p)
        assert (await p.serve(b, False))[0] == 200
        _, data = await generate(a, key_id, token, {"ttl": 600})
        assert {u.split(":")[1] for u in data["iceServers"][1]["urls"]} == {"tunnel-1.example.com"}
        assert (await p.serve(b))[0] == 200
        await restart(p, a, TURN_ENABLED="")
        # TURN을 켜지 않은 서버로 들어온 요청은 켜 둔 서버가 답한다
        async def answered():
            status, data = await generate(a, key_id, token, {"ttl": 600})
            return status == 201 and {u.split(":")[1] for u in data["iceServers"][1]["urls"]} == {"tunnel-2.example.com"}
        await a.until(answered, timeout=15)
        turn = (await a.snapshot())["turn"]
        assert not turn["enabled"] and turn["others"][0]["host"] == "tunnel-2.example.com"
    pair(body)


def test_visitors_show_which_server_they_use(pair):  # noqa: F811
    async def body(p):
        a, b = p.a, p.b
        t = await a.tunnel(http=await a.app(), host="rb.example.com")

        async def linked():
            return any(len(r["servers"]) == 2 for r in (await a.managed(t.id))["replicas"])
        await a.until(linked, timeout=12)
        me = (await a.snapshot())["servers"]["me"]

        async def via(*want):
            now = (await a.managed(t.id))["visitors"]
            return [sorted(v["servers"]) for v in now] == [sorted(want)]
        async with b.http.ws_connect(f"{a.url}/admin_ws", auth=AUTH, headers={"Origin": a.url}, protocols=("tunneler",)):
            async with b.visit("GET", "/", host="rb.example.com") as r:
                assert r.status == 200
            await a.until(lambda: via(b.id), timeout=12)
            async with a.visit("GET", "/", host="rb.example.com") as r:
                assert r.status == 200
            await a.until(lambda: via(me, b.id), timeout=12)
    pair(body)


def test_only_members_can_register_and_rows_are_checked(pair, tmp_path):  # noqa: F811
    async def body(p):
        key_id, _ = await both_on(p)
        row = ["a" * 40, key_id, "", time.time(), time.time() + 60, "b" * 32]
        for headers in ({}, {"X-Tunneler-Server": p.b.id, "X-Tunneler-Sign": "0" * 64}):
            async with p.a.http.post(p.a.url + "/_cluster/turn", json={"add": [row]}, headers=headers) as r:
                assert r.status == 403
        assert not users(p.a)
    pair(body)


def test_adopt_rejects_bad_rows(tmp_path):
    async def body():
        turn = TurnService(str(tmp_path), "t.example.com", {"keys": {"k": {"name": "앱", "created_at": 0}}}, lambda *a: None, lambda: None)
        turn.enabled, turn.binary = True, "/bin/false"
        await turn.start()
        turn.running, now = True, time.time()
        good = ["a" * 40, "k", "u", now, now + 60, "b" * 32]
        bad = [["A" * 40, *good[1:]], [good[0] + "\n", *good[1:]], [good[0], "없는 키", *good[2:]], [*good[:2], "x\n", *good[3:]],
               [*good[:4], now - 1, good[5]], [*good[:4], now + 49 * 3600, good[5]], [*good[:4], float("nan"), good[5]], [*good[:5], "b" * 31]]
        for row in bad:
            assert turn.adopt([row]) == [], row
        gone = "c" * 40
        turn.bury([[gone, "k", now + 60]])  # 등록보다 폐기가 먼저 도착해도 되살아나지 않는다
        assert turn.adopt([good, [gone, *good[1:]], good]) == [good[0]] and turn.adopt([good]) == []
        assert turn.revoke("다른 키", good[0]) is None and turn.revoke("k", good[0])
        # 꺼져 있던 동안 지운 키의 인증은 다시 켤 때 지운다
        turn.adopt([["d" * 40, *good[1:]]])
        await turn.stop()
        turn.state["keys"].clear()
        turn.stopping = False
        await turn.start()
        assert turn.credentials("k") == []
        await turn.stop()
    asyncio.run(body())


@needs_coturn
def test_relay_moves_to_the_other_server(pair):  # noqa: F811
    async def body(p):
        a, b = p.a, p.b
        key_id, token = await both_on(p, TURNSERVER)
        _, data = await generate(a, key_id, token, {"ttl": 600})
        turn = data["iceServers"][1]
        login, here, there = (turn["username"], turn["credential"]), *(int(ports(p, n)["TURN_PORT"]) for n in (a, b))
        relay = await Relay(*login).open(my_ip(), here)
        other = await Relay(*login).open(my_ip(), there)
        # 서로 다른 서버로 중계하는 두 사람도 통한다
        await asyncio.gather(relay.permit(other.address[0]), other.permit(relay.address[0]))
        relay.send(other.address, b"hello")
        assert await asyncio.wait_for(other.inbox.get(), 3) == (relay.address, b"hello")

        async def counted():
            now = (await a.snapshot())["turn"]
            return now["sessions"] == 2 and now["keys"][0]["sessions"] == 2
        await a.until(counted, timeout=10)
        a.main.kill()
        await a.main.wait()
        again = await Relay(*login).open(my_ip(), there)  # 미리 받아 둔 인증으로 남은 서버에서 다시 연결한다
        await asyncio.gather(again.permit(other.address[0]), other.permit(again.address[0]))
        again.send(other.address, b"back")
        assert await asyncio.wait_for(other.inbox.get(), 3) == (again.address, b"back")
        await restart(p, a)
        await a.until(lambda: seen(p), timeout=15)
        assert await revoke(a, key_id, token, login[0]) == 204
        await asyncio.sleep(1.5)
        for call in (again.refresh(), Relay(*login).open(my_ip(), there)):
            with pytest.raises(TurnFailed):
                await call
    pair(body)

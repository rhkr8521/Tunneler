"""TURN: 인증 발급 API와, coturn이 설치되어 있으면 실제 중계까지 확인한다."""
import asyncio
import shutil
import socket
import ssl
import subprocess

import pytest

from conftest import AUTH
from turnclient import Relay, TurnFailed

TURNSERVER = shutil.which("turnserver", path="/usr/bin:/usr/local/bin")
needs_coturn = pytest.mark.skipif(not TURNSERVER, reason="coturn이 없습니다")


def my_ip():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("192.0.2.1", 9))
        return s.getsockname()[0]


async def start(env, **extra):
    base = env.tcp[1] + 60
    await env.server(TURN_ENABLED="1", TURN_HOST=my_ip(), TURN_PORT=str(base), TURN_TLS_PORT=str(base + 1),
                     TURN_RELAY_RANGE=f"{base + 2}-{base + 50}", **extra)

    async def up():
        return (await env.snapshot())["turn"]["running"]
    await env.until(up, timeout=10)
    return base


async def key(env, name="앱"):
    status, data = await env.admin("/api/turn/keys", {"name": name})
    assert status == 200, data
    return data["id"], data["token"]


async def generate(env, key_id, token, body, path="generate-ice-servers"):
    async with env.http.post(f"{env.url}/v1/turn/keys/{key_id}/credentials/{path}", json=body,
                             headers={"Authorization": f"Bearer {token}"}) as r:
        return r.status, (await r.json() if r.status != 204 else None)


async def pair(port, user, password, tcp=False, ssl=None):
    """두 사용자가 서로의 중계 주소로 연결한다."""
    a, b = await asyncio.gather(*(Relay(user, password).open(my_ip(), port, tcp, ssl) for _ in range(2)))
    await asyncio.gather(a.permit(b.address[0]), b.permit(a.address[0]))
    return a, b


async def exchange(a, b, count=20, size=500):
    for i in range(count):
        a.send(b.address, bytes([i]) * size)
        assert await asyncio.wait_for(b.inbox.get(), 3) == (a.address, bytes([i]) * size)


def test_disabled_and_missing_coturn_are_reported(run):
    async def body(env):
        await env.server(TURN_ENABLED="1", TURN_BINARY="/nonexistent/turnserver")
        turn = (await env.snapshot())["turn"]
        assert turn["enabled"] and not turn["running"]
        key_id, token = await key(env)
        status, data = await generate(env, key_id, token, {"ttl": 60})
        assert (status, data["error"]) == (503, "turn_not_running")
        # 키의 토큰은 저장하지 않고 해시만 남긴다
        assert token not in (env.dir / "admin_state.json").read_text()
        status, _ = await generate(env, key_id, "0" * 64, {"ttl": 60})
        assert status == 401
        status, _ = await generate(env, "nope", token, {"ttl": 60})
        assert status == 401
    run(body)


def test_port_held_by_another_program_is_reported(run):
    async def body(env):
        """다른 TURN 서버가 포트를 쓰고 있으면 실행 중이라고 하지 않고 어떤 포트인지 알린다."""
        port = env.tcp[1] + 60
        with socket.socket() as other:
            other.bind((my_ip(), port))
            other.listen()
            await env.server(TURN_ENABLED="1", TURN_BINARY="/bin/true", TURN_HOST=my_ip(), TURN_PORT=str(port))

            async def told():
                return (await env.snapshot())["turn"]["conflict"]
            await env.until(told, timeout=10)
            turn = (await env.snapshot())["turn"]
            assert (turn["running"], turn["error"], turn["conflict"]) == (False, "port_in_use", f"TCP {port}")
    run(body)


@needs_coturn
def test_issue_relay_and_revoke(run):
    async def body(env):
        port = await start(env)
        key_id, token = await key(env)
        status, data = await generate(env, key_id, token, {"ttl": 3600, "customIdentifier": "user-7"})
        assert status == 201
        stun, turn = data["iceServers"]
        assert stun["urls"] == [f"stun:{my_ip()}:{port}"] and turn["urls"][1].endswith("?transport=tcp")
        status, old = await generate(env, key_id, token, {"ttl": 60}, "generate")
        assert status == 201 and old["iceServers"]["credential"]
        for bad in ({"ttl": 0}, {"ttl": 172801}, {}, {"ttl": "60"}, {"ttl": 60, "customIdentifier": "x" * 65}):
            assert (await generate(env, key_id, token, bad))[0] == 400, bad

        user, password = turn["username"], turn["credential"]
        a, b = await pair(port, user, password)
        await exchange(a, b)
        c, d = await pair(port, user, password, tcp=True)
        await exchange(c, d)
        with pytest.raises(TurnFailed, match="401"):
            await Relay(user, "wrong").open(my_ip(), port)

        async def active():
            turn = (await env.snapshot())["turn"]
            return turn["sessions"] == 4 and turn["keys"][0]["sessions"] == 4
        await env.until(active)
        async with env.http.post(f"{env.url}/v1/turn/keys/{key_id}/credentials/{user}/revoke",
                                 headers={"Authorization": f"Bearer {token}"}) as r:
            assert r.status == 204

        # 열려 있는 중계도 폐기하는 즉시 끊기고, 같은 인증으로 다시 열 수 없다
        async def idle():
            return (await env.snapshot())["turn"]["sessions"] == 0
        await env.until(idle)
        with pytest.raises(TurnFailed):
            await a.refresh()
        with pytest.raises(TurnFailed, match="401"):
            await Relay(user, password).open(my_ip(), port)

        async def counted():
            async with env.http.get(f"{env.url}/api/stats/usage/all?sub=turn:{key_id}", auth=AUTH) as r:
                return (await r.json())["current"]["daily"] > 4 * 20 * 500
        await env.until(counted)
        async with env.http.get(f"{env.url}/api/turn/keys/{key_id}/credentials", auth=AUTH) as r:
            assert [c["custom_id"] for c in (await r.json())["items"]] == [""]
        # 키를 지우면 그 키의 인증도 모두 사라진다
        assert (await env.admin(f"/api/turn/keys/{key_id}", None, "DELETE"))[0] == 200
        assert (await generate(env, key_id, token, {"ttl": 60}))[0] == 401
    run(body)


@needs_coturn
def test_expiry_and_internal_addresses(run):
    async def body(env):
        port = await start(env)
        key_id, token = await key(env)
        _, data = await generate(env, key_id, token, {"ttl": 3600})
        turn = data["iceServers"][1]
        relay = await Relay(turn["username"], turn["credential"]).open(my_ip(), port)
        for peer in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "192.168.77.1", "172.31.0.1", "224.0.0.1"):
            with pytest.raises(TurnFailed, match="403"):
                await relay.permit(peer)
        await relay.permit("8.8.8.8")
        _, data = await generate(env, key_id, token, {"ttl": 1})

        async def gone():
            async with env.http.get(f"{env.url}/api/turn/keys/{key_id}/credentials", auth=AUTH) as r:
                return len((await r.json())["items"]) == 1
        await env.until(gone, timeout=12)
        config = (env.dir / "turn" / "turnserver.conf")
        assert config.stat().st_mode & 0o777 == 0o600
        status, _ = await env.admin("/api/turn/limits", {"user_quota": 1, "max_mbps": 8})
        assert status == 200
        await env.until(lambda: "user-quota=1\nmax-bps=1000000" in config.read_text())

        async def up():
            return (await env.snapshot())["turn"]["running"]
        await env.until(up, timeout=10)
        await Relay(turn["username"], turn["credential"]).open(my_ip(), port)
        with pytest.raises(TurnFailed, match="486"):
            await Relay(turn["username"], turn["credential"]).open(my_ip(), port)
    run(body)


@needs_coturn
def test_turn_over_tls_follows_a_renewed_certificate(run):
    async def body(env):
        cert, secret = env.dir / "c.pem", env.dir / "k.pem"

        def renew(name):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                            "-keyout", secret, "-out", cert, "-days", "2", "-subj", f"/CN={name}"], check=True, capture_output=True)
        renew("first")
        port = await start(env, TURN_TLS_CERT=str(cert), TURN_TLS_KEY=str(secret))
        key_id, token = await key(env)
        _, data = await generate(env, key_id, token, {"ttl": 600})
        turn = data["iceServers"][1]
        assert turn["urls"][-1] == f"turns:{my_ip()}:{port + 1}?transport=tcp"
        trust = ssl.create_default_context()
        trust.check_hostname, trust.verify_mode = False, ssl.CERT_NONE
        a, b = await pair(port + 1, turn["username"], turn["credential"], tcp=True, ssl=trust)
        await exchange(a, b)
        before = await asyncio.to_thread(ssl.get_server_certificate, (my_ip(), port + 1))
        renew("second")

        async def renewed():
            return await asyncio.to_thread(ssl.get_server_certificate, (my_ip(), port + 1)) != before
        await env.until(renewed, timeout=12)
        await exchange(a, b)  # 열려 있던 중계는 그대로다
    run(body)

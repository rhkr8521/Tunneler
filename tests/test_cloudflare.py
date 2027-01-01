"""Cloudflare 연동: 경로를 등록하면 DNS 레코드가 생기고, 사용자의 레코드는 건드리지 않는다."""
import asyncio
import json
import os

import pytest
from aiohttp import web

from cloudflare import cert_group, zone_of
from conftest import ROOT
from fakecf import TOKEN, FakeCloudflare


async def setup(env, *zones, connect=True):
    env.cf = FakeCloudflare(*(zones or ("mydomain.net",)))
    runner = web.AppRunner(env.cf.app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", env.port + 5).start()
    env.runners.append(runner)
    env.extra = {"CLOUDFLARE_API": f"http://127.0.0.1:{env.port + 5}"}
    env.main = await env.server(**env.extra)
    if connect:
        assert await env.admin("/api/cloudflare/connect", {"token": TOKEN}) == (200, {"ok": True})


async def dns(env, host, state):
    async def check():
        return (await env.snapshot())["cloudflare"]["dns"].get(host, {}).get("state") == state
    await env.until(check, lambda: env.cf.calls)


def web_route(host, service="localhost:80"):
    return {"type": "http", "hostname": host, "service": service}


def hostnames(env):
    return [line for line in (env.dir / "hostnames").read_text().splitlines() if not line.startswith("#")]


def test_route_creates_and_removes_its_record(run):
    async def body(env):
        await setup(env, "mydomain.net", "other.org", "third.io")
        assert (await env.snapshot())["cloudflare"]["zones"] == ["mydomain.net", "other.org", "third.io"]
        tid, token = await env.create()
        route = await env.route(tid, **web_route("rb.mydomain.net", await env.app()))
        await dns(env, "rb.mydomain.net", "ok")
        assert env.cf.of("rb.mydomain.net") == [("CNAME", "example.com", False)]
        assert hostnames(env) == ["rb.mydomain.net mydomain.net"]
        await env.connect(token)
        async with env.visit("GET", "/hi", host="rb.mydomain.net") as r:
            assert await r.text() == "APP /hi"
        # 서버를 다시 켜도 같은 레코드를 쓴다
        env.main.terminate()
        await env.main.wait()
        await env.server(**env.extra)
        await dns(env, "rb.mydomain.net", "ok")
        assert len(env.cf.records) == 1
        assert (await env.admin(f"/api/managed/{tid}/routes/{route['id']}", None, "DELETE"))[0] == 200
        await env.until(lambda: not env.cf.records, lambda: env.cf.calls)
        await env.route(tid, **web_route("outside.example.net"))  # 연결하지 않은 도메인
        await asyncio.sleep(0.3)
        assert not env.cf.records and "outside.example.net" in hostnames(env)
    run(body)


def test_records_made_by_the_user_are_never_touched(run):
    async def body(env):
        await setup(env)
        env.cf.add("blog.mydomain.net", "A", "198.51.100.7")
        env.cf.add("mail.mydomain.net", "CNAME", "example.com", comment="직접 만듦")
        tid, _ = await env.create()
        blog = await env.route(tid, **web_route("blog.mydomain.net"))
        mail = await env.route(tid, **web_route("mail.mydomain.net"))
        await dns(env, "blog.mydomain.net", "conflict")
        await dns(env, "mail.mydomain.net", "ok")
        assert (await env.snapshot())["cloudflare"]["dns"]["blog.mydomain.net"]["detail"] == "A 198.51.100.7"
        for route in (blog, mail):
            await env.admin(f"/api/managed/{tid}/routes/{route['id']}", None, "DELETE")
        await asyncio.sleep(0.5)
        assert sorted(r["name"] for r in env.cf.records.values()) == ["blog.mydomain.net", "mail.mydomain.net"]

        # 사용자가 확인하면 바꾼다. 등록하지 않은 주소는 바꿀 수 없다
        assert (await env.admin("/api/cloudflare/replace", {"hostname": "blog.mydomain.net"}))[0] == 400
        await env.route(tid, **web_route("blog.mydomain.net"))
        await dns(env, "blog.mydomain.net", "conflict")
        env.cf.deny = "DELETE"  # 권한이 모자라면 원래 레코드가 그대로 남는다
        assert (await env.admin("/api/cloudflare/replace", {"hostname": "blog.mydomain.net"}))[1]["reason"] == "cf_forbidden"
        assert env.cf.of("blog.mydomain.net") == [("A", "198.51.100.7", False)]
        env.cf.deny = ""
        assert (await env.admin("/api/cloudflare/replace", {"hostname": "blog.mydomain.net"}))[0] == 200
        assert env.cf.of("blog.mydomain.net") == [("CNAME", "example.com", False)]
        # 만든 뒤에 사용자가 Cloudflare에서 고치면 다시 사용자의 것이 된다
        env.cf.named("blog.mydomain.net")[0]["content"] = "elsewhere.test"
        await env.admin("/api/cloudflare/retry", {})
        await dns(env, "blog.mydomain.net", "conflict")
        assert env.cf.of("blog.mydomain.net") == [("CNAME", "elsewhere.test", False)]
    run(body)


def test_proxy_switch_and_disconnect(run):
    async def body(env):
        await setup(env)
        tid, _ = await env.create()
        for host in ("app.mydomain.net", "a.b.mydomain.net", "*.dev.mydomain.net"):
            await env.route(tid, **web_route(host))
        await dns(env, "a.b.mydomain.net", "ok")
        assert hostnames(env) == ["*.dev.mydomain.net dev.mydomain.net", "a.b.mydomain.net b.mydomain.net", "app.mydomain.net mydomain.net"]
        assert (await env.admin("/api/cloudflare/proxied", {"on": True}))[0] == 200
        await env.until(lambda: env.cf.of("app.mydomain.net") == [("CNAME", "example.com", True)], lambda: env.cf.calls)
        await asyncio.sleep(0.3)
        # Cloudflare 인증서가 덮지 못하는 깊은 이름은 프록시를 쓰지 않는다
        assert not env.cf.of("a.b.mydomain.net")[0][2] and not env.cf.of("*.dev.mydomain.net")[0][2]
        assert (await env.admin("/api/cloudflare/disconnect", {}))[0] == 200
        assert len(env.cf.records) == 3 and not (env.dir / "cloudflare.json").exists()
        assert hostnames(env) == ["*.dev.mydomain.net", "a.b.mydomain.net", "app.mydomain.net"]
    run(body)


def test_token_is_checked_kept_private_and_needs_admin(run):
    async def body(env):
        await setup(env, connect=False)
        for token, reason in (("short", "cf_bad_token"), ("x" * 40, "cf_bad_token"), ("a/../../b" * 5, "cf_bad_token")):
            assert (await env.admin("/api/cloudflare/connect", {"token": token}))[1]["reason"] == reason
        async with env.http.post(env.url + "/api/cloudflare/connect", json={"token": TOKEN}) as r:
            assert r.status == 401
        assert (await env.admin("/api/cloudflare/connect", {"token": TOKEN}))[0] == 200
        assert TOKEN not in json.dumps(await env.snapshot())
        assert (env.dir / "cloudflare.json").stat().st_mode & 0o077 == 0
        tid, _ = await env.create()
        assert TOKEN not in (env.dir / "admin_state.json").read_text()
        env.cf.deny = "POST"
        await env.route(tid, **web_route("x.mydomain.net"))  # DNS를 못 바꿔도 경로는 저장된다
        await dns(env, "x.mydomain.net", "failed")
        env.cf.deny = ""
        await env.admin("/api/cloudflare/retry", {})
        await dns(env, "x.mydomain.net", "ok")
        assert "#retry " in (env.dir / "hostnames").read_text()  # 인증서 발급도 바로 다시 시도한다
    run(body)


def test_certbot_hook_adds_and_removes_only_its_record(run):
    async def body(env):
        await setup(env)
        env.cf.add("_acme-challenge.mydomain.net", "TXT", "someone-else")

        async def hook(action, value):
            import sys
            proc = await asyncio.create_subprocess_exec(
                sys.executable, "-B", str(ROOT / "server/cloudflare.py"), action, str(env.dir / "cloudflare.json"),
                env={**os.environ, **env.extra, "CLOUDFLARE_TXT_WAIT": "0.1", "CERTBOT_DOMAIN": "mydomain.net", "CERTBOT_VALIDATION": value})
            assert await proc.wait() == 0
        await hook("dns-auth", "one")
        await hook("dns-auth", "two")
        contents = lambda: [r["content"] for r in env.cf.named("_acme-challenge.mydomain.net")]  # noqa: E731
        assert contents() == ["someone-else", "one", "two"]
        await hook("dns-cleanup", "one")
        await hook("dns-cleanup", "two")
        assert contents() == ["someone-else"]
    run(body)


@pytest.mark.parametrize("host,zone,group", [
    ("rb.a.net", "a.net", "a.net"), ("a.net", "a.net", "a.net"), ("x.y.a.net", "a.net", "y.a.net"), ("*.a.net", "a.net", "a.net"),
    ("*.y.a.net", "a.net", "y.a.net"), ("z.sub.a.net", "sub.a.net", "sub.a.net"), ("nota.net", None, None)])
def test_zone_and_certificate_names(host, zone, group):
    found = zone_of(host, [{"name": "a.net"}, {"name": "sub.a.net"}])
    assert (found and found["name"]) == zone
    assert zone is None or cert_group(host, zone) == group


def test_missed_certificate_job_is_told_again(run):
    async def body(env):
        status = env.dir / "https.json"
        await env.server(HOSTS_STATUS_FILE=str(status))
        tid, _ = await env.create()
        await env.route(tid, **web_route("one.example.net"))
        first = (env.dir / "hostnames").stat().st_mtime_ns
        await asyncio.sleep(8)
        assert (env.dir / "hostnames").stat().st_mtime_ns == first
        await env.until(lambda: (env.dir / "hostnames").stat().st_mtime_ns != first, timeout=12)
        status.write_text('{"one.example.net": "ok"}')
        again = (env.dir / "hostnames").stat().st_mtime_ns
        await asyncio.sleep(17)
        assert (env.dir / "hostnames").stat().st_mtime_ns == again
    run(body)

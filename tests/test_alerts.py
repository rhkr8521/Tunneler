"""이상 감지: 한 번만 알리고 해결되면 알리기, 평소와 비교, 슬랙·디스코드·이메일로 보내기, 비밀 값 지키기."""
import asyncio
import contextlib
import email
import email.policy
import json
import socket
import ssl
import subprocess
import threading
import time

import pytest
from aiohttp import web

import alerts
from alerts import AlertError, Alerts, Note, Text, describe, discord_body, mail, read_channel, slack_body, usual_of
from conftest import AUTH, BROWSER
from test_servers import pair  # noqa: F401

SLACK = "https://hooks.slack.com/services/T000/B000/secretsecret"
DISCORD = "https://discord.com/api/webhooks/123456789012/secret_secret_secret_secret"
MAIL = {"kind": "email", "name": "메일", "to": "me@example.com, you@example.com", "host": "127.0.0.1", "user": "me@example.com", "password": "mail-secret"}


class Receiver:
    """슬랙과 디스코드 흉내"""

    def __init__(self):
        self.got, self.status = [], 200

    async def start(self, env, port):
        async def take(request):
            if self.status == 200:
                self.got.append((request.path, await request.json()))
            return web.Response(status=self.status, text="ok")
        app = web.Application()
        app.router.add_post("/{path:.*}", take)
        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", port).start()
        env.runners.append(runner)
        return {"ALERT_WEBHOOK_BASE": f"http://127.0.0.1:{port}", "ALERT_MINUTE": "0.5"}

    @property
    def titles(self):
        return [a["title"] for path, body in self.got for a in body.get("attachments") or body.get("embeds")]


class MailServer(threading.Thread):
    """STARTTLS와 로그인을 받는 작은 메일 서버"""

    def __init__(self, port, context=None):
        super().__init__(daemon=True)
        self.context, self.mails, self.logins, self.lines = context, [], [], []
        self.socket = socket.create_server(("127.0.0.1", port))
        self.start()

    def run(self):
        with contextlib.suppress(OSError):
            while True:
                conn = self.socket.accept()[0]
                with contextlib.suppress(OSError, ssl.SSLError):
                    self.talk(conn)
                conn.close()

    def talk(self, conn):
        conn.settimeout(5)
        conn.sendall(b"220 test\r\n")
        secure, f = False, conn.makefile("rb")
        while line := f.readline().decode().strip():
            self.lines.append((secure, line))
            word = line.split()[0].upper()
            if word == "EHLO":
                extra = "250-STARTTLS\r\n" if self.context and not secure else ""
                conn.sendall(f"250-test\r\n{extra}250 AUTH PLAIN\r\n".encode())
            elif word == "STARTTLS":
                conn.sendall(b"220 go\r\n")
                conn, secure = self.context.wrap_socket(conn, server_side=True), True
                f = conn.makefile("rb")
            elif word == "AUTH":
                self.logins.append(secure)
                conn.sendall(b"235 ok\r\n")
            elif word == "DATA":
                conn.sendall(b"354 go\r\n")
                data = b""
                while (part := f.readline()) != b".\r\n":
                    data += part
                self.mails.append(email.message_from_bytes(data, policy=email.policy.default))
                conn.sendall(b"250 ok\r\n")
            elif word == "QUIT":
                return conn.sendall(b"221 bye\r\n")
            else:
                conn.sendall(b"250 ok\r\n")


def certificate(path, name):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=test",
                    "-addext", f"subjectAltName=IP:{name}", "-keyout", str(path / "key.pem"), "-out", str(path / "cert.pem")], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path / "cert.pem", path / "key.pem")
    return context


class FakeSender:
    def __init__(self, **levels):
        self.all, self.notes, self.status = {k: {"level": v} for k, v in (levels or {"a": "info"}).items()}, [], {}

    def channels(self):
        return self.all

    def put(self, note):
        for key, channel in self.all.items():
            if alerts.LEVELS[channel["level"]] <= alerts.LEVELS[note.level]:
                self.add(key, note)

    def add(self, key, note):
        self.notes.append((key, note.level, note.text("ko").title))


def engine(leads=lambda: True, **levels):
    saved, told = [], []
    made = Alerts({}, FakeSender(**levels), saved.append, leads, told.append, lambda: None)
    made.saved, made.told_others, made.started = saved, told, 0
    return made


DOWN = {("tunnel_down", "t1"): {"name": "집", "tunnel": "t1", "routes": 2, "computer": "nas"}}
never = lambda *_: False  # noqa: E731


def test_problem_is_told_once_and_again_when_resolved():
    a = engine(all="info", serious="bad")
    for now in range(1000, 1119, 5):
        a.look(DOWN, never, never, now)
    assert a.sender.notes == []  # 2분이 되기 전
    for now in range(1120, 1400, 5):
        a.look(DOWN, never, never, now)
    assert a.sender.notes == [("all", "bad", "집 터널이 끊겼습니다"), ("serious", "bad", "집 터널이 끊겼습니다")]
    a.look({}, never, never, 1400)  # 잠깐 붙었다 다시 끊겼다
    a.look(DOWN, never, never, 1410)
    a.look({}, never, never, 1420)
    a.look({}, never, never, 1445)
    assert len(a.sender.notes) == 2 and a.open
    a.look({}, never, never, 1450)
    assert a.sender.notes[2:] == [("all", "ok", "집 터널이 다시 연결됐습니다"), ("serious", "ok", "집 터널이 다시 연결됐습니다")]
    assert not a.open and a.shown(a.saved[-1])["took"]["ko"] == "7분"  # 1000에 끊겨 1450에 해결


def test_deleted_or_switched_off_problems_end_silently():
    a = engine()
    a.look(DOWN, never, never, 1000)
    a.look(DOWN, never, never, 1200)
    assert len(a.sender.notes) == 1
    a.look({}, lambda *_: True, never, 1210)
    assert len(a.sender.notes) == 1 and not a.open
    a.set_rules({"tunnel_down": {"on": False}})
    a.look(DOWN, never, never, 2000)
    a.look(DOWN, never, never, 3000)
    assert len(a.sender.notes) == 1
    a.set_rules({"tunnel_down": {"on": True, "value": 5}})
    assert a.rule("tunnel_down") == (True, 5) and a.rule("disk") == (True, 90)
    for bad in (0, 99999, "x", None):
        with pytest.raises(AlertError):
            a.set_rules({"tunnel_down": {"value": bad}})


def test_only_the_leading_server_sends_and_another_takes_over():
    leads = [False]
    b = engine(lambda: leads[0])
    b.look(DOWN, never, never, 1000)
    b.look(DOWN, never, never, 1500)
    assert not b.sender.notes
    main = engine()
    main.look(DOWN, never, never, 1000)
    main.look(DOWN, never, never, 1120)
    b.hear(main.told_others[0])  # 메인이 이미 알렸다
    leads[0] = True
    b.look(DOWN, never, never, 1510)
    assert not b.sender.notes and b.open
    b.look({}, never, never, 1520)
    b.look({}, never, never, 1560)
    assert [n[1] for n in b.sender.notes] == ["ok"]
    for junk in (None, [], {"kind": "nope"}, {"kind": "disk", "data": 3}):
        b.hear(junk)


def test_ten_minute_window_follows_restarts():
    a = engine()
    a.measure({("s", "t"): (100, 0, 0, 5)}, 600)  # 처음 본 값은 기준일 뿐이다
    a.measure({("s", "t"): (150, 0, 0, 5)}, 610)
    a.measure({("s", "t"): (30, 0, 0, 0)}, 700)  # 그 서버가 다시 시작했다
    assert a.recent(700)["t"] == [80, 0, 0, 0]
    assert a.recent(600 + 600)["t"] == [30, 0, 0, 0] and a.recent(3000) == {}


def test_usual_level_needs_days_and_forgives_busy_ones():
    assert usual_of([600, 600]) is None  # 사흘 치가 모이기 전
    assert usual_of([600, 600, 0, 0]) == 100
    assert usual_of([0, 0, 0]) == 0
    assert alerts.unusual(1000, None, 5, 200) is False
    assert alerts.unusual(199, 0, 5, 200) is False  # 접속이 아주 적은 터널
    assert alerts.unusual(500, 100, 5, 200) is False and alerts.unusual(501, 100, 5, 200) is True


def test_every_alert_reads_well_in_both_languages():
    facts = {"name": "집", "tunnel": "t", "label": "집", "since": 1000.0, "seconds": 5400, "routes": 1, "computer": "nas", "service": "http://localhost:80",
             "reason": "connection_refused", "host": "h", "days": 3, "ip": "203.0.113.1", "country": "JP", "device": "Chrome", "count": 1840, "usual": 210,
             "total": 5000, "period": "daily", "used": 80 * 10 ** 9, "limit": 10 ** 11, "percent": 80, "free": 10 ** 9, "current": "1.0.0"}
    for kind, rule in alerts.RULES.items():
        for lang in ("ko", "en"):
            t = describe(kind, facts, lang)
            assert t.title and t.page.startswith("#/") and "None" not in str(t)
            if lang == "en":
                assert not any("가" <= c <= "힣" for c in str(t).replace("집", "")), t
            if not rule.event:
                assert alerts.describe_end(kind, facts, 480, lang).title
    assert describe("login_new", facts, "ko").facts[1] == ("국가", "일본")
    assert "1시간 30분" in describe("restarted", facts, "ko").title


def test_names_from_outside_cannot_break_the_message():
    evil = "<!channel> <https://evil.example|x> @everyone [a](https://evil.example)\r\nBcc: victim@example.com <script>"
    note = Note("bad", lambda lang: Text(evil, evil, ((evil, evil),), "#/", "보기"))
    sent = json.dumps(slack_body([note], "ko", "https://t.example.com/dashboard"), ensure_ascii=False)
    assert "<!channel>" not in sent and "<https://evil" not in sent and "<https://t.example.com/dashboard#/|보기>" in sent
    body = discord_body([note], "ko", "")
    assert body["allowed_mentions"] == {"parse": []} and "[a](" not in json.dumps(body)
    message = mail([note, note], "ko", "", {"sender": "a@example.com", "to": ["b@example.com"]}, "example.com")
    assert message["Bcc"] is None and message["Subject"].endswith("외 1건")
    page = message.get_body(("html",)).get_content()
    assert "<script>" not in page and "&lt;script&gt;" in page


def test_long_alerts_fit_into_one_discord_message():
    notes = [Note("bad", lambda lang: Text("가" * 200, "*" * 400, (("이름", "b" * 200),)))] * 10
    some = alerts.fitting({"kind": "discord", "lang": "ko"}, notes)
    assert 1 <= len(some) < 10
    assert sum(len(e["title"]) + len(e["description"]) + sum(len(f["name"] + f["value"]) for f in e["fields"]) for e in discord_body(some, "ko", "")["embeds"]) <= 6000
    assert len(alerts.fitting({"kind": "discord", "lang": "ko"}, [Note("bad", lambda lang: describe("test", {}, lang))] * 10)) == 10
    assert len(alerts.fitting({"kind": "slack", "lang": "ko"}, notes)) == 10


def test_only_real_webhooks_and_mail_settings_are_taken():
    base = {"name": "x", "level": "bad", "lang": "ko"}
    good = {"slack": SLACK, "discord": DISCORD}
    for kind, url in good.items():
        assert read_channel({**base, "kind": kind, "url": url}, None)["url"] == url
    for kind, url in [("slack", DISCORD), ("discord", SLACK), ("slack", "http://hooks.slack.com/services/T/B/secretsecret"),
                      ("slack", "https://hooks.slack.com.evil.example/services/T000/B000/secret"), ("slack", "https://hooks.slack.com@127.0.0.1/services/aaaaaaaaa"),
                      ("discord", "https://discord.com/api/webhooks/../../users/@me"), ("slack", SLACK + "\nX"), ("slack", "http://127.0.0.1/"), ("slack", "")]:
        with pytest.raises(AlertError) as e:
            read_channel({**base, "kind": kind, "url": url}, None)
        assert e.value.code == "bad_webhook_" + kind
    saved = read_channel({**base, **MAIL}, None)
    assert saved["port"] == 587 and saved["sender"] == "me@example.com" and saved["to"] == ["me@example.com", "you@example.com"]
    nas = read_channel({**base, **MAIL, "host": "192.168.0.10", "user": "admin", "sender": "nas@example.com"}, None)  # 집 안의 시놀로지
    assert nas["host"] == "192.168.0.10" and nas["user"] == "admin" and nas["sender"] == "nas@example.com"
    blank = {**base, **MAIL, "password": ""}
    assert read_channel(blank, saved)["password"] == "mail-secret"
    for change, code in [({"host": "evil.example"}, "password_again"), ({"port": 25}, "password_again"), ({"user": "other@example.com"}, "password_again"),
                         ({"to": "a@example.com\nBcc: b"}, "bad_recipients"), ({"to": ""}, "bad_recipients"), ({"to": ",".join(["a@example.com"] * 11)}, "bad_recipients"),
                         ({"host": "a b"}, "bad_smtp_host"), ({"port": 0.1}, "bad_smtp_host"), ({"port": 70000}, "bad_smtp_host"),
                         ({"user": "admin", "password": "x"}, "bad_sender"), ({"name": " "}, "bad_channel_name")]:
        with pytest.raises(AlertError) as e:
            read_channel({**blank, **change}, saved)
        assert e.value.code == code, change


def test_tunnel_and_service_problems_reach_slack_and_discord(run):
    async def body(env):
        receiver = Receiver()
        extra = await receiver.start(env, env.port + 7)
        await env.server(**extra)
        for kind, url, level in (("slack", SLACK, "info"), ("discord", DISCORD, "bad")):
            status, made = await env.admin("/api/notify/channels", {"kind": kind, "url": url, "name": kind, "level": level, "lang": "ko"})
            assert status == 200, made
            assert await env.admin("/api/notify/test", {"id": made["id"]}) == (200, {"ok": True})
        assert [path for path, _ in receiver.got] == [SLACK[len("https://hooks.slack.com"):], DISCORD[len("https://discord.com"):]]
        snap = json.dumps((await env.snapshot())["notify"])
        assert "secret" not in snap.replace("…cret", "") and "…cret" in json.loads(snap)["channels"][0]["hint"]
        receiver.got.clear()

        address = await env.app()
        t = await env.tunnel(http=address)
        async with env.visit("GET", "/") as r:
            assert r.status == 200
        await env.runners.pop().cleanup()  # 앱이 꺼졌다

        async def told():
            async with env.visit("GET", "/") as r:
                assert r.status == 502
            return any("서비스가 응답하지 않습니다" in x for x in receiver.titles)
        await env.until(told)
        await asyncio.sleep(1)
        assert receiver.titles.count("[심각] mybox.example.com의 서비스가 응답하지 않습니다") == 1  # 슬랙
        assert sum("mybox" in x for x in receiver.titles) == 2
        opened = (await env.snapshot())["notify"]["open"]
        assert [p["kind"] for p in opened] == ["service_down"] and "연결을 거부했습니다" in opened[0]["ko"]["body"]
        await env.app()
        await asyncio.sleep(1)
        assert (await env.snapshot())["notify"]["open"]  # 아무도 접속하지 않아 아직 모른다
        async with env.visit("GET", "/") as r:
            assert r.status == 200
        await env.until(lambda: any("다시 응답합니다" in x for x in receiver.titles))

        receiver.got.clear()
        t.client.kill()
        await env.until(lambda: len(receiver.titles) >= 2)
        assert receiver.titles[0] == "[심각] mybox.example.com 터널이 끊겼습니다"
        # 서버를 다시 시작해도 같은 문제를 또 알리지 않는다
        env.procs[0].terminate()
        await env.procs[0].wait()
        receiver.got.clear()
        await env.server(**extra)
        await asyncio.sleep(2.5)
        assert not any("끊겼습니다" in x for x in receiver.titles)
        assert [p["kind"] for p in (await env.snapshot())["notify"]["open"]] == ["tunnel_down"]
        await env.connect(t.token)
        await env.until(lambda: any("다시 연결됐습니다" in x for x in receiver.titles))
        async with env.http.get(env.url + "/api/admin/problems", auth=AUTH) as r:
            past = (await r.json())["items"]
        assert [p["kind"] for p in past if p["kind"] != "restarted"] == ["tunnel_down", "service_down"] and past[0]["took"]
        assert (await env.admin("/api/managed/" + t.id + "/disconnect", {}))[0] == 200  # 일부러 끊은 것은 알리지 않는다
        receiver.got.clear()
        await asyncio.sleep(2.5)
        assert not receiver.titles
    run(body)


def test_tcp_service_that_refuses_is_noticed(run):
    async def body(env):
        receiver = Receiver()
        await env.server(**await receiver.start(env, env.port + 7))
        await env.admin("/api/notify/channels", {"kind": "slack", "url": SLACK, "name": "s", "lang": "en"})
        t = await env.tunnel(tcp=[f"127.0.0.1:{env.echo_port}"])

        async def told():
            reader, writer = await asyncio.open_connection("127.0.0.1", t.ports[0])
            with contextlib.suppress(OSError):
                await reader.read(1)
            writer.close()
            return f"[Critical] The service behind TCP {t.ports[0]} is not responding" in receiver.titles
        await env.until(told)
        await env.echo()
        reader, writer = await asyncio.open_connection("127.0.0.1", t.ports[0])
        writer.write(b"x")
        assert await reader.read(1) == b"x"
        writer.close()
        await env.until(lambda: any("is back" in x for x in receiver.titles))
    run(body)


def test_sign_ins_wrong_tokens_and_limits(run):
    async def body(env):
        receiver = Receiver()
        await env.server(**await receiver.start(env, env.port + 7))
        await env.admin("/api/notify/channels", {"kind": "slack", "url": SLACK, "name": "s", "lang": "ko"})

        async def sign_in(ip, password="test-password"):
            async with env.http.post(env.url + "/api/login", json={"username": "admin", "password": password},
                                     headers={**BROWSER, "X-Forwarded-For": ip, "User-Agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/1"}) as r:
                return r.status
        assert await sign_in("203.0.113.5") == 200  # 첫 로그인은 비교할 기록이 없다
        assert await sign_in("203.0.113.9") == 200  # 같은 대역
        assert await sign_in("198.51.100.7") == 200
        for _ in range(5):
            await sign_in("192.0.2.44", "wrong")
        await env.until(lambda: len(receiver.titles) >= 2)
        text = json.dumps(receiver.got, ensure_ascii=False)
        assert "처음 보는 곳에서" in text and "198.51.100.7" in text and "Chrome · Windows" in text and "203.0.113" not in text
        assert "5번 실패한 IP를 차단" in text and "192.0.2.44" in text and "wrong" not in text

        assert (await env.admin("/api/notify/rules", {"bad_token": {"on": True, "value": 2}}))[0] == 200
        assert await env.admin("/api/notify/rules", {"bad_token": {"value": 0}}) == (400, {"ok": False, "reason": "bad_rule_value", "detail": ""})
        for _ in range(4):
            ws, reply = await env.knock(token="nope")
            await ws.close()
        t = await env.tunnel(http=await env.app())
        await env.admin(f"/api/admin/limits/{t.id}", {"daily": 1000})
        async with env.visit("GET", "/" + "a" * 1200) as r:
            await r.read()
        await env.until(lambda: any("잘못된 토큰" in x for x in receiver.titles) and any("사용량 한도를" in x for x in receiver.titles), lambda: receiver.titles)
        await asyncio.sleep(1.5)
        assert sum("사용량 한도를 모두" in x for x in receiver.titles) == 1
    run(body)


def test_failed_delivery_is_shown_and_retried(run, monkeypatch):
    monkeypatch.setattr(alerts, "RETRIES", (0.05, 0.05))

    async def body(env):
        receiver = Receiver()
        extra = await receiver.start(env, env.port + 7)
        monkeypatch.setenv("ALERT_WEBHOOK_BASE", extra["ALERT_WEBHOOK_BASE"])
        channels = {"a": {"name": "a", "kind": "slack", "level": "info", "lang": "ko", "url": SLACK}}
        sender = alerts.Sender(lambda: channels, {}, lambda: "", "example.com", lambda: None, lambda line: None, 0.05)
        receiver.status = 500
        for n in range(3):
            sender.add("a", Note("bad", lambda lang: Text("문제")))
        await env.until(lambda: sender.status.get("a", {}).get("error") == "service_error")
        receiver.status = 200
        await env.until(lambda: sender.status["a"].get("at"))
        assert len(receiver.got) == 1 and len(receiver.titles) == 3 and "error" not in sender.status["a"]  # 한 메시지로 묶었다
        receiver.status = 404  # 지운 웹훅에는 다시 보내지 않는다
        sender.add("a", Note("bad", lambda lang: Text("문제")))
        await env.until(lambda: sender.status["a"].get("error") == "webhook_refused")
        await asyncio.sleep(0.2)
        assert not sender.tasks and not sender.waiting
        receiver.status, receiver.got = 200, []
        monkeypatch.setattr(alerts, "HOURLY", 2)
        sender.sent.clear()
        for n in range(40):
            sender.add("a", Note("bad", lambda lang: Text("문제")))
        await asyncio.sleep(2.6)
        assert len(receiver.got) == 2  # 한 시간에 보내는 수를 넘지 않는다
        await sender.stop()
    run(body)


def test_mail_needs_encryption_and_a_trusted_certificate(run, tmp_path):
    context = certificate(tmp_path, "127.0.0.1")

    async def body(env):
        secure, plain = MailServer(env.port + 8, context), MailServer(env.port + 9)
        await env.server(SSL_CERT_FILE=str(tmp_path / "cert.pem"), ALERT_MINUTE="0.5")
        status, made = await env.admin("/api/notify/channels", {**MAIL, "port": env.port + 8, "level": "warn", "lang": "ko"})
        assert status == 200, made
        assert await env.admin("/api/notify/test", {"id": made["id"]}) == (200, {"ok": True})
        message = secure.mails[0]
        assert secure.logins == [True] and message["Subject"] == "[정보] 시험 알림입니다" and message["To"] == "me@example.com, you@example.com"
        assert "대시보드에서 보기" in message.get_body(("html",)).get_content()
        assert not [line for safe, line in secure.lines if not safe and not line.upper().startswith(("EHLO", "STARTTLS"))]
        shown = (await env.snapshot())["notify"]["channels"][0]
        assert shown["has_password"] and "password" not in shown and "mail-secret" not in json.dumps(shown) and shown["sent_at"]
        # 비밀번호를 암호화하지 않는 서버에는 보내지 않는다
        draft = {**MAIL, "port": env.port + 9}
        assert (await env.admin("/api/notify/test", draft))[1]["reason"] == "smtp_no_tls"
        assert not plain.logins and not plain.mails
        # 저장된 비밀번호를 다른 서버로 보내 볼 수 없다
        stolen = {**MAIL, "id": made["id"], "password": "", "port": env.port + 9}
        assert (await env.admin("/api/notify/test", stolen))[1]["reason"] == "password_again"
        assert (await env.admin("/api/notify/channels", stolen))[1]["reason"] == "password_again"
        # 이름이 다른 인증서는 믿지 않는다
        assert (await env.admin("/api/notify/test", {**MAIL, "host": "localhost", "port": env.port + 8}))[1]["reason"] == "smtp_cert"
        assert len(secure.logins) == 1
        for path, payload in (("/api/notify/channels", draft), ("/api/notify/test", draft), ("/api/notify/rules", {})):
            async with env.http.post(env.url + path, json=payload) as r:
                assert r.status == 401
        assert (await env.admin("/api/notify/channels/" + made["id"], None, "DELETE"))[0] == 200
        assert (await env.snapshot())["notify"]["channels"] == []
        assert "mail-secret" not in (env.dir / "server.out").read_text()
    run(body)


def test_days_left_on_a_certificate(tmp_path, monkeypatch):
    context = certificate(tmp_path, "127.0.0.1")
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "cert.pem"))
    server = socket.create_server(("127.0.0.1", 0))

    def serve():
        with contextlib.suppress(OSError):
            for _ in range(2):
                conn = server.accept()[0]
                with contextlib.suppress(OSError, ssl.SSLError):
                    context.wrap_socket(conn, server_side=True).close()
    threading.Thread(target=serve, daemon=True).start()
    assert alerts.certificate_days("127.0.0.1", server.getsockname()) == 1
    assert alerts.certificate_days("other.example.com", server.getsockname()) is None
    server.close()
    assert alerts.certificate_days("127.0.0.1", ("127.0.0.1", 1)) is None


def test_two_servers_send_one_alert_and_cover_for_each_other(pair):  # noqa: F811
    async def body(p):
        receiver = Receiver()
        extra = await receiver.start(p.a, p.a.port + 7)
        for node in (p.a, p.b):  # 알림 설정을 넣어 다시 시작한다
            node.main.terminate()
            await node.main.wait()
            node.extra.update(extra)
            node.main = await node.server(**node.extra)
        await p.a.until(lambda: p.state(p.b.id, state="ok", synced=True))
        status, made = await p.a.admin("/api/notify/channels", {"kind": "slack", "url": SLACK, "name": "s", "lang": "ko"})
        assert status == 200, made
        await p.a.until(lambda: p.state(p.b.id, state="ok", synced=True))
        await asyncio.sleep(1)
        receiver.got.clear()
        p.b.main.kill()
        await p.a.until(lambda: any("서울 2 서버가 응답하지 않습니다" in x for x in receiver.titles), lambda: receiver.titles, 15)
        p.b.main = await p.b.server(**p.b.extra)
        await p.a.until(lambda: any("서울 2 서버가 다시 응답합니다" in x for x in receiver.titles), lambda: receiver.titles, 15)
        await asyncio.sleep(1)
        receiver.got.clear()
        p.a.main.kill()  # 메인이 죽으면 남은 서버가 알린다
        await p.a.until(lambda: sum("응답하지 않습니다" in x for x in receiver.titles) == 1, lambda: receiver.titles, 15)
    pair(body)


def test_state_before_a_restart_is_remembered(tmp_path):
    """파일이 깨져 있거나 없어도 시작하고, 꺼지기 전의 상태를 이어받는다."""
    path = tmp_path / "alive.json"
    first = alerts.AliveFile(str(path))
    assert first.last == 0 and first.up == set()
    first.touch({"t1"})
    again = alerts.AliveFile(str(path))
    assert again.up == {"t1"} and abs(again.last - time.time()) < 5
    path.write_text("{broken")
    assert alerts.AliveFile(str(path)).up == set()

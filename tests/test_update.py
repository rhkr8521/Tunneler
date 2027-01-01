"""새 버전 확인(서버)과 Windows 프로그램의 내려받기. GitHub 대신 시험용 서버를 쓴다."""
import asyncio
import datetime
import hashlib
import importlib.util
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import AUTH, ROOT

spec = importlib.util.spec_from_file_location("winupdate", ROOT / "client/windows/update.py")
win = importlib.util.module_from_spec(spec)
spec.loader.exec_module(win)
SETUP = b"MZ" + bytes(range(256)) * 2000


@pytest.fixture
def releases():
    """latest는 /tag/v<버전>으로 넘기고, 설치 파일과 체크섬을 준다. files를 바꿔 잘못된 배포를 흉내 낸다."""
    info = {"latest": "9.9.9", "asked": [], "files": {
        "SHA256SUMS": f"{'0' * 64}  tunneler-server_9.9.9_all.deb\n{hashlib.sha256(SETUP).hexdigest()}  TunnelerSetup.exe\n".encode(),
        "TunnelerSetup.exe": SETUP}}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            info["asked"].append((self.path, dict(self.headers)))
            name = self.path.rsplit("/", 1)[-1]
            body = info["files"].get(name, b"")
            if name == "latest":
                self.send_response(302)
                self.send_header("Location", f"/r/tag/v{info['latest']}")
            else:
                self.send_response(200 if body or "/tag/" in self.path else 404)
            self.send_header("Content-Length", str(info.get("length", len(body)) if name == "TunnelerSetup.exe" else len(body)))
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(body)
        do_HEAD = do_GET

        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    info["url"] = f"http://127.0.0.1:{server.server_port}/r/"
    yield info
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("version,newer", [("9.9.8", True), ("9.9.9", False), ("9.10.0", False), ("dev", False)])
def test_server_reports_the_latest_version(run, releases, version, newer):
    async def body(env):
        (env.dir / "VERSION").write_text(version)
        await env.server(UPDATE_CHECK="", RELEASES_URL=releases["url"], TUNNELER_VERSION_FILE=str(env.dir / "VERSION"))
        want = "" if version == "dev" else "9.9.9"
        for _ in range(40):
            update = (await env.snapshot())["update"]
            if update["latest"] or version == "dev":
                break
            await asyncio.sleep(0.05)
        assert update == {"latest": want, "newer": newer}
        assert [path for path, _ in releases["asked"]] == (["/r/latest"] if want else [])
    run(body)


def test_version_check_can_be_turned_off_and_survives_a_failure(run, releases):
    async def body(env):
        (env.dir / "VERSION").write_text("1.0.0")
        file = str(env.dir / "VERSION")
        await env.server(UPDATE_CHECK="off", RELEASES_URL=releases["url"], TUNNELER_VERSION_FILE=file)
        await asyncio.sleep(0.3)
        assert (await env.snapshot())["update"] == {"latest": "", "newer": False} and not releases["asked"]
        env.procs[-1].terminate()
        await env.procs[-1].wait()
        await env.server(UPDATE_CHECK="", RELEASES_URL="http://127.0.0.1:9/", TUNNELER_VERSION_FILE=file)
        await asyncio.sleep(0.3)
        assert (await env.snapshot())["update"] == {"latest": "", "newer": False}
    run(body)


def test_opening_the_dashboard_looks_again(run, releases):
    async def body(env):
        (env.dir / "VERSION").write_text("9.9.9")
        # 마지막 확인이 오래된 것으로 보는 기준만 짧게 한다
        (env.dir / "sitecustomize.py").write_text(
            f"import sys; sys.path.insert(0, {str(ROOT / 'server')!r}); import update; update.FRESH_SECONDS = 2")
        await env.server(UPDATE_CHECK="", RELEASES_URL=releases["url"], TUNNELER_VERSION_FILE=str(env.dir / "VERSION"),
                         PYTHONPATH=str(env.dir))
        assert (await env.snapshot())["update"]["newer"] is False
        releases["latest"] = "9.9.10"
        await asyncio.sleep(2.2)

        # 대시보드를 열어 두면 새로 고치지 않아도 바뀐다
        async with env.http.ws_connect(env.url + "/admin_ws", auth=AUTH) as ws:
            while True:
                message = await asyncio.wait_for(ws.receive_json(), 6)
                if message["kind"] == "snapshot" and message["snapshot"]["update"]["newer"]:
                    break
        asked = len(releases["asked"])
        assert asked == 2 and message["snapshot"]["update"]["latest"] == "9.9.10"
        for _ in range(2):  # 바로 전에 확인했으면 다시 묻지 않는다
            await (await env.http.ws_connect(env.url + "/admin_ws", auth=AUTH)).close()
        assert len(releases["asked"]) == asked
    run(body)


def test_version_is_checked_again_by_itself(releases, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "server"))
    import update
    monkeypatch.setattr(update, "CHECK_SECONDS", 0.1)

    async def main():
        check = update.UpdateCheck("9.9.9", releases["url"], True, lambda: None, lambda line: None)
        check.opened()  # 시작하기 전에 불려도 괜찮다
        await check.start()
        releases["latest"] = "9.9.10"
        await asyncio.sleep(0.6)
        assert check.snapshot() == {"latest": "9.9.10", "newer": True} and len(releases["asked"]) > 2
        await check.stop()
    asyncio.run(main())


def test_pages_show_this_year(run):
    async def body(env):
        await env.server()
        for path, auth in (("/login", None), ("/dashboard", AUTH)):
            async with env.http.get(env.url + path, auth=auth) as r:
                assert f"Copyright © {datetime.date.today().year} rhkr8521" in await r.text()
    run(body)


def test_windows_download_is_verified(releases, tmp_path, monkeypatch):
    monkeypatch.setattr(win, "RELEASES", releases["url"])
    assert win.latest() == "9.9.9" and win.newer("9.9.9", "9.9.8") and win.newer("3.10.0", "3.9.9")
    assert not win.newer("9.9.9", "9.9.9") and not win.newer("9.9.9", "dev") and not win.newer("", "1.0.0")
    folder, seen = tmp_path / "update", []
    path = win.download("9.9.9", seen.append, str(folder))
    assert open(path, "rb").read() == SETUP and seen[-1] == 100 and seen == sorted(seen)

    good = releases["files"]["SHA256SUMS"]
    for change, why in (({"TunnelerSetup.exe": SETUP[:-1] + b"!"}, "checksum"), ({"SHA256SUMS": b"0  other\n"}, "checksum"),
                        ({"TunnelerSetup.exe": b""}, "network"), ({"SHA256SUMS": b""}, "network")):
        releases["files"] = {"SHA256SUMS": good, "TunnelerSetup.exe": SETUP, **change}
        with pytest.raises(win.UpdateError, match=why):
            win.download("9.9.9", seen.append, str(folder))
        assert not folder.exists()  # 잘못 받은 파일을 남기지 않는다
    releases["files"], releases["length"] = {"SHA256SUMS": good, "TunnelerSetup.exe": SETUP[:-100]}, len(SETUP)
    with pytest.raises(win.UpdateError, match="network"):  # 받다가 끊겼다
        win.download("9.9.9", seen.append, str(folder))

    monkeypatch.setattr(win, "RELEASES", "http://127.0.0.1:9/")
    with pytest.raises(win.UpdateError, match="network"):
        win.latest()

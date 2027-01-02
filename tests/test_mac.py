"""Mac에 실제로 설치해 확인한다. mac.yml이 GitHub의 Mac에서 만든 패키지와 시험용 창 프로그램으로 실행한다.

TUNNELER_PKG: 설치 파일, TUNNELER_TEST_APP: -D TEST로 만든 창 프로그램, TEST_ADMIN·TEST_ADMIN_PASSWORD: 이 시험이 만든 관리자 계정
"""
import asyncio
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import ROOT

PKG, WINDOW = os.environ.get("TUNNELER_PKG", ""), os.environ.get("TUNNELER_TEST_APP", "")
pytestmark = pytest.mark.skipif(not PKG, reason="Mac에서 설치 파일이 있을 때만 시험한다")
DATA = Path("/Library/Application Support/Tunneler")
HELPER = str(DATA / "client/tunneler-client")
DAEMON, IDLE = Path("/Library/LaunchDaemons/com.tunneler.client.plist"), DATA / "com.tunneler.client.plist"
APP = "/Applications/Tunneler.app/Contents/MacOS/Tunneler"


def sh(*args, ok=True, **kw):
    done = subprocess.run([str(a) for a in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw)
    print("$", *[str(a)[:80] for a in args], "->", done.returncode, done.stdout[-1500:])
    assert not ok or not done.returncode, done.stdout
    return done


async def wait(*args, ok=True, **kw):
    """이 시험이 띄운 서버가 멈추지 않게 명령은 다른 스레드에서 기다린다."""
    return await asyncio.to_thread(sh, *args, ok=ok, **kw)


def facts(*paths):
    return sh("stat", "-f", "%N %Su:%Sg %Sp", *paths).stdout


def windows():
    return sh("pgrep", "-f", f"^{APP}", ok=False).stdout.split()


async def connected(env, tunnel):
    async def check():
        return sum(r["links"] for r in (await env.managed(tunnel))["replicas"]) == 4
    await env.until(check, lambda: sh("sudo", "tail", "-n", "20", DATA / "state/client.log", ok=False).stdout, timeout=30)


def test_install_connect_update_remove(run):
    async def body(env):
        await env.server()
        tid, token = await env.create("Mac")
        system = ["/Applications", "/Library", "/Library/Application Support", "/Library/LaunchDaemons", "/Library/LaunchAgents"]
        before = facts(*system)

        # 터미널 명령으로 쓰던 Mac에 설치하면 이어받는다
        await wait("sudo", "bash", "-c", f"curl -fsSL {env.url}/install.sh | bash -s -- {token}")
        await connected(env, tid)
        assert DAEMON.exists() and Path("/opt/tunneler-client").exists()
        await wait("sudo", "installer", "-pkg", PKG, "-target", "/")
        await connected(env, tid)
        assert not Path("/opt/tunneler-client").exists()
        assert facts(*system) == before
        assert os.readlink("/usr/local/bin/tunneler-client") == HELPER
        assert not (DATA / "new-arm64").exists() and not (DATA / "new-x64").exists()
        assert "arm64" in sh("lipo", "-archs", APP).stdout and "x86_64" in sh("lipo", "-archs", APP).stdout
        assert os.uname().machine in sh("lipo", "-archs", HELPER).stdout
        sh("codesign", "--verify", "--strict", "/Applications/Tunneler.app")
        assert sh("tunneler-client", "status").stdout.strip()

        # 서비스 계정은 로그인할 수 없고, 토큰과 프로그램은 다른 사용자가 읽거나 바꿀 수 없다
        assert "/usr/bin/false" in sh("dscl", ".", "-read", "/Users/_tunneler", "UserShell").stdout
        assert sh("bash", "-c", "ps -axo user=,command= | grep '[t]unneler-client daemon' | awk '{print $1}' | sort -u").stdout.split() == ["_tunneler"]
        assert token not in sh("ps", "-axww", "-o", "command=").stdout
        print(facts(DATA, *(DATA / n for n in ("client", "client.env", "info.json", "state")), DAEMON, HELPER))
        assert " root:_tunneler -rw-r-----" in facts(DATA / "client.env")
        assert " root:wheel drwxr-xr-x" in facts(DATA) and " root:wheel -rw-r--r--" in facts(DAEMON)
        loose = sh("sudo", "find", DATA, "/Applications/Tunneler.app", DAEMON, "/Library/LaunchAgents/com.tunneler.menu.plist",
                   "-not", "-type", "l", "-not", "-path", f"{DATA}/state*", "(", "-not", "-user", "root", "-o", "-perm", "-0002", "-o", "-perm", "-0020", ")").stdout
        assert not loose.strip()
        sh("plutil", "-lint", DAEMON, "/Library/LaunchAgents/com.tunneler.menu.plist")
        assert sh("sudo", "-u", "nobody", "cat", DATA / "client.env", ok=False).returncode
        assert sh("sudo", "-u", "_tunneler", "touch", DATA / "client/x", ok=False).returncode

        # 로그에는 날짜와 시각이 있고 토큰이 없다
        log = sh("sudo", "cat", DATA / "state/client.log").stdout
        assert all(line[:4].isdigit() and line[10] == " " and line[13] == ":" for line in log.splitlines() if line.startswith("2"))
        assert " [OK] " in log and token not in log and "Traceback" not in log

        # 창이 부르는 동작을 관리자 암호로 그대로 한다
        sh("sudo", HELPER, "stop")
        sh("sudo", "rm", DATA / "client.env", DATA / "info.json")
        drive = await wait(WINDOW + "/Contents/MacOS/Tunneler", env={**os.environ, "TEST_TOKEN": token}, timeout=150)
        assert "DONE" in drive.stdout
        await connected(env, tid)
        assert DAEMON.exists() and not IDLE.exists()

        # 자동 연결을 끄면 켤 때 시작하는 곳에서 빠지고, 새로 설치해도 그대로다
        sh("sudo", HELPER, "auto", "off")
        assert IDLE.exists() and not DAEMON.exists()

        # 업데이트: 창을 열어 둔 채 공개된 설치 파일을 받아 확인하고 설치한다
        sh("open", "-a", "/Applications/Tunneler.app")
        await env.until(windows, timeout=15)
        old = windows()
        served = {"Tunneler.pkg": Path(PKG).read_bytes()}
        served["SHA256SUMS"] = f"{hashlib.sha256(served['Tunneler.pkg']).hexdigest()}  Tunneler.pkg\n".encode()
        from aiohttp import web
        base = await env.app(web.get("/{t:.*}", lambda r: web.Response(body=served[r.path.rsplit("/", 1)[1]])))
        update = (f"import sys; sys.path[:0] = [{str(ROOT / 'client')!r}, {str(ROOT / 'client/mac')!r}]\n"
                  f"import cli, client, selfupdate; selfupdate.RELEASES = {base + '/'!r}; client.APP_VERSION = '0.0.0'; cli.update('0.0.1')")
        good = served["Tunneler.pkg"]
        served["Tunneler.pkg"] = good[:-1] + b"x"
        refused = await wait("sudo", sys.executable, "-B", "-c", update, ok=False)
        assert refused.returncode and windows() == old
        served["Tunneler.pkg"] = good
        await wait("sudo", sys.executable, "-B", "-c", update)
        await connected(env, tid)
        await env.until(lambda: windows() and windows() != old, timeout=15)
        assert IDLE.exists() and not DAEMON.exists() and not (DATA / "update").exists() and not (DATA / "update.json").exists()

        # 서버가 사라졌다 돌아오면 다시 연결한다
        env.procs[0].kill()
        await env.procs[0].wait()
        await env.until(lambda: json.loads((DATA / "state/status.json").read_text())["links"] == 0, timeout=20)
        assert json.loads((DATA / "state/status.json").read_text())["error"]
        await env.server()
        await connected(env, tid)

        sh("sudo", "tunneler-client", "service", "uninstall")
        assert not windows() and sh("launchctl", "print", "system/com.tunneler.client", ok=False).returncode
        left = [p for p in (DATA, DAEMON, "/Library/LaunchAgents/com.tunneler.menu.plist", "/Applications/Tunneler.app") if Path(p).exists()]
        assert not left and not os.path.lexists("/usr/local/bin/tunneler-client")
        assert sh("dscl", ".", "-read", "/Users/_tunneler", ok=False).returncode
        assert facts(*system) == before
    run(body, 420)

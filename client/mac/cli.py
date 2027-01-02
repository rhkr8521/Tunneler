# -*- coding: utf-8 -*-
"""tunneler-client: macOS의 클라이언트 명령, 서비스, 창 프로그램과 설치 패키지가 부르는 명령."""
from __future__ import annotations

import asyncio
import contextlib
import fcntl
import json
import os
import subprocess
import sys
import time

if not os.environ.get("SSL_CERT_FILE"):  # 묶어 만든 Python은 시스템의 인증 기관 목록을 찾지 못한다
    os.environ["SSL_CERT_FILE"] = "/etc/ssl/cert.pem"

import client
import manage
import selfupdate
from client import T
from desktop import BadToken, Status

LOG_LIMIT = 5 * 1024 * 1024


class Problem(Exception):
    pass


def daemon() -> None:
    os.umask(0o022)
    with contextlib.suppress(OSError):
        if os.path.getsize(manage.LOG_FILE) > LOG_LIMIT:
            os.replace(manage.LOG_FILE, manage.LOG_FILE + ".1")
    os.close(os.open(manage.LOG_FILE, os.O_WRONLY | os.O_CREAT, 0o640))
    config = client.parse_service(["--env-file", manage.ENV_FILE, "--log-file", manage.LOG_FILE])
    status = Status(manage.STATUS_FILE)
    status.save()
    client.notify = status.update
    with open(manage.LOCK_FILE, "w") as lock:  # 창은 이 잠금으로 서비스가 실행 중인지 안다
        for _ in range(20):
            with contextlib.suppress(OSError):
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            time.sleep(0.1)
        asyncio.run(client.run_client(config))
    client.log(T("[EXIT] 종료했습니다", "[EXIT] Stopped"))


def update(wanted: str = "") -> None:
    """공개된 설치 파일을 받아 확인한 뒤 설치한다. 내려받은 비율은 창이 읽을 수 있게 파일에 적는다."""
    def progress(percent: int) -> None:
        if percent != progress.last:
            progress.last = percent
            manage.write(manage.PROGRESS_FILE, json.dumps({"percent": percent}).encode())
    progress.last = -1
    try:
        version = wanted or selfupdate.latest()
        if not selfupdate.newer(version, client.APP_VERSION):
            print(T("최신 버전입니다.", "This is the latest version."))
            return
        progress(0)
        package = selfupdate.download(version, progress)
        with open(manage.INSTALL_LOG, "w") as log:  # 설치가 끝나면 창이 새로 열리므로 창과 떼어서 실행한다
            done = subprocess.run(["/usr/sbin/installer", "-pkg", package, "-target", "/"], stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        if done.returncode:
            raise Problem(T("새 버전을 설치하지 못했습니다.", "Could not install the new version."))
        print(T(f"{version} 버전으로 업데이트했습니다.", f"Updated to {version}."))
    except selfupdate.UpdateError as exc:
        raise Problem(T("받은 파일이 공개된 파일과 달라 설치하지 않았습니다.", "The file did not match the published one, so it was not installed.") if str(exc) == "checksum"
                      else T("내려받지 못했습니다. 인터넷 연결을 확인하세요.", "Could not download it. Check your internet connection.")) from None
    finally:
        selfupdate.clean()
        with contextlib.suppress(OSError):
            os.unlink(manage.PROGRESS_FILE)


def token_from(path: str) -> str:
    """창 프로그램은 토큰을 프로세스 목록에 보이지 않게 파일로 넘긴다."""
    handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(handle, "rb") as f:
        return f.read(8192).decode("ascii", "replace")


def status() -> int:
    if not manage.loaded():
        print(T("중지됨", "Stopped") if os.path.exists(manage.INFO_FILE) else T("아직 연결하지 않았습니다.", "Not connected to a tunnel yet."))
        return 3
    try:
        now = json.loads(manage.read(manage.STATUS_FILE))
    except ValueError:
        now = {}
    if now.get("links"):
        print(T(f"연결됨: {now['name']} (연결 {now['links']}개)", f"Connected: {now['name']} ({now['links']} links)"))
    else:
        print(T("연결하는 중", "Connecting") + (f": {now['error']}" if now.get("error") else ""))
    return 0


USAGE = ("service install <token> | service uninstall | start | stop | restart | auto on|off | status | logs | update\n"
         "run --token <token> | access login|tcp|socks | --version")


def command(argv) -> int:
    name, rest = (argv[0], argv[1:]) if argv else ("help", [])
    if name == "daemon":
        daemon()
        return 0
    if name in ("run", "access", "-v", "--version"):
        client.main()
        return 0
    if name == "status":
        return status()
    known = {"service", "install", "start", "stop", "restart", "auto", "logs", "update", "setup"}
    if name not in known:
        print(f"tunneler-client {client.APP_VERSION}\n\n{USAGE}")
        return 0 if name in ("help", "-h", "--help") else 2
    if os.geteuid():
        raise Problem(T(f"root 권한이 필요합니다: sudo tunneler-client {name}", f"Root is required: sudo tunneler-client {name}"))
    language = T("ko", "en")
    if name == "logs":
        os.execv("/usr/bin/tail", ["tail", "-n", "100", "-F", manage.LOG_FILE])
    elif name == "install" and len(rest) == 1:
        manage.connect(token_from(rest[0]), language)
    elif name == "service" and rest[:1] == ["install"]:
        manage.connect(rest[1] if len(rest) > 1 else os.environ.get("TUNNEL_TOKEN", ""), language)
        print(T("연결을 시작했습니다. 상태 보기: tunneler-client status", "Started. Check it with: tunneler-client status"))
    elif name == "service" and rest == ["uninstall"]:
        manage.remove()
    elif name in ("start", "restart"):
        manage.start()
    elif name == "stop":
        manage.stop()
    elif name == "auto" and rest in (["on"], ["off"]):
        manage.set_automatic(rest == ["on"])
    elif name == "update":
        update(rest[0] if rest and selfupdate.parse(rest[0]) else "")
    elif name == "setup":
        manage.setup("running" in rest, "window" in rest, language)
    else:
        print(USAGE, file=sys.stderr)
        return 2
    return 0


def main() -> None:
    try:
        sys.exit(command(sys.argv[1:]))
    except BadToken:
        message = T("토큰이 올바르지 않습니다. 대시보드에서 토큰 전체를 다시 복사하세요.", "That token is not valid. Copy all of it from the dashboard again.")
    except (Problem, OSError, LookupError) as exc:
        message = str(exc)
    print(message, file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()

# -*- coding: utf-8 -*-
"""tunneler-client.exe: 클라이언트 명령, Windows 서비스, 설치 프로그램이 부르는 명령.

  tunneler-client install [TOKEN|-]   서비스로 등록하고 연결한다 (-면 환경 변수 TUNNEL_TOKEN)
  tunneler-client uninstall           서비스를 지운다
  그 밖의 명령은 client.py와 같다 (run, access, --version)
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import sys
import threading

import servicemanager
import win32service
import win32serviceutil

import client
import manage

LOG_LIMIT = 5 * 1024 * 1024


class Status:
    """로그에 남는 연결 상태를 창 프로그램이 읽을 수 있게 파일로도 남긴다."""

    def __init__(self) -> None:
        self.links, self.name, self.error = set(), "", ""

    def log(self, message: str) -> None:
        print(message, flush=True)
        before = (len(self.links), self.name, self.error)
        opened = re.match(r"\[OK\] 터널 '(.*)'에 연결했습니다 \(연결 (\d+)/", message)
        closed = re.match(r"\[WARN\] (.*) \(연결 (\d+)\) - ", message)
        if opened:
            self.links.add(opened.group(2))
            self.name, self.error = opened.group(1), ""
        elif closed:
            self.links.discard(closed.group(2))
            if not self.links and not self.error.startswith("[ERR]"):
                self.error = closed.group(1)
        elif message.startswith("[ERR]"):
            self.error = message
        if before != (len(self.links), self.name, self.error):
            self.save()

    def save(self) -> None:
        with contextlib.suppress(OSError):  # 창이 읽는 중이면 다음 변화 때 쓴다
            with open(manage.STATUS_FILE + ".tmp", "w", encoding="utf-8") as f:
                json.dump({"links": len(self.links), "name": self.name, "error": self.error}, f, ensure_ascii=False)
            os.replace(manage.STATUS_FILE + ".tmp", manage.STATUS_FILE)


class Service(win32serviceutil.ServiceFramework):
    _svc_name_, _svc_display_name_ = manage.NAME, manage.TITLE

    def __init__(self, args):
        super().__init__(args)
        self.stopping, self.wake = threading.Event(), None

    def SvcStop(self) -> None:
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=20000)
        self.stopping.set()
        if self.wake:
            self.wake()

    SvcShutdown = SvcStop

    def SvcDoRun(self) -> None:
        with contextlib.suppress(OSError):
            if os.path.getsize(manage.LOG_FILE) > LOG_LIMIT:
                os.replace(manage.LOG_FILE, manage.LOG_FILE + ".1")
        client.log = Status().log
        config = client.parse_service(["--env-file", manage.ENV_FILE, "--log-file", manage.LOG_FILE])
        sys.__stdout__, sys.__stderr__ = sys.stdout, sys.stderr  # 서비스에는 콘솔이 없어 종료할 때 None을 비우려다 오류가 난다
        asyncio.run(self.main(config))
        client.log("[EXIT] 종료했습니다")

    async def main(self, config: client.Config) -> None:
        stop, loop = asyncio.Event(), asyncio.get_running_loop()
        self.wake = lambda: loop.call_soon_threadsafe(stop.set)
        if self.stopping.is_set():
            return
        await client.run_client(config, stop)


def install(argv) -> int:
    token = argv[0] if argv else ""
    if token == "-":
        token = os.environ.get("TUNNEL_TOKEN", "")
        if not token:  # 토큰 없이 설치했다. 쓰던 설정이 있으면 이어서 쓴다
            token = manage.saved_token()
            if not token or manage.paused():
                return 0
    try:
        manage.connect(token)
    except manage.BadToken:
        print("[ERR] 토큰이 올바르지 않습니다. 대시보드에서 토큰 전체를 다시 복사하세요.", file=sys.stderr)
        return 2
    return 0


def main() -> None:
    command, rest = (sys.argv[1], sys.argv[2:]) if len(sys.argv) > 1 else ("", [])
    if command == "windows-service":
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(Service)
        servicemanager.StartServiceCtrlDispatcher()
    elif command == "install":
        sys.exit(install(rest))
    elif command == "uninstall":
        manage.remove()
    elif command == "stop":
        manage.stop()
    else:
        client.main()


if __name__ == "__main__":
    main()

# -*- coding: utf-8 -*-
"""Windows 서비스 등록과 설정 파일. 명령줄 프로그램과 창 프로그램이 함께 쓴다."""
from __future__ import annotations

import base64
import contextlib
import ctypes
import json
import os
import re
import stat
import subprocess
import sys
import time
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

import pywintypes
import win32service
import winerror

NAME, TITLE = "Tunneler", "Tunneler Client"
ACCOUNT = r"NT AUTHORITY\LocalService"  # 권한이 낮은 계정으로 실행한다
DATA = os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData", "Tunneler")
ENV_FILE, LOG_FILE, STATUS_FILE = (os.path.join(DATA, name) for name in ("client.env", "client.log", "status.json"))
TOKEN = re.compile(r"eyJ[A-Za-z0-9_-]{60,2000}")


class BadToken(ValueError):
    pass


def read_token(text: str) -> str:
    """토큰만 붙여 넣어도, 설치 명령을 통째로 붙여 넣어도 된다."""
    found = TOKEN.search(text)
    if not found or not server_of(found.group()):
        raise BadToken()
    return found.group()


def server_of(token: str) -> str:
    """토큰에 들어 있는 서버의 대시보드 주소"""
    try:
        url = urlsplit(json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))["u"])
    except (ValueError, KeyError, TypeError, AttributeError):
        return ""
    return f"{'https' if url.scheme == 'wss' else 'http'}://{url.netloc}" if url.scheme in ("ws", "wss") and url.netloc else ""


def saved_token() -> str:
    try:
        with open(ENV_FILE, encoding="utf-8") as f:
            found = TOKEN.search(f.read())
    except OSError:
        return ""
    return found.group() if found else ""


def icacls(*args: str, path: str = DATA) -> None:
    result = subprocess.run([os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "icacls.exe"), path, *args, "/Q"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise OSError(f"icacls {' '.join(args)}: {result.returncode}")


def secure_data_dir() -> None:
    """토큰이 들어 있으므로 관리자와 서비스 계정만 읽게 한다 (SID: SYSTEM, Administrators, LocalService)."""
    os.makedirs(DATA, exist_ok=True)
    if os.lstat(DATA).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise OSError(f"{DATA} is a link")
    icacls("/setowner", "*S-1-5-32-544", "/T", "/C")  # 다른 사용자가 미리 만들어 둔 폴더일 수 있다
    icacls("/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-19:(OI)(CI)M")
    for name in os.listdir(DATA):  # 미리 만들어 둔 파일에는 그 사용자의 권한이 따로 남아 있을 수 있다
        icacls("/reset", path=os.path.join(DATA, name))


@contextlib.contextmanager
def service(access: int = win32service.SERVICE_ALL_ACCESS):
    """서비스 핸들. 등록되어 있지 않으면 None"""
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    handle = None
    try:
        try:
            handle = win32service.OpenService(manager, NAME, access)
        except pywintypes.error as exc:
            if exc.winerror != winerror.ERROR_SERVICE_DOES_NOT_EXIST:
                raise
        yield handle
    finally:
        if handle:
            handle.Close()
        manager.Close()


def state() -> Optional[int]:
    with service(win32service.SERVICE_QUERY_STATUS) as handle:
        return win32service.QueryServiceStatus(handle)[1] if handle else None


def wait_for(wanted: int, seconds: float = 30) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if state() in (wanted, None):
            return True
        time.sleep(0.2)
    return False


def register() -> None:
    program = f'"{os.path.join(os.path.dirname(sys.executable), "tunneler-client.exe")}" windows-service'
    with service() as handle:
        if handle:
            win32service.ChangeServiceConfig(handle, win32service.SERVICE_NO_CHANGE, win32service.SERVICE_AUTO_START,
                                             win32service.SERVICE_NO_CHANGE, program, None, 0, None, None, None, TITLE)
            return
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CREATE_SERVICE)
    try:
        handle = win32service.CreateService(manager, NAME, TITLE, win32service.SERVICE_ALL_ACCESS, win32service.SERVICE_WIN32_OWN_PROCESS,
                                            win32service.SERVICE_AUTO_START, win32service.SERVICE_ERROR_NORMAL, program, None, 0, None, ACCOUNT, None)
        try:
            win32service.ChangeServiceConfig2(handle, win32service.SERVICE_CONFIG_DESCRIPTION, "Connects this computer to a Tunneler server.")
            restart = [(win32service.SC_ACTION_RESTART, delay) for delay in (5000, 15000, 60000)]  # 비정상 종료하면 다시 켠다
            win32service.ChangeServiceConfig2(handle, win32service.SERVICE_CONFIG_FAILURE_ACTIONS,
                                              {"ResetPeriod": 86400, "RebootMsg": "", "Command": "", "Actions": restart})
        finally:
            handle.Close()
    finally:
        manager.Close()


def start() -> None:
    with service() as handle:
        if handle and win32service.QueryServiceStatus(handle)[1] == win32service.SERVICE_STOPPED:
            with contextlib.suppress(OSError):
                os.unlink(STATUS_FILE)
            win32service.StartService(handle, None)


def stop() -> None:
    with service() as handle:
        if not handle or win32service.QueryServiceStatus(handle)[1] == win32service.SERVICE_STOPPED:
            return
        with contextlib.suppress(pywintypes.error):  # 이미 멈추는 중일 수 있다
            win32service.ControlService(handle, win32service.SERVICE_CONTROL_STOP)
    if not wait_for(win32service.SERVICE_STOPPED):
        raise OSError("the service did not stop")


def set_start(automatic: bool) -> None:
    """창에서 중지하면 다시 부팅해도 꺼진 채로 둔다."""
    with service() as handle:
        if handle:
            kind = win32service.SERVICE_AUTO_START if automatic else win32service.SERVICE_DEMAND_START
            win32service.ChangeServiceConfig(handle, win32service.SERVICE_NO_CHANGE, kind, win32service.SERVICE_NO_CHANGE,
                                             None, None, 0, None, None, None, None)


def paused() -> bool:
    with service(win32service.SERVICE_QUERY_CONFIG) as handle:
        return bool(handle) and win32service.QueryServiceConfig(handle)[1] == win32service.SERVICE_DEMAND_START


def connect(token: str) -> None:
    """토큰을 저장하고 서비스를 (다시) 켠다."""
    token = read_token(token)
    stop()
    secure_data_dir()
    with contextlib.suppress(FileNotFoundError):  # 다른 사용자가 이미 열어 둔 파일에 이어 쓰지 않는다
        os.unlink(ENV_FILE)
    with open(ENV_FILE, "x", encoding="utf-8") as f:
        f.write(f'TUNNEL_TOKEN="{token}"\n')
    register()
    start()


def remove() -> None:
    stop()
    with service() as handle:
        if handle:
            win32service.DeleteService(handle)


def status() -> Dict[str, Any]:
    """{'links': 연결 수, 'name': 터널 이름, 'error': 마지막 문제}"""
    with contextlib.suppress(OSError, ValueError):
        with open(STATUS_FILE, encoding="utf-8") as f:
            return json.load(f)
    return {}


def korean() -> bool:
    return ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == 0x12

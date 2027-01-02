# -*- coding: utf-8 -*-
"""macOS 서비스 등록과 설정 파일. 창 프로그램은 관리자 암호를 받아 tunneler-client 명령으로 이 일을 시킨다.

/Library/Application Support/Tunneler   관리자만 바꿀 수 있다
  client/        서비스로 실행하는 프로그램
  client.env     토큰. 관리자와 서비스 계정만 읽는다
  info.json      서버 주소 (창이 읽는다)
  state/         서비스 계정이 쓰는 곳: status.json, client.log, running
"""
from __future__ import annotations

import contextlib
import grp
import json
import os
import plistlib
import pwd
import re
import shutil
import stat
import subprocess
import time
from typing import List

from desktop import TOKEN, read_token, server_of

LABEL, MENU_LABEL, PACKAGE, USER = "com.tunneler.client", "com.tunneler.menu", "com.tunneler.client", "_tunneler"
APP = "/Applications/Tunneler.app"
DATA = "/Library/Application Support/Tunneler"
STATE = os.path.join(DATA, "state")
PROGRAM = os.path.join(DATA, "client", "tunneler-client")
ENV_FILE, INFO_FILE, PROGRESS_FILE, INSTALL_LOG = (os.path.join(DATA, name) for name in ("client.env", "info.json", "update.json", "install.log"))
STATUS_FILE, LOG_FILE, LOCK_FILE = (os.path.join(STATE, name) for name in ("status.json", "client.log", "running"))
PLIST = f"/Library/LaunchDaemons/{LABEL}.plist"  # 여기에 있으면 Mac을 켤 때 시작한다
IDLE_PLIST = os.path.join(DATA, f"{LABEL}.plist")  # 자동 연결을 끄면 여기에 둔다
MENU_PLIST = f"/Library/LaunchAgents/{MENU_LABEL}.plist"
COMMAND = "/usr/local/bin/tunneler-client"
OLD = "/opt/tunneler-client"  # 터미널 명령으로 설치한 클라이언트


def run(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    done = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if check and done.returncode:
        raise OSError(f"{os.path.basename(args[0])} {' '.join(args[1:3])}: {done.stdout.strip() or done.returncode}")
    return done


def write(path: str, data: bytes, mode: int = 0o644, group: int = 0) -> None:
    """관리자 소유의 파일을 한 번에 바꿔 쓴다."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path + ".new")
    handle = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "wb") as f:
        f.write(data)
        os.fchown(f.fileno(), 0, group)
        os.fchmod(f.fileno(), mode)
    os.replace(path + ".new", path)


def read(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return ""


def saved_token(path: str = ENV_FILE) -> str:
    found = TOKEN.search(read(path))
    return found.group() if found else ""


# ----- 계정과 폴더 -----
def ensure_user() -> pwd.struct_passwd:
    """로그인할 수 없고 아무 권한도 없는 서비스 계정"""
    with contextlib.suppress(KeyError):
        return pwd.getpwnam(USER)
    used = {int(n) for kind, key in (("/Users", "UniqueID"), ("/Groups", "PrimaryGroupID"))
            for n in re.findall(r"\s(-?\d+)$", run("/usr/bin/dscl", ".", "-list", kind, key).stdout, re.M)}
    number = str(next(n for n in range(390, 200, -1) if n not in used))
    for kind, values in ((f"/Groups/{USER}", {"PrimaryGroupID": number, "RealName": "Tunneler", "Password": "*"}),
                         (f"/Users/{USER}", {"UniqueID": number, "PrimaryGroupID": number, "RealName": "Tunneler", "Password": "*",
                                             "UserShell": "/usr/bin/false", "NFSHomeDirectory": "/var/empty", "IsHidden": "1"})):
        run("/usr/bin/dscl", ".", "-create", kind)
        for key, value in values.items():
            run("/usr/bin/dscl", ".", "-create", kind, key, value)
    for _ in range(50):  # 새 계정이 보일 때까지 조금 걸린다
        with contextlib.suppress(KeyError):
            return pwd.getpwnam(USER)
        time.sleep(0.1)
    raise OSError("the service account was not created")


def prepare() -> pwd.struct_passwd:
    user = ensure_user()
    for path in (DATA, STATE):
        with contextlib.suppress(FileExistsError):
            os.mkdir(path)
        if not stat.S_ISDIR(os.lstat(path).st_mode):
            raise OSError(f"{path} is not a folder")
    os.chown(DATA, 0, 0)
    os.chmod(DATA, 0o755)
    os.chown(STATE, user.pw_uid, grp.getgrnam("admin").gr_gid)  # 로그는 관리자도 읽을 수 있다
    os.chmod(STATE, 0o755)
    return user


# ----- 서비스 -----
def plist() -> bytes:
    return plistlib.dumps({
        "Label": LABEL, "ProgramArguments": [PROGRAM, "daemon"], "UserName": USER, "GroupName": USER, "WorkingDirectory": "/",
        "RunAtLoad": True, "KeepAlive": True, "ThrottleInterval": 5, "ExitTimeOut": 15,
        "ProcessType": "Interactive",  # 백그라운드로 분류되면 전송이 느려진다
        "SoftResourceLimits": {"NumberOfFiles": 65536}, "HardResourceLimits": {"NumberOfFiles": 65536},
        "StandardOutPath": "/dev/null", "StandardErrorPath": "/dev/null",
    })


def automatic() -> bool:
    return os.path.exists(PLIST) or not os.path.exists(IDLE_PLIST)


def set_automatic(on: bool) -> None:
    """Mac을 켤 때 연결할지 정한다. 지금 연결은 그대로 둔다."""
    keep, drop = (PLIST, IDLE_PLIST) if on else (IDLE_PLIST, PLIST)
    write(keep, plist())
    with contextlib.suppress(FileNotFoundError):
        os.unlink(drop)


def loaded() -> bool:
    return not run("/bin/launchctl", "print", f"system/{LABEL}", check=False).returncode


def stop() -> None:
    end = time.monotonic() + 30
    while loaded():
        run("/bin/launchctl", "bootout", f"system/{LABEL}", check=False)
        if time.monotonic() > end:
            raise OSError("the service did not stop")
        time.sleep(0.3)


def start() -> None:
    if not saved_token():
        raise OSError("no token")
    stop()
    prepare()
    set_automatic(automatic())
    run("/bin/launchctl", "enable", f"system/{LABEL}", check=False)
    for left in range(10, -1, -1):  # 방금 내린 서비스는 잠시 다시 올릴 수 없다
        done = run("/bin/launchctl", "bootstrap", "system", PLIST if os.path.exists(PLIST) else IDLE_PLIST, check=not left)
        if not done.returncode:
            return
        time.sleep(0.5)


def connect(token: str, language: str) -> None:
    """토큰을 저장하고 서비스를 (다시) 켠다."""
    token = read_token(token)
    user = prepare()
    stop()
    write(ENV_FILE, f'TUNNEL_TOKEN="{token}"\nTUNNELER_LANG="{language}"\n'.encode(), 0o640, user.pw_gid)
    write(INFO_FILE, json.dumps({"server": server_of(token)}).encode())
    start()


# ----- 설치와 제거 -----
def console_user() -> List[str]:
    """지금 화면을 쓰는 사람으로 실행하는 명령의 앞부분"""
    uid = os.stat("/dev/console").st_uid
    if uid < 500:  # 아무도 로그인하지 않았다
        return []
    return ["/bin/launchctl", "asuser", str(uid), "/usr/bin/sudo", "-u", f"#{uid}"]


def close_window() -> bool:
    return not run("/usr/bin/pkill", "-f", f"^{re.escape(APP)}/Contents/MacOS/Tunneler( --menu)?$", check=False).returncode


def adopt_old(language: str) -> None:
    """터미널 명령으로 설치한 클라이언트를 이어받고 지운다."""
    if not os.path.isfile(os.path.join(OLD, "service.sh")):
        return
    token = saved_token(os.path.join(OLD, "client.env"))
    if token and not saved_token():
        connect(token, language)
    kept = os.path.join(OLD, "client.env.local-config")
    if os.path.exists(kept):
        shutil.copy2(kept, DATA)
    shutil.rmtree(OLD)
    if not os.path.islink(COMMAND) and f"APP={OLD}" in read(COMMAND):
        os.unlink(COMMAND)


def setup(running: bool, window: bool, language: str) -> None:
    """패키지 설치의 마지막 단계. 쓰던 설정이 있으면 이어서 연결하고, 열려 있던 창은 새 버전으로 다시 연다."""
    window = close_window() or window
    prepare()
    adopt_old(language)
    os.makedirs(os.path.dirname(COMMAND), exist_ok=True)
    if not os.path.lexists(COMMAND) or os.path.islink(COMMAND):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(COMMAND)
        os.symlink(PROGRAM, COMMAND)
    write(MENU_PLIST, plistlib.dumps({"Label": MENU_LABEL, "RunAtLoad": True, "LimitLoadToSessionType": "Aqua",
                                      "ProgramArguments": ["/usr/bin/open", "-g", "-a", APP, "--args", "--menu"]}))
    if saved_token():
        set_automatic(automatic())  # 새 버전에서 서비스 정의가 바뀌었을 수 있다
        if running:
            start()
    if window:
        user = console_user()
        if user:
            run(*user, "/usr/bin/open", "-a", APP, check=False)


def remove() -> None:
    stop()
    close_window()
    run("/usr/bin/pkill", "-f", f"^{re.escape(APP)}/Contents/MacOS/Tunneler ", check=False)
    for path in (PLIST, MENU_PLIST):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
    if os.path.islink(COMMAND) and os.readlink(COMMAND) == PROGRAM:
        os.unlink(COMMAND)
    shutil.rmtree(APP, ignore_errors=True)
    shutil.rmtree(DATA)
    for path in (f"/Users/{USER}", f"/Groups/{USER}"):
        run("/usr/bin/dscl", ".", "-delete", path, check=False)
    run("/usr/sbin/pkgutil", "--forget", PACKAGE, check=False)

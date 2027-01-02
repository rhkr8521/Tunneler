# -*- coding: utf-8 -*-
"""새 버전 확인과 설치. GitHub에 공개된 설치 파일을 받아 체크섬이 맞을 때만 실행한다."""
from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from typing import Callable, Optional, Tuple

RELEASES = "https://github.com/rhkr8521/Tunneler/releases/"
MAC = sys.platform == "darwin"
SETUP, LIMIT = "Tunneler.pkg" if MAC else "TunnelerSetup.exe", 200 * 1024 * 1024
HERE = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
# 관리자만 쓸 수 있는 설치 폴더에 받는다. 확인한 파일을 다른 프로그램이 바꿔치기할 수 없다
FOLDER = "/Library/Application Support/Tunneler/update" if MAC else os.path.join(os.path.dirname(sys.executable), "update")


class UpdateError(Exception):
    """network: 내려받지 못함, checksum: 공개된 파일과 다름"""


def parse(text: str) -> Optional[Tuple[int, ...]]:
    return tuple(map(int, text.split("."))) if re.fullmatch(r"\d{1,6}\.\d{1,6}\.\d{1,6}", text) else None


def newer(version: str, than: str) -> bool:
    a, b = parse(version), parse(than)
    return bool(a and b and a > b)


def current() -> str:
    with contextlib.suppress(OSError):
        with open(os.path.join(HERE, "VERSION"), encoding="utf-8") as f:
            return f.read().strip()
    return "dev"


def latest() -> str:
    """최신 배포 주소는 그 버전의 주소로 넘어간다."""
    try:
        with urllib.request.urlopen(urllib.request.Request(RELEASES + "latest", method="HEAD"), timeout=20) as r:
            found = r.geturl().rpartition("/tag/v")[2]
    except (OSError, ValueError) as exc:
        raise UpdateError("network") from exc
    if not parse(found):
        raise UpdateError("network")
    return found


def download(version: str, progress: Callable[[int], None], folder: str = "") -> str:
    """설치 파일을 받아 위치를 돌려준다. progress에는 받은 비율(%)을 알린다."""
    folder, base = folder or FOLDER, f"{RELEASES}download/v{version}/"
    path = os.path.join(folder, f"-{version}".join(os.path.splitext(SETUP)))
    clean(folder)
    try:
        with urllib.request.urlopen(base + "SHA256SUMS", timeout=20) as r:
            sums = dict(reversed(line.split(None, 1)) for line in r.read(65536).decode("ascii").splitlines() if line.strip())
        os.makedirs(folder, exist_ok=True)
        digest, done = hashlib.sha256(), 0
        with urllib.request.urlopen(base + SETUP, timeout=30) as r, open(path + ".part", "wb") as f:
            size = int(r.headers.get("Content-Length") or 0)
            while True:
                chunk = r.read(1 << 16)
                if not chunk:
                    break
                done += len(chunk)
                if done > LIMIT:
                    raise UpdateError("checksum")
                f.write(chunk)
                digest.update(chunk)
                progress(min(100, done * 100 // size) if size else 0)
        if sums.get(SETUP) != digest.hexdigest():
            raise UpdateError("checksum" if not size or done >= size else "network")
        os.replace(path + ".part", path)
    except (OSError, ValueError, UpdateError) as exc:
        clean(folder)
        raise exc if isinstance(exc, UpdateError) else UpdateError("network") from exc
    return path


def clean(folder: str = "") -> None:
    shutil.rmtree(folder or FOLDER, ignore_errors=True)


def launch(path: str) -> subprocess.Popen:
    """Windows에서 조용히 설치한다. 설치 프로그램이 이 창을 닫고, 끝나면 새 창을 연다."""
    import ctypes
    ctypes.windll.kernel32.SetDllDirectoryW(None)  # 이 프로그램의 DLL 폴더를 물려주지 않는다
    env = {k: v for k, v in os.environ.items() if k != "TUNNEL_TOKEN"}
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    return subprocess.Popen([path, "/S", "/REOPEN"], cwd=os.path.dirname(path), env=env, close_fds=True)


def unfinished() -> str:
    """받아 둔 설치 파일이 지금 버전보다 새것이면 설치가 끝나지 않은 것이다."""
    with contextlib.suppress(OSError):
        for name in os.listdir(FOLDER):
            version = name[len("TunnelerSetup-"):-len(".exe")]
            if name.endswith(".exe") and newer(version, current()):
                return version
    return ""

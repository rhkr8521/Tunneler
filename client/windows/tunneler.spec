# -*- mode: python -*-
# pyinstaller client/windows/tunneler.spec  ->  dist/Tunneler/{Tunneler.exe, tunneler-client.exe}
import os
import re

from PyInstaller.utils.win32.versioninfo import (FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo)

here = SPECPATH
version = os.environ.get("TUNNELER_VERSION") or "0.0.0"
numbers = tuple(int(n) for n in (re.findall(r"\d+", version) + ["0"] * 4)[:4])
with open(os.path.join(workpath, "VERSION"), "w") as f:
    f.write(version + "\n")


def info(name):
    texts = {"CompanyName": "Tunneler", "FileDescription": name, "FileVersion": version, "ProductName": "Tunneler", "ProductVersion": version}
    return VSVersionInfo(ffi=FixedFileInfo(filevers=numbers, prodvers=numbers), kids=[
        StringFileInfo([StringTable("040904B0", [StringStruct(k, v) for k, v in texts.items()])]), VarFileInfo([VarStruct("Translation", [1033, 1200])])])


def analyse(script, **extra):
    return Analysis([os.path.join(here, script)], pathex=[here, os.path.dirname(here)], excludes=["uvloop", "test", "unittest", "pydoc"], **extra)


icon = os.path.join(here, "tunneler.ico")
cli = analyse("cli.py", datas=[(os.path.join(workpath, "VERSION"), ".")], hiddenimports=["win32timezone"])
app = analyse("app.py", datas=[(icon, ".")])
# 콘솔 프로그램은 서비스와 명령줄에, 창 프로그램은 관리자 권한으로 쓴다
cli_exe = EXE(PYZ(cli.pure), cli.scripts, [], exclude_binaries=True, name="tunneler-client", console=True, icon=icon, version=info("Tunneler Client"), upx=False)
app_exe = EXE(PYZ(app.pure), app.scripts, [], exclude_binaries=True, name="Tunneler", console=False, icon=icon, version=info("Tunneler"), uac_admin=True, upx=False)
COLLECT(cli_exe, cli.binaries, cli.datas, app_exe, app.binaries, app.datas, name="Tunneler", upx=False)

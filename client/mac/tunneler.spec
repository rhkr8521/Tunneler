# -*- mode: python -*-
# pyinstaller client/mac/tunneler.spec  ->  dist/client/tunneler-client (서비스와 명령줄)
import os

here = SPECPATH
with open(os.path.join(workpath, "VERSION"), "w") as f:
    f.write((os.environ.get("TUNNELER_VERSION") or "0.0.0") + "\n")
cli = Analysis([os.path.join(here, "cli.py")], pathex=[here, os.path.dirname(here)], datas=[(os.path.join(workpath, "VERSION"), ".")],
               excludes=["uvloop", "test", "unittest", "pydoc", "tkinter"])
exe = EXE(PYZ(cli.pure), cli.scripts, [], exclude_binaries=True, name="tunneler-client", console=True, upx=False)
COLLECT(exe, cli.binaries, cli.datas, name="client", upx=False)

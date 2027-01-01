# 공개 이미지 없이 Docker에서 바로 실행하기 위한 시작 코드. 서버에서 클라이언트를 받아 실행한다.
#   docker run ... python:3.13-slim python -c "import urllib.request as u; exec(u.urlopen('https://서버/run.py').read())"
import io
import os
import subprocess
import sys
import tarfile
import time
import urllib.request

ORIGIN = "{{ORIGIN}}"
HOME = "/opt/tunneler-client"

os.makedirs(HOME, exist_ok=True)
with urllib.request.urlopen(ORIGIN + "/client.tar.gz", timeout=30) as response:
    with tarfile.open(fileobj=io.BytesIO(response.read()), mode="r:gz") as archive:
        for member in archive.getmembers():
            if member.isfile() and "/" not in member.name:
                with open(os.path.join(HOME, member.name), "wb") as f:
                    f.write(archive.extractfile(member).read())
while subprocess.call([sys.executable, "-m", "pip", "install", "-q", "--disable-pip-version-check",
                       "--root-user-action=ignore", "-r", HOME + "/requirements.txt"]):
    print("pip failed, retrying in 10 seconds", flush=True)
    time.sleep(10)
os.execv(sys.executable, [sys.executable, "-u", "-B", HOME + "/client.py", "run", *sys.argv[1:]])

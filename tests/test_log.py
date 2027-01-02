"""클라이언트 로그의 언어와 시각, 창 프로그램이 읽는 상태 파일"""
import json
import re
import sys

import pytest
from conftest import ROOT

sys.path.insert(0, str(ROOT / "client"))
from desktop import Status  # noqa: E402

TIME = r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d "
CLEAN = {"LC_ALL": "", "LC_MESSAGES": "", "LANG": "", "JOURNAL_STREAM": "", "TUNNELER_LANG": ""}


@pytest.mark.parametrize("env,want", [({"LANG": "ko_KR.UTF-8"}, "에 연결했습니다"), ({"LANG": "C.UTF-8"}, "Connected to"), ({}, "Connected to"),
                                      ({"LANG": "en_US.UTF-8", "TUNNELER_LANG": "ko"}, "에 연결했습니다"), ({"LANG": "ko_KR.UTF-8", "LC_ALL": "de_DE.UTF-8"}, "Connected to")])
def test_log_follows_the_language_and_has_a_time(run, env, want):
    async def body(e):
        await e.server()
        tid, token = await e.create("web")
        client = await e.connect(token, env={**CLEAN, **env})
        for proc in (e.procs[0],):
            proc.kill()
            await proc.wait()
        retry = "재시도합니다" if "연결" in want else "retrying in"
        await e.until(lambda: retry in client.log.read_text(), client.log.read_text)
        lines = client.log.read_text().splitlines()
        assert all(re.match(TIME + r"\[(OK|WARN|INFO)\] ", line) for line in lines), lines
        assert sum(want in line for line in lines) == 4
        assert want != "Connected to" or not re.search("[가-힣]", "\n".join(lines))
    run(body)


@pytest.mark.parametrize("lang,want", [("ko_KR.UTF-8", "터널 토큰이 올바르지 않습니다"), ("en_US.UTF-8", "the tunnel token is not valid")])
def test_refusal_is_explained_once_in_the_language(run, lang, want):
    async def body(e):
        await e.server()
        tid, token = await e.create("web")
        await e.admin(f"/api/managed/{tid}", None, "DELETE")
        client = await e.connect(token, env={**CLEAN, "LANG": lang, "JOURNAL_STREAM": "8:1"}, wait=0)
        await e.until(lambda: "(bad_tunnel_token)" in client.log.read_text(), client.log.read_text)
        line = next(x for x in client.log.read_text().splitlines() if "[ERR]" in x)
        assert want in line and line.startswith("[ERR]")  # journald는 시각을 스스로 남긴다
    run(body)


def test_status_file_follows_the_links(tmp_path):
    status = Status(str(tmp_path / "status.json"))

    def now():
        return json.loads((tmp_path / "status.json").read_text())
    status.save()
    assert now() == {"links": 0, "name": "", "error": "", "refused": ""}
    status.update("on", 0, "집")
    status.update("on", 1, "집")
    status.update("off", 0, "끊김")
    assert now() == {"links": 1, "name": "집", "error": "", "refused": ""}
    status.update("off", 1, "끊김")
    assert now()["links"] == 0 and now()["error"] == "끊김"
    status.update("refused", 0, "bad_tunnel_token")
    assert now()["refused"] == "bad_tunnel_token"
    status.update("on", 0, "집")
    assert now() == {"links": 1, "name": "집", "error": "", "refused": ""}

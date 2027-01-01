import base64
import datetime
import importlib.util
import subprocess
import sys

import pytest

from conftest import ROOT


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    import os
    tmp = tmp_path_factory.mktemp("unit")
    os.environ.update(DATA_DIR=str(tmp), LOG_DIR=str(tmp / "log"))
    spec = importlib.util.spec_from_file_location("tunneler_server", ROOT / "server/server.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["tunneler_server"] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("spec,days", [
    ("all", {0, 1, 2, 3, 4, 5, 6}), ("mon-fri", {0, 1, 2, 3, 4}), ("mon-wed", {0, 1, 2}), ("fri-mon", {4, 5, 6, 0}),
    ("mon,wed,sat-sun", {0, 2, 5, 6}), ("weekdays", None), ("mon-", None)])
def test_parse_days(server, spec, days):
    assert server.parse_days(spec) == (None if days is None else frozenset(days))


def test_overnight_schedule_belongs_to_the_starting_day(server):
    rule = [{"days": "mon", "start": "22:00", "end": "06:00"}]
    monday = datetime.datetime(2027, 1, 4)
    at = lambda days, hour: server.time_in_ranges(rule, monday + datetime.timedelta(days=days, hours=hour))  # noqa: E731
    assert (at(0, 3), at(0, 23), at(1, 3), at(1, 23)) == (False, True, True, False)


def test_history_is_bounded(server):
    for _ in range(server.MAX_SESSIONS_PER_DAY + 50):
        server.end_session(server.start_session("s", "1.1.1.1", "tcp", "m", 1))
    day = next(iter(server.SESSIONS.data["s"].values()))
    assert len(day["1.1.1.1"]) == server.MAX_SESSIONS_PER_DAY


TOKEN = base64.urlsafe_b64encode(b'{"u":"wss://x/_ws","t":"id","s":"secret"}').decode().rstrip("=")


@pytest.mark.parametrize("args,ok", [
    (["run", "--token", TOKEN], True), (["run", "--token=" + TOKEN, "--connections", "8"], True), (["run"], False),
    (["run", "--token", TOKEN[:-9]], False), (["run", "--token", TOKEN, "--connections", "9"], False),
    (["run", "--token"], False), (["ws://x/_ws", "box", "token"], False), ([], False)])
def test_client_arguments(args, ok):
    code = ("import sys; sys.path.insert(0, 'client'); import client; client.parse_args(sys.argv[1:])")
    done = subprocess.run([sys.executable, "-B", "-c", code, *args], cwd=ROOT, capture_output=True)
    assert (done.returncode == 0) == ok, done.stderr.decode()

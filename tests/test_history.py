import asyncio
import json

from history import MAX_SESSIONS_PER_DAY, History, _day


def make(tmp_path, logs=None):
    return History(str(tmp_path / "h.db"), 90, (logs if logs is not None else []).append)


def test_records_survive_restart_and_crash(tmp_path):
    async def body():
        db = make(tmp_path)
        for ip in ("1.1.1.1", "1.1.1.2", "2.2.2.2"):
            db.seen("t", ip)
            db.seen("t", ip)
        done, still_open = db.start("t", "1.1.1.1", "tcp", "ssh", 22), db.start("t", "1.1.1.1", "udp", "dns", 53)
        db.end(done)
        assert await db.days("t", 30) == [{"date": _day(), "count": 3}]
        items, total, pages, page = await db.visitors("t", 30, "", "1.1.1", 9, 1)
        assert (total, pages, page, items[0]["ip"]) == (2, 2, 2, "1.1.1.2") and items[0]["first_seen"]
        rows, total = await db.sessions_of("t", "1.1.1.1", 30, 500)
        assert total == 2 and [r["mapping"] for r in rows] == ["dns", "ssh"] and rows[0]["end"] is None
        # 끝나지 않은 채로 멈췄다가 다시 시작한 경우
        again = make(tmp_path)
        rows, _ = await again.sessions_of("t", "1.1.1.1", 30, 500)
        assert rows[0]["end"] == still_open["start"]
        assert again.start("t", "3.3.3.3", "tcp", "x", 1)["id"] > still_open["id"]
        db.close()
        again.close()
    asyncio.run(body())


def test_records_are_bounded(tmp_path):
    async def body():
        db = make(tmp_path)
        for _ in range(3):
            for _ in range(MAX_SESSIONS_PER_DAY // 2):
                db.end(db.start("t", "1.1.1.1", "tcp", "m", 1))
            last = db.next_id - 1
            await db.days("t", 1)
        assert (await db.sessions_of("t", "1.1.1.1", 1, 1))[1] == MAX_SESSIONS_PER_DAY
        assert db.db.execute("SELECT max(id) FROM sessions").fetchone()[0] == last
        db.visits[("t", _day(91), "9.9.9.9")] = [1, "00:00:00", "00:00:00"]
        db.visits[("t", _day(89), "9.9.9.9")] = [1, "00:00:00", "00:00:00"]
        await db.days("t", 1)
        await db.prune()
        assert [d["date"] for d in await db.days("t", 3650)] == [_day(89)]
        db.close()
    asyncio.run(body())


def test_damaged_file_and_previous_records(tmp_path):
    async def body():
        (tmp_path / "h.db").write_bytes(b"not a database" * 100)
        logs, times, sessions = [], tmp_path / "times.json", tmp_path / "sessions.json"
        times.write_text(json.dumps({"t": {_day(): {"1.1.1.1": ["10:00:00", "11:00:00"]}}}))
        sessions.write_text(json.dumps({"t": {_day(): {"1.1.1.1": [
            {"start": "a", "end": None, "proto": "tcp", "mapping": "m", "remote_port": 5}]}}}))
        db = make(tmp_path, logs)
        assert "damaged" in logs[0] and len(list(tmp_path.glob("*.corrupt-*"))) == 1
        db.import_json(str(times), str(sessions), str(tmp_path / "missing.json"))
        assert (await db.visitors("t", 30, "", "", 1, 10))[0] == [
            {"date": _day(), "ip": "1.1.1.1", "count": 2, "first_seen": "10:00:00", "last_seen": "11:00:00"}]
        assert (await db.sessions_of("t", "1.1.1.1", 30, 10))[0][0]["remote_port"] == 5
        assert not times.exists() and not sessions.exists()
        db.close()
    asyncio.run(body())

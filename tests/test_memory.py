import json
from types import SimpleNamespace

import pytest

from agent import memory
from agent.storage import connection, initialize
from agent.tasks import Tasks
from agent.tools import Result


TARGET = "host:22 SHA256:test"


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "memory.db"
    initialize(path)
    for _ in range(3):
        Tasks(path).ask("Проверка")
    with connection(path, write=True) as db:
        yield db


def test_isolation_ttl_and_refresh(db):
    for task, name in [(1, "debian"), (2, "ubuntu")]:
        result = Result(0, f"ID={name}\npassword=hidden123", "", False)
        memory.observe(db, TARGET, task, "os", result)
    assert db.execute("SELECT count(*) FROM memory").fetchone()[0] == 1
    for target in (None, "other:22 SHA256:test", "host:23 SHA256:test", "host:22 SHA256:new"):
        assert not memory.recall(db, target, 3, "ОС")
    assert not memory.recall(db, TARGET, 2, "ОС")
    hint, = memory.recall(db, TARGET, 3, "ОС")
    assert hint["facts"] == {"os": "ubuntu"} and hint["source_task"] == 2
    db.execute("UPDATE memory SET updated_at=datetime('now','-8 days')")
    assert not memory.recall(db, TARGET, 3, "ОС")
    memory.observe(db, TARGET, 2, "os", result)
    assert memory.recall(db, TARGET, 3, "ОС")


def test_only_safe_facts(db):
    for code, text, cut in [(0, "ID=ubuntu", True), (1, "ID=ubuntu", False),
                            (0, "ID=sk-abcdefghijk", False), (0, "ID=secret", False)]:
        memory.observe(db, TARGET, 1, "os", Result(code, text, "", cut))
    assert not db.execute("SELECT * FROM memory").fetchall()
    for key, value in [("legacy", "systemd"), ("v1/data/a", '{"table":"token=hidden123"}'),
                       ("v1/system/b", "invalid"), ("v1/service/c", '{"service":"sk-abcdefghijk"}')]:
        db.execute("INSERT INTO memory(server_id,key,value,source_task) VALUES (?,?,?,1)", (TARGET,key,value))
    assert not memory.recall(db, TARGET, 2, "проверка")


def test_data_budget_and_dedup(db):
    for i in range(20):
        change = dict(database="db", table="t" + str(i) + "a"*50, kind="credit",
                      ledger="transactions", rows=[{"id": 555, "name": "hidden123"}])
        plan = SimpleNamespace(operation=None, change=json.dumps(change))
        for task in (1, 2):
            memory.outcome(db, task, TARGET, plan, "verified")
    rows = db.execute("SELECT value FROM memory").fetchall()
    assert len(rows) == 20 and all("hidden123" not in row[0] and "555" not in row[0] for row in rows)
    hints = memory.recall(db, TARGET, 3, "Начисли бонусы")
    assert 0 < len(hints) <= memory.MAX_ITEMS
    assert len(json.dumps(hints).encode()) <= memory.MAX_BYTES
    assert all(h["source_task"] == 2 and h["facts"]["method"] == "ledger" for h in hints)
    assert not memory.recall(db, TARGET, 3, "Проверь сайт")


def test_replace_route_and_discard_ambiguous(db):
    result = Result(0, "", "", False)
    for task, name in [(1, "old"), (2, "new")]:
        found = {"supervisor:"+name: {"proof":{"launcher":"uvicorn"}, "web":{"port":9443,"scheme":"https"}}}
        memory.observe(db, TARGET, task, "discover_services", result, found)
    hint, = memory.recall(db, TARGET, 3, "сайт")
    assert hint["facts"]["service"] == "new"
    memory.observe(db, TARGET, 3, "discover_services", result)
    assert not memory.recall(db, TARGET, 4, "сайт")

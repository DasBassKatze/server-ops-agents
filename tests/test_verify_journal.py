"""Независимая сверка и границы надёжности журнала."""
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent import journal, pgverify
from agent.orchestrator import Orchestrator
from agent.storage import connection, initialize
from agent.tasks import Tasks
from agent.tools import Diagnostics, SSHConfig
from agent.tools.ssh import Result


@pytest.fixture
def audit(tmp_path, monkeypatch):
    path = tmp_path / "tasks.db"
    initialize(path)
    monkeypatch.setattr(journal, "DATABASE", path)
    monkeypatch.setattr(journal, "JOURNAL", tmp_path / "journal.jsonl")
    task = Tasks(path).ask("Проверить сервер")
    return Diagnostics(task, SSHConfig("test", "ops", tmp_path / "key"), path=path)


def events():
    data = journal.JOURNAL.read_text()
    assert "secret123" not in data
    return [e for e in map(json.loads, data.splitlines()) if "details" in e]


@pytest.mark.parametrize("code", [0, 3])
def test_intent_durable_before_send(audit, monkeypatch, code):
    def send(*args):
        intent, = events()
        assert intent["type"] == "result" and intent["details"]["phase"] == "intent"
        assert "exit_code" not in intent
        return Result(code, "", "", False)

    monkeypatch.setattr("agent.tools.ssh._exchange", send)
    audit.run("os")
    Orchestrator(audit.path).recover()
    intent, result = events()
    assert result["type"] == "command" and result["exit_code"] == code
    assert result["content"] == intent["content"]
    assert result["details"]["phase"] == "completed"
    assert result["details"]["command_id"] == intent["details"]["command_id"]


def test_no_send_on_journal_failure(audit, monkeypatch):
    send = Mock()
    monkeypatch.setattr("agent.tools.ssh._exchange", send)
    monkeypatch.setattr(journal.os, "fsync", Mock(side_effect=OSError))
    with pytest.raises(OSError):
        audit.run("os")
    send.assert_not_called()


def test_recover_orphan_twice(audit):
    journal.CommandAudit(audit.path, audit.task, "ops", "token=secret123").start()
    # Процесс погиб, finally не исполнился. Второй старт не создаёт ещё один результат.
    for _ in range(2):
        initialize(audit.path)
        worker = Orchestrator(audit.path, ops=Mock())
        worker.recover()
        assert not worker.step()
        journal.Journal(audit.path, journal.JOURNAL).flush()
    intent, result = events()
    assert intent["details"]["command_id"] == result["details"]["command_id"]
    assert result["type"] == "result" and result["details"]["phase"] == "unknown"
    assert "exit_code" not in result
    assert Tasks(audit.path).status(audit.task)[0]["state"] == "failed"
    with connection(audit.path) as db:
        assert not db.execute("SELECT * FROM pending_commands").fetchall()


def test_old_plan_without_baseline():
    query = Mock()
    assert not pgverify.verify(query, 1, SimpleNamespace(change="{}")).passed
    query.assert_not_called()


@pytest.mark.parametrize("field,bad", [
    ("rows", [[1, 21], [2, 39]]), ("rows", [[1, 20], [1, 20]]),
    ("rows", [[True, 20], [2, 40]]), ("rows", [[1, 20]]),
    ("entries", [["a", 2, 10, "approved bonus"], ["b", 1, 10, "approved bonus"]]),
    ("entries", [["a", 1, 10, "approved bonus"], ["a", 1, 10, "approved bonus"]]),
    ("entries", [["a", 1, 10, "approved bonus"], ["b", 2, 10, "other"]]),
    ("entries", [["a", 1, 10, "approved bonus"], ["b", 2, 11, "approved bonus"]]),
    ("preserved", {"orders": "other"}), ("linked", True),
])
def test_verify_rejects_mismatch(field, bad):
    c = dict(kind="credit", rows=[dict(id=1, balance=10), dict(id=2, balance=30)],
             balance="balance", ids=[1, 2], amount=10, ledger="ledger", operations=["a", "b"],
             verification={"orders": "hash"}, after="ignored")
    actual = dict(rows=[[2, 40], [1, 20]], preserved=c["verification"], linked=False,
                  entries=[["a", 1, 10, "approved bonus"], ["b", 2, 10, "approved bonus"]])
    assert pgverify.compare(c, 2, actual).passed
    actual[field] = bad
    assert not pgverify.compare(c, 2, actual).passed


def test_verify_delete():
    c = dict(kind="delete", rows=[{"id": 7, "_linked": False}], verification={"users": "hash"})
    actual = dict(rows=[], entries=[], preserved=c["verification"], linked=False)
    assert pgverify.compare(c, 1, actual).passed
    for extra in (dict(rows=[[7, None]]), dict(linked=True), dict(preserved={}), dict(entries=[[1]])):
        assert not pgverify.compare(c, 1, actual | extra).passed

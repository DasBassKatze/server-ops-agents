import json
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from agent.cli import run
from agent.journal import Journal, record
from agent.models import Conflict, Plan, Question, State, Verdict, check_transition
from agent.orchestrator import Orchestrator
from agent.storage import connection, initialize
from agent.tasks import Tasks


@pytest.fixture
def path(tmp_path):
    db = tmp_path / "test.sqlite3"
    initialize(db)
    return db


@pytest.fixture
def cli(path, capsys):
    def invoke(command, *args, code=0):
        result = run(command, list(map(str, args)), path)
        out, err = capsys.readouterr()
        assert result == code, err
        if code:
            assert not out and err
        else:
            assert not err
        return out.strip()
    return invoke


class Scenario:
    """Все тестовые ответы и действия находятся вне рабочего образа."""
    def __init__(self):
        self.answer = Plan("причина", "начислить", "ошибка баланса", "host-1", "v1",
                           "сверить историю", True, 1, ("id=5",), "восстановить")
        self.snapshot = "v1"
        self.backup = "backup-1"
        self.calls = []
        self.verdict = Verdict(True, "Результат подтверждён")

    def investigate(self, task, request, history):
        self.history = history
        return self.answer

    def fingerprint(self, plan):
        return self.snapshot

    def verified_backup(self, plan):
        self.calls.append("backup")
        return self.backup

    def execute(self, plan):
        self.calls.append("execute")
        assert plan == self.answer
        return "выполнено"

    def check(self, task, request, plan):
        self.calls.append("verify")
        return self.verdict

    def worker(self, path, **options):
        return Orchestrator(path, ops=self, data_executor=self, verify=self, **options)


def test_cli_no_agent(cli, path):
    assert cli("status") == "[]"
    assert cli("ask", "текст задачи") == "1"
    assert not Orchestrator(path).step()
    row, = json.loads(cli("status", 1))
    assert set(row) == {"id", "state", "message"}
    assert row["id"] == "1" and row["state"] == "investigating" and row["message"]
    assert cli("status", 999) == "[]"
    for command, args in [("approve", [1]), ("reject", [1, "нет"]), ("reply", [1, "да"]),
                          ("ask", [" "]), ("approve", [0]), ("approve", [99]),
                          ("status", ["abc"]), ("ask", []), ("reject", [1])]:
        cli(command, *args, code=2)


def test_transitions():
    allowed = {
        "investigating": {"awaiting_approval", "awaiting_reply", "verifying", "failed"},
        "awaiting_approval": {"executing", "investigating", "failed"},
        "awaiting_reply": {"investigating", "failed"},
        "executing": {"verifying", "investigating", "failed"},
        "verifying": {"done", "investigating", "failed"},
        "done": set(), "failed": set(),
    }
    assert set(State) == set(allowed)
    for start in State:
        for end in State:
            if end in allowed[start]:
                check_transition(start, end)
            else:
                with pytest.raises(Conflict):
                    check_transition(start, end)


def test_dialog_and_restarts(cli, path):
    s = Scenario()
    plan = s.answer
    s.answer = Question("Кому начислить?")
    task = cli("ask", "Начисли бонусы")
    def state():
        return json.loads(cli("status", task))[0]["state"]
    def restart():
        initialize(path)
        worker = s.worker(path)
        worker.recover()
        return worker
    restart().step()
    assert state() == "awaiting_reply"
    cli("approve", task, code=2)
    cli("reply", task, "  ", code=2)
    cli("reply", task, "id=5")
    cli("reply", task, "повтор", code=2)
    s.answer = plan
    restart().step()
    assert s.history[-1]["content"] == "id=5"
    assert state() == "awaiting_approval"
    assert not restart().step()
    cli("reject", task, "уточни риски")
    cli("reject", task, "повтор", code=2)
    assert state() == "investigating"
    restart().step()
    assert s.history[-1]["content"] == "уточни риски"
    assert "№2" in cli("status", task)
    cli("approve", task)
    cli("approve", task, code=2)
    cli("reject", task, "нет", code=2)
    assert state() == "executing" and not s.calls
    restart().step()
    assert state() == "verifying"
    restart().step()
    assert state() == "done"
    assert not restart().step()
    assert s.calls == ["backup", "execute", "verify"]
    with connection(path) as db:
        rows = db.execute("SELECT version,digest,decision FROM decisions ORDER BY version").fetchall()
        assert [r["decision"] for r in rows] == ["rejection", "approval"]
        assert rows[0]["digest"] != rows[1]["digest"]
        assert db.execute("SELECT backup_ref FROM operations").fetchone()[0] == s.backup
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE plans SET body='{}'")


def test_verify_blocks_duplicate_data_plan(cli, path):
    s = Scenario()
    worker = s.worker(path)
    task = cli("ask", "задача")
    worker.step()
    cli("approve", task)
    worker.step()
    s.verdict = Verdict(False, "Проверка не пройдена")
    worker.step()
    assert "investigating" in cli("status")
    worker.step()
    assert "failed" in cli("status")
    cli("approve", task, code=2)
    assert not worker.step() and s.calls.count("execute") == 1


@pytest.mark.parametrize("reason", ["expired", "changed", "no_backup", "missing_approval", "invalid_verdict"])
def test_blocks_unsafe_steps(reason, cli, path):
    task = cli("ask", "задание")
    s = Scenario()
    worker = s.worker(path, ttl=0 if reason == "expired" else 900)
    worker.step()
    if reason == "expired":
        cli("approve", task, code=2)
    else:
        if reason == "missing_approval":
            with connection(path, write=True) as db:
                db.execute("UPDATE tasks SET state='executing'")
        else:
            cli("approve", task)
        if reason == "changed":
            s.snapshot = "v2"
        if reason == "no_backup":
            s.backup = ""
        worker.step()
    if reason == "invalid_verdict":
        s.verdict = Verdict("false", "неверный тип")
        worker.step()
    else:
        assert "execute" not in s.calls
    expected = "investigating" if reason in ("expired", "changed") else "failed"
    assert expected in cli("status")


def test_unknown_result_is_not_replayed(cli, path):
    s = Scenario()
    worker = s.worker(path)
    task = cli("ask", "задание")
    worker.step()
    cli("approve", task)

    def interrupted(plan):
        s.calls.append("interrupt")
        raise SystemExit

    s.execute = interrupted
    with pytest.raises(SystemExit):
        worker.step()
    restored = s.worker(path)
    restored.recover()
    assert not restored.step()
    assert "failed" in cli("status") and s.calls == ["backup", "interrupt"]
    with connection(path) as db:
        assert db.execute("SELECT state FROM operations").fetchone()[0] == "unknown"


def test_invalid_plan():
    with pytest.raises(Conflict):
        Plan("a", "b", "c", "target", "snapshot", "check", data_change=True)


def test_journal_recovery(path, tmp_path):
    file = tmp_path / "journal.jsonl"
    log = Journal(path, file)
    tasks = Tasks(path)
    task = tasks.ask('задача\n"тест"')
    with connection(path, write=True) as db:
        record(db, task, "ops", "command", "проверка", exit_code=3)
    with pytest.raises(sqlite3.IntegrityError), connection(path, write=True) as db:
        record(db, task, "system", "result", "откат")
        record(db, task, "ops", "command", "нет кода")
    log.flush()
    events = [json.loads(line) for line in file.read_text().splitlines()]
    assert len(events) == 2 and events[1]["exit_code"] == 3
    assert events[0]["task"] == "1" and events[0]["type"] == "task"
    assert events[0]["actor"] == "human" and events[0]["ts"].endswith("Z")
    with file.open("ab") as output:
        output.write(b'{"id": 3, "ts":')
    tasks.ask("после сбоя")
    Journal(path, file).flush()
    original = file.read_bytes()
    assert len(original.splitlines()) == 3
    file.unlink()
    while log.flush():
        pass
    assert file.read_bytes() == original


def test_concurrent_cli_and_worker(path, tmp_path):
    def invoke(*args):
        return subprocess.run(
            [sys.executable, "-c",
             "from agent.cli import run; import sys; sys.exit(run(sys.argv[2], sys.argv[3:], sys.argv[1]))",
             str(path), *args], capture_output=True, text=True, timeout=15,
        )
    log = Journal(path, tmp_path / "journal.jsonl")
    with ThreadPoolExecutor(8) as pool:
        futures = [pool.submit(invoke, "ask", f"задача {n}") for n in range(24)]
        while not all(f.done() for f in futures):
            log.flush()
            assert isinstance(json.loads(invoke("status").stdout), list)
        assert sorted(int(f.result().stdout) for f in futures) == list(range(1, 25))
        Scenario().worker(path).step()
        results = list(pool.map(lambda _: invoke("approve", "1"), range(8)))
    assert sorted(r.returncode for r in results) == [0] + [2]*7
    log.flush()
    events = [json.loads(line) for line in log.file.read_text().splitlines()]
    assert len(events) == 26 and len({e["id"] for e in events}) == 26
    with connection(path) as db:
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not db.execute("PRAGMA foreign_key_check").fetchall()


def test_old_journal_survives_loss_of_database(path, tmp_path):
    file = tmp_path / "journal.jsonl"
    original = b'{"id": 81}\n'
    file.write_bytes(original)
    log = Journal(path, file)
    while log.flush():
        pass
    assert file.read_bytes() == b""
    archive, = tmp_path.glob("journal.*.jsonl")
    assert archive.read_bytes() == original


def test_expired_after_approval(cli, path, monkeypatch):
    s = Scenario()
    worker = s.worker(path)
    task = cli("ask", "задание")
    worker.step()
    cli("approve", task)
    monkeypatch.setattr("agent.orchestrator.time.time", lambda: 10**12)
    worker.step()
    assert "investigating" in cli("status") and not s.calls


def test_changed_during_backup(cli, path):
    s = Scenario()
    worker = s.worker(path)
    task = cli("ask", "задание")
    worker.step()
    cli("approve", task)

    def backup(plan):
        s.snapshot = "v2"
        return "backup-2"

    s.verified_backup = backup
    worker.step()
    assert "investigating" in cli("status") and "execute" not in s.calls


def test_exception_and_next_task(cli, path):
    s = Scenario()
    worker = s.worker(path)
    task = cli("ask", "задание")
    worker.step()
    cli("approve", task)

    def broken(plan):
        raise OSError("чувствительные подробности")

    s.execute = broken
    worker.step()
    assert "failed" in cli("status") and "подробности" not in cli("status")
    cli("ask", "следующая задача")
    worker.step()
    assert "awaiting_approval" in cli("status", 2)


def test_multiple_batches_and_memory(path, tmp_path):
    task = Tasks(path).ask("задание")
    with connection(path, write=True) as db:
        db.execute("INSERT INTO memory(server_id,key,value,source_task) VALUES (?,?,?,?)",
                   ("host", "manager", "systemd", task))
        for i in range(210):
            record(db, task, "system", "result", str(i))
    file = tmp_path / "journal.jsonl"
    assert Journal(path, file).flush()
    initialize(path)
    log = Journal(path, file)
    while log.flush():
        pass
    assert [json.loads(line)["id"] for line in file.read_text().splitlines()] == list(range(1,212))
    with connection(path) as db:
        assert db.execute("SELECT value FROM memory WHERE server_id='host'").fetchone()[0] == "systemd"

"""Сбои на границе SQLite и PostgreSQL. Отправка записи проходит через реальный claim."""
import json
from unittest.mock import Mock

import pytest

from agent.journal import CommandAudit
from agent.models import Conflict, Plan, Verdict
from agent.orchestrator import Orchestrator
from agent.pgexecutor import Postgres
from agent.storage import connection, initialize
from agent.tasks import Tasks, check_replay
from agent.tools import SSHConfig


@pytest.fixture
def scenario(tmp_path):
    path = tmp_path / "tasks.db"
    initialize(path)
    config = SSHConfig("target", "ops", tmp_path / "key")
    pg = Postgres(config, path)
    pg.backup = Mock(return_value="test.sql")
    ops, verify = Mock(), Mock()
    verify.check.return_value = Verdict(True, "Подтверждено")
    tasks = Tasks(path)

    def start(kind="credit"):
        task = tasks.ask(kind)
        change = dict(database="shop", table="accounts", tables=["accounts"], kind=kind,
                      rows=[{"id": 1}], verification={"tables":{}}, before="1"*64, after="2"*64, amount=10, balance="balance")
        plan = Plan("test",kind,"risk","target","test","test",True,1,("example",),"restore",
                    change=json.dumps(change))
        ops.investigate.return_value = plan
        w = Orchestrator(path, ops=ops, postgres=pg, verify=verify)
        assert w.step()
        tasks.approve(task)
        return w, task, plan

    return start, pg, tasks, ops, verify


@pytest.mark.parametrize("kind", ["credit", "delete"])
@pytest.mark.parametrize("result", ["expected", "different", "original", "unavailable"])
@pytest.mark.parametrize("crash", [False, True])
def test_lost_commit(scenario, kind, result, crash):
    start, pg, tasks, ops, verify = scenario
    worker, task, plan = start(kind)
    writes = []

    def query(t, target, database, sql, *, claim=None, **kw):
        if claim:
            claim()
            audit = CommandAudit(pg.path, task, "ops", "psql")
            audit.start()
            writes.append(sql)
            if crash:
                raise SystemExit
            audit.finish(None)
            raise EOFError
        if "SELECT CASE WHEN" in sql:
            assert "'expected'" in sql and "'original'" in sql
            if result == "unavailable":
                raise TimeoutError
            return result
        return "t"

    pg.query = query
    if crash:
        with pytest.raises(SystemExit):
            worker.step()
    else:
        assert worker.step()
    worker = Orchestrator(pg.path, ops=ops, postgres=pg, verify=verify)
    worker.recover()
    worker.recover()
    with connection(pg.path) as db:
        pair = db.execute("SELECT details,exit_code FROM events WHERE "
                          "json_extract(details,'$.command_id') IS NOT NULL ORDER BY id").fetchall()
        details = [json.loads(e["details"]) for e in pair]
        assert [d["phase"] for d in details] == ["intent", "unknown"]
        assert details[0]["command_id"] == details[1]["command_id"]
        assert all(e["exit_code"] is None for e in pair)
    assert tasks.status(task)[0]["state"] == "verifying"
    assert worker.step() and not worker.step()
    assert tasks.status(task)[0]["state"] == ("done" if result == "expected" else "failed")
    assert len(writes) == pg.backup.call_count == ops.investigate.call_count == 1
    assert verify.check.call_count == int(result == "expected")
    with connection(pg.path) as db:
        with pytest.raises(Conflict):
            check_replay(db, task, plan)
        assert db.execute("SELECT state FROM operations").fetchone()[0] == (
            "completed" if result == "expected" else "unknown")


@pytest.mark.parametrize("kind", ["delete", "credit"])
@pytest.mark.parametrize("result", ["expected", "different"])
def test_negative_verify_bounded(scenario, kind, result):
    start, pg, tasks, ops, verify = scenario
    worker, task, plan = start(kind)
    verify.check.return_value = Verdict(False, "Расхождение")

    def query(*args, claim=None, **kw):
        if claim:
            claim()
            return "APPLIED"
        return "t"

    pg.query = query
    pg.reconcile = Mock(return_value=result)
    assert worker.step() and worker.step()
    assert tasks.status(task)[0]["state"] == "investigating"
    assert worker.step()
    if result == "expected":
        assert worker.step()
    assert not worker.step()
    assert tasks.status(task)[0]["state"] == "failed"
    assert ops.investigate.call_count == pg.backup.call_count == 1
    pg.reconcile.assert_called_once_with(task, plan)
    with pytest.raises(Conflict):
        tasks.approve(task)


def test_confirmed_rollback_allows_new_version(scenario):
    start, pg, tasks, ops, verify = scenario
    worker, task, plan = start()
    responses = iter(["STALE", "APPLIED"])

    def query(*args, claim=None, **kw):
        if claim:
            claim()
            return next(responses)
        return "t"

    pg.query = query
    assert worker.step() and worker.step()
    assert tasks.status(task)[0]["state"] == "awaiting_approval"
    assert not worker.step()
    tasks.approve(task)
    assert worker.step() and worker.step()
    assert tasks.status(task)[0]["state"] == "done"


def test_old_second_version_blocked_at_approval_and_at_execution(scenario):
    from agent.models import digest
    start, pg, tasks, ops, verify = scenario
    worker, task, plan = start()
    with connection(pg.path, write=True) as db:
        db.execute("INSERT INTO operations(task,version,state,result) VALUES (?,1,'completed','COMMIT')", (task,))
        body = plan.serialize()
        expires = 4_000_000_000
        token = digest(task, 2, body, expires)
        db.execute("INSERT INTO plans(task,version,body,digest,expires_at) VALUES (?,2,?,?,?)",
                   (task, body, token, expires))
        db.execute("UPDATE tasks SET version=2,state='awaiting_approval' WHERE id=?", (task,))
    with pytest.raises(Conflict, match="отдельная задача"):
        tasks.approve(task)
    with connection(pg.path, write=True) as db:
        db.execute("INSERT INTO decisions(task,version,digest,decision,reason) VALUES (?,2,?,'approval','test')",
                   (task, token))
        db.execute("UPDATE tasks SET state='executing' WHERE id=?", (task,))
    pg.query = Mock()
    with pytest.raises(Conflict, match="отдельная задача"):
        pg.execute(task, 2, plan)
    assert worker.step() and tasks.status(task)[0]["state"] == "failed"
    pg.query.assert_not_called()
    pg.backup.assert_not_called()

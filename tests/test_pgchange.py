import os
import json
from pathlib import Path
from unittest.mock import Mock
import pytest

from agent import memory, pgchange as sql
from agent.models import Conflict, Plan, Question, Verdict
from agent.llm import Limits
from agent.ops import OpsAgent
from agent.orchestrator import Orchestrator
from agent.pgexecutor import Postgres
from agent.storage import connection, initialize
from agent.tasks import Tasks
from agent.tools import SSHConfig
from agent.verify import VerifyAgent


CREDIT = dict(kind="credit", amount=10, balance="bonus_balance", ids=[1,2])
DELETE = dict(kind="delete", unlinked=True)
DB = "ops_tmp_6814"


@pytest.mark.parametrize("spec", [
    CREDIT | {"amount": 0}, CREDIT | {"amount": True}, CREDIT | {"ids":[1,1]},
    CREDIT | {"ids":["1);DELETE FROM users"]}, CREDIT | {"balance":"id"},
    CREDIT | {"amount":-1}, CREDIT | {"sql":"select 1"}, DELETE | {"unlinked":1},
    DELETE | {"where":"true"}, {"kind":"drop"},
])
def test_bad_spec(spec):
    meta = {"users":dict(ok=True, pk="id", cols={"id":23,"bonus_balance":20}, constraints=["PRIMARY KEY (id)"],
                         triggers=None, refs=None)}
    with pytest.raises(sql.Unclear):
        sql.specification("app","users",spec,meta)


@pytest.mark.skipif(not os.getenv("PG_TEST_KEY"),reason="Нужна временная копия БД")
def test_real(tmp_path, monkeypatch):
    path = tmp_path / "test.db"
    initialize(path)
    config = SSHConfig("target","ops",Path("/run/lab-client/id_ed25519"))
    with connection(path,write=True) as db:
        db.execute("INSERT INTO ssh_hosts(host,port,fingerprint) VALUES ('target',22,?)",(os.environ["PG_TEST_KEY"],))
    target = "target:22 "+os.environ["PG_TEST_KEY"]
    pg = Postgres(config,path)
    ops = Mock()
    worker = Orchestrator(path,ops=ops,postgres=pg,verify=VerifyAgent(config,path))
    tasks = Tasks(path)

    def prepare(spec, name="users"):
        task = tasks.ask("Тест копии")
        plan = Plan("тест","тест","риск",target,"tmp","баланс",True,1,("пример",),"дамп")
        preview = dict(database=DB,table=name,equals={"is_test":True},columns=["id"])
        ops.investigate.return_value = pg.prepare(task,plan,spec,preview)
        assert worker.step()
        assert tasks.status(task)[0]["state"]=="awaiting_approval"
        tasks.approve(task)
        return task

    def execute(task):
        assert worker.step()
        print(tasks.status(task))
        assert tasks.status(task)[0]["state"]=="verifying"
        # Проверяем исходный план с его UUID даже после отказа Verify.
        with monkeypatch.context() as patch:
            patch.setattr(worker.verify, "check", Mock(return_value=Verdict(False, "Сбой проверки")))
            assert worker.step() and tasks.status(task)[0]["state"] == "investigating"
        assert worker.step() and tasks.status(task)[0]["state"] == "verifying"
        with monkeypatch.context() as patch:
            for name in ("matches", "digest_tables", "ledger_test"):
                patch.setattr(sql, name, Mock(side_effect=AssertionError(name)))
            assert worker.step()
        print(tasks.status(task))
        assert tasks.status(task)[0]["state"]=="done"
        with connection(path) as db:
            print(db.execute("SELECT backup_ref FROM operations WHERE task=?",(task,)).fetchone()[0])

    # Настоящий цикл Ops, только ответы модели заданы тестом.
    def call(i, name, args):
        return {"id":str(i),"type":"function","function":{"name":name,"arguments":json.dumps(args)}}
    client = Mock(path=path, limits=Limits())
    rel = {"database":DB,"table":"users"}
    proposal = dict(kind="data",selection_id=5,mutation=CREDIT,diagnosis="Бонусы",action="Начислить",
                    rationale="По списку",risk="Повтор",rollback="Дамп",check="Сверка",
                    evidence=[dict(observation=1,quote="bonus_balance"),dict(observation=5,quote="__matched")])
    client.complete.side_effect = [
        {"tool_calls":[call(i,n,rel) for i,n in enumerate(("columns","constraints","foreign_keys","triggers"),1)]},
        {"tool_calls":[call(5,"preview",dict(rel,columns=["id","bonus_balance"],equals={"id":1}))]},
        {"tool_calls":[call(6,"submit_plan",proposal)]},
    ]
    worker.ops = OpsAgent(client,config)
    task = tasks.ask("Начисли по 10 для 1 и 2")
    assert worker.step()
    assert tasks.status(task)[0]["state"]=="awaiting_approval", tasks.status(task)
    tasks.approve(task)
    execute(task)
    with connection(path) as db:
        approved = Plan.load(db.execute("SELECT body FROM plans WHERE task=?", (task,)).fetchone()[0])
    # Подмена получателя не меняет ни сумму, ни количество записей.
    op_id = json.loads(approved.change)["operations"][0]
    for recipient in (2, 1):
        cmd = (f"sudo -n -u postgres -- psql -X -d {DB} -c "
               f"\"UPDATE bonus_transactions SET user_id={recipient} WHERE operation_id='{op_id}'\"")
        assert pg.remote(task, target, cmd, cmd).exit_code == 0
        assert worker.verify.check(task, "", approved).passed == (recipient == 1)
    worker.ops = ops
    with pytest.raises(sql.Unclear):
        pg.prepare(task,Plan("x","x","x",target,"tmp","x"),DELETE|{"unlinked":False},
                   dict(database=DB,table="users",equals={"is_test":True},columns=["id"]))
    task = prepare(DELETE)
    assert ops.investigate.return_value.count == 10
    execute(task)
    cmd = (f"sudo -n -u postgres -- psql -X -d {DB} -c "
           "\"UPDATE orders SET amount=amount+1 WHERE id=(SELECT min(id) FROM orders)\"")
    assert pg.remote(task, target, cmd, cmd).exit_code == 0
    assert not worker.verify.check(task, "", ops.investigate.return_value).passed
    with connection(path) as db:
        for request, method in (("Удалить пользователей", "delete"), ("Начислить бонусы", "ledger")):
            hints = memory.recall(db, target, task + 1, request)
            assert {h["facts"]["outcome"] for h in hints} == {"verified", "unconfirmed"}
            item, = [h for h in hints if h["facts"]["outcome"] == "verified"]
            assert item["facts"] == dict(database=DB, table="users", method=method,
                                        verb="delete" if method == "delete" else "credit", outcome="verified")


@pytest.mark.skipif(not os.getenv("PG_TEST_KEY"),reason="Нужна временная БД прямых начислений")
def test_real_direct(tmp_path, monkeypatch):
    path = tmp_path / "direct.db"
    initialize(path)
    config = SSHConfig("target","ops",Path("/run/lab-client/id_ed25519"))
    with connection(path,write=True) as db:
        db.execute("INSERT INTO ssh_hosts(host,port,fingerprint) VALUES ('target',22,?)",(os.environ["PG_TEST_KEY"],))
    target = "target:22 "+os.environ["PG_TEST_KEY"]
    pg = Postgres(config,path)
    ops = Mock()
    worker = Orchestrator(path,ops=ops,postgres=pg,verify=VerifyAgent(config,path))
    tasks = Tasks(path)
    database = "ops_direct_6814"
    preview = dict(database=database,table="accounts",equals={"id":1},columns=["id","balance"])

    def approve():
        task = tasks.ask("Начисли по 10 для 1 и 2")
        plan = Plan("тест","тест","риск",target,"tmp","баланс",True,1,("пример",),"дамп")
        ops.investigate.return_value = pg.prepare(task,plan,CREDIT|{"balance":"balance"},preview)
        assert worker.step()
        tasks.approve(task)
        return task

    task = approve()
    assert worker.step() and worker.step()
    assert tasks.status(task)[0]["state"]=="done"
    assert pg.query(task,target,database,"SELECT sum(balance) FROM accounts")=="110"
    old = ops.investigate.return_value
    task = approve()
    backup = pg.backup

    def concurrent(*args):
        ref = backup(*args)
        cmd = "sudo -n -u postgres -- psql -X -d ops_direct_6814 -c 'UPDATE accounts SET balance=51 WHERE id=3'"
        assert pg.remote(task,target,cmd,cmd).exit_code == 0
        return ref

    monkeypatch.setattr(pg,"backup",concurrent)
    assert worker.step()
    assert tasks.status(task)[0]["state"] == "investigating"
    assert pg.query(task,target,database,"SELECT sum(balance) FROM accounts")=="111"
    assert not VerifyAgent(config,path).check(task,"",old).passed
    with connection(path) as db:
        assert db.execute("SELECT result FROM operations WHERE task=?",(task,)).fetchone()[0]=="ROLLBACK"
        hints = memory.recall(db, target, task + 1, "Начисли бонусы")
        assert [h["facts"]["outcome"] for h in hints] == ["rollback", "verified"]
        assert all(h["facts"]["method"] == "direct" for h in hints)
    print("Контрольное начисление +20, конкурентная запись +1, повторное начисление отменено")

    # Аудит. Исходная сумма 111, после COMMIT 131. При ошибке Verify запрещаем повтор.
    monkeypatch.setattr(pg, "backup", backup)
    ops.investigate.return_value = Question("Уточните условия отменённой операции")
    assert worker.step() and tasks.status(task)[0]["state"] == "awaiting_reply"
    task = approve()
    assert worker.step()
    with monkeypatch.context() as patch:
        patch.setattr(worker.verify, "check", Mock(return_value=Verdict(False, "Ошибка Verify")))
        assert worker.step()
    assert tasks.status(task)[0]["state"] == "investigating"
    assert pg.query(task, target, database, "SELECT sum(balance) FROM accounts") == "131"
    worker = Orchestrator(path, ops=ops, postgres=pg, verify=VerifyAgent(config, path))
    worker.recover()
    assert worker.step() and tasks.status(task)[0]["state"] == "verifying"
    with pytest.raises(Conflict):
        tasks.approve(task)
    assert worker.step() and tasks.status(task)[0]["state"] == "done"
    assert pg.query(task, target, database, "SELECT sum(balance) FROM accounts") == "131"
    with connection(path) as db:
        assert db.execute("SELECT COUNT(*) FROM operations WHERE task=?", (task,)).fetchone()[0] == 1
    task = approve()
    assert worker.step() and worker.step() and tasks.status(task)[0]["state"] == "done"
    assert pg.query(task, target, database, "SELECT sum(balance) FROM accounts") == "151"
    print("Сумма 111 → 131 → 131 после сверки → 151 в новой задаче")


def test_unknown_trigger_and_ambiguous_balance():
    info = dict(ok=True,pk="id",cols={"id":23,"bonus_balance":20,"points":20},
                constraints=["PRIMARY KEY (id)"],triggers=None,refs=None)
    with pytest.raises(sql.Unclear,match="несколько"):
        sql.specification("shop","users",CREDIT,{"users":info})
    del info["cols"]["points"]
    info["refs"] = [["history","user_id",1,"id"]]
    history = dict(info,refs=None,triggers=[["O",5,"AFTER INSERT","unknown",False,None,"plpgsql"]])
    with pytest.raises(sql.Unclear,match="пересчёта"):
        sql.specification("shop","users",CREDIT,{"users":info,"history":history})


@pytest.mark.parametrize("value",["' OR TRUE --","x; DROP TABLE users",None,{},["x"]])
def test_bad_filter(value):
    with pytest.raises(sql.Unclear):
        sql.predicate(dict(kind="delete",equals={"id":value}))


def test_backup_failure_prevents_write(tmp_path,monkeypatch):
    from agent.llm import OpsError
    path = tmp_path / "test.db"
    initialize(path)
    config = SSHConfig("target","ops",Path("/tmp/key"))
    pg = Postgres(config,path)
    ops = Mock()
    change = dict(database="shop",table="users",tables=["users"],kind="delete",rows=[{"id":1}],
                  verification={"tables":{}}, before="1"*64,after="2"*64)
    ops.investigate.return_value = Plan("test","delete","loss","target","test","test",True,1,
                                       ("example",),"restore",change=json.dumps(change))
    tasks = Tasks(path)
    task = tasks.ask("test")
    worker = Orchestrator(path,ops=ops,postgres=pg,verify=VerifyAgent(config,path))
    worker.step()
    tasks.approve(task)
    monkeypatch.setattr(pg,"query",Mock(return_value="t"))
    monkeypatch.setattr(pg,"backup",Mock(side_effect=OpsError("Ошибка бэкапа")))
    worker.step()
    assert tasks.status()[0]["state"]=="failed" and pg.query.call_count==1
    with connection(path) as db:
        assert not db.execute("SELECT * FROM operations").fetchall()


def test_full_dependency_counts_and_overlapping_keys():
    change = dict(refs=[("orders", "owner"), ("points", "account")], unlinked=True)
    snap = dict(matched=202, linked=200, by_fk=[190, 170],
                rows=[dict(id=i, _linked=False) for i in (201, 202)])
    diagnosis, report = sql.deletion_report(change, snap, 2, [202, 201])
    assert report == dict(matched=202, linked=200, by_fk=[190, 170], eligible=2)
    assert "без ссылок 2." in diagnosis
    with pytest.raises(sql.Unclear, match="связанные"):
        sql.deletion_report(change | {"unlinked": False}, snap)
    for count, ids in [(1, None), (True, None), (2, [201, 201]), (2, [201, 203]), (2, ["201", "202"])]:
        with pytest.raises(sql.Unclear):
            sql.deletion_report(change, snap, count, ids)


@pytest.mark.parametrize("bad", [
    {"matched": 1}, {"linked": 2}, {"by_fk": []}, {"by_fk": [0]},
    {"by_fk": [True]}, {"rows": []}, {"rows": [{"id": 2, "_linked": True}]},
    {"matched": 102}, {"matched": 3, "rows": [dict(id=2, _linked=False)] * 2},
])
def test_inconsistent_or_empty_delete_selection(bad):
    snap = dict(matched=2, linked=1, by_fk=[1], rows=[dict(id=2, _linked=False)])
    with pytest.raises(sql.Unclear):
        sql.deletion_report(dict(refs=[("orders", "owner")], unlinked=True), snap | bad)


def test_delete_without_incoming_keys():
    snap = dict(matched=1, linked=0, by_fk=[], rows=[dict(code="abc", _linked=False)])
    change = dict(refs=[], unlinked=False, pk="code", key_type=25)
    assert sql.deletion_report(change, snap, 1, ["abc"])[1]["eligible"] == 1


@pytest.mark.parametrize("filters", [{}, {"name":"abc"}, {"unknown":True}, {"id":None},
                                     {"id":"1 OR 1=1"}, {"id":2**64}, {"id":[1,2]}])
def test_delete_rejects_bad_filter_before_selection(filters):
    pg = Postgres(None)
    info = dict(ok=True, pk="id", cols={"id":23,"name":25}, triggers=None, refs=None)
    pg.query = Mock(return_value=json.dumps([{"members":info}, "sig"]))
    with pytest.raises(sql.Unclear):
        pg.prepare(1, None, DELETE, dict(database="shop", table="members", equals=filters), target="test")
    pg.query.assert_called_once()


@pytest.mark.skipif(not os.getenv("PG_TEST_KEY"), reason="Нужна временная копия БД")
def test_real_delete_new_dependency(tmp_path, monkeypatch):
    path = tmp_path / "links.db"
    initialize(path)
    config = SSHConfig("target", "ops", Path("/run/lab-client/id_ed25519"))
    fingerprint = os.environ["PG_TEST_KEY"]
    with connection(path, write=True) as db:
        db.execute("INSERT INTO ssh_hosts(host,port,fingerprint) VALUES ('target',22,?)", (fingerprint,))
    target = "target:22 " + fingerprint
    pg = Postgres(config, path)
    tasks = Tasks(path)
    task = tasks.ask("Удалить без ссылок")

    def change(statement):
        cmd = f'sudo -n -u postgres -- psql -X -v ON_ERROR_STOP=1 -d {DB} -c "{statement}"'
        assert pg.remote(task, target, cmd, cmd).exit_code == 0

    change("CREATE SCHEMA shop; CREATE TABLE shop.clients(k int primary key, demo boolean); "
           "CREATE TABLE shop.basket(owner int references shop.clients); "
           "INSERT INTO shop.clients SELECT i,true FROM generate_series(1,202) i; "
           "INSERT INTO shop.basket SELECT i FROM generate_series(1,200) i; "
           "INSERT INTO shop.basket VALUES (1),(1)")
    view = dict(database=DB, schema="shop", table="clients", equals={"demo":True}, expected_ids=[201,202])
    plan = pg.prepare(task, None, DELETE, view, target=target)
    assert json.loads(plan.change)["dependencies"] == dict(matched=202, linked=200, eligible=2, by_fk=[200])
    ops = Mock()
    ops.investigate.return_value = plan
    worker = Orchestrator(path, ops=ops, postgres=pg, verify=VerifyAgent(config, path))
    assert worker.step()
    tasks.approve(task)
    backup = pg.backup

    def concurrent(*args):
        ref = backup(*args)
        change("INSERT INTO shop.basket VALUES (202)")
        return ref

    monkeypatch.setattr(pg, "backup", concurrent)
    assert worker.step()
    assert tasks.status(task)[0]["state"] == "investigating"
    assert pg.query(task, target, DB, "SELECT count(*) FROM shop.clients") == "202"
    with connection(path) as db:
        assert db.execute("SELECT result FROM operations WHERE task=?", (task,)).fetchone()[0] == "ROLLBACK"
    with pytest.raises(sql.Unclear, match="Список ID"):
        pg.prepare(task, None, DELETE, view, target=target)

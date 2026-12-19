"""Переносимость без произвольного SQL и без передачи модели права запуска процессов."""
import json
import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from agent import pgchange as sql
from agent.models import Plan
from agent.orchestrator import Orchestrator
from agent.pgexecutor import Postgres
from agent.storage import connection, initialize
from agent.tasks import Tasks
from agent.tools import SSHConfig, inventory
from agent.verify import VerifyAgent


SITE = """
http {
  upstream app { server 127.0.0.1:9321; keepalive 8; }
  server { listen 8080; return 308 https://$host$request_uri; }
  server {
    listen 9443 ssl; listen [::]:9443 ssl;
    location = /ping { return 204; }
    location /static/ { root /srv/store; }
    location / { proxy_pass http://app; }
  }
}
"""


def test_redirect_static_and_dual_stack(monkeypatch):
    assert inventory.route(SITE) == (9443, True, 9321)
    sockets = 'LISTEN 0 64 0.0.0.0:9443 *:* pid=95,\nLISTEN 0 64 [::]:9443 *:* pid=95,'
    monkeypatch.setattr(inventory, "run", lambda *_: sockets)
    assert inventory.listener(9443, 95, 0, proxy=True)
    assert not inventory.listener(9443, 95, 0)
    sockets = sockets.replace("[::]:9443 *:* pid=95,", "[::]:9443 *:* pid=96,")
    assert not inventory.listener(9443, 95, 0, proxy=True)


@pytest.mark.parametrize("old,new", [
    ("8080", "9443"), ("keepalive 8", "server localhost:9511"),
    ("127.0.0.1:9321", "remote:9321"), ("127.0.0.1:9321", "127.0.0.1:22"),
    ("return 204", "proxy_pass http://127.0.0.1:9222"), ("= /ping", "= /"),
    ("= /ping", "~ .*"), ("http://app", "http://$backend"),
    ("location / {", "location / { rewrite ^ /other;"),
    ("listen 9443 ssl", "listen 9443 ssl proxy_protocol"),
])
def test_ambiguous_routes(old, new):
    with pytest.raises(ValueError):
        inventory.route(SITE.replace(old, new))


@pytest.mark.parametrize("cmd,expected", [
    ("/usr/bin/node /srv/web/site.js --listen=127.0.0.1:9321", "node"),
    ("/usr/bin/node service.mjs --host 127.0.0.1 --port 9321", "node"),
    ("/usr/bin/java -jar /opt/port/app.jar --server.port=9321 --server.address=127.0.0.1", "java"),
    ("/usr/bin/java -jar app.jar --server.port=9321", None),
    ("/usr/bin/node --eval test.js --port 9321", None),
    ("/usr/bin/node ../worker.js --port 9321", None),
    ("/usr/bin/node /srv/web/site.js --listen=127.0.0.1:22", None),
    ("/usr/bin/node server.js --port 9321 --port 7000", None),
    ("/usr/bin/node server.js --listen=192.0.2.1:9321", None),
    ("/bin/sh -c '/usr/bin/node server.js --port 9321'", None),
])
def test_launcher(cmd, expected):
    assert inventory.launcher(cmd, 9321) == expected


def relation(oid):
    return dict(ok=True, pk="member_ref", cols={"member_ref":oid, "reward_points":20},
                constraints=[], triggers=None, refs=None)


def credit(value):
    return dict(kind="credit", amount=15, balance="reward_points", ids=[value])


@pytest.mark.parametrize("oid,value", [(20, 33), (21, 44), (23, 55), (25, "Z-019"),
    (1043, "AA_0009"), (2950, "10000000-0000-4000-8000-000000000001")])
def test_key_in_all_queries(oid, value):
    meta = {"members":relation(oid), "telemetry":dict(relation(oid), cols={"payload":3802})}
    c = sql.specification("club", "members", credit(value), meta, "rewards")
    c.update(rows=[{"member_ref":value}], before="1"*64, after="2"*64)
    for statement in (sql.selection_sql(c, meta["members"]["cols"]), sql.transaction(c), sql.mutation(c)):
        assert '"rewards"."members"' in statement and '"member_ref"' in statement
        assert 'public."members"' not in statement
    assert "t.xmin" in sql.matches(c, True)
    assert 'DELETE FROM "rewards"."members"' in sql.mutation(dict(c, kind="delete"))


@pytest.mark.parametrize("oid,value", [(2950,"abc"), (2950,1), (23,True), (23,"10"), (25,"O'Reilly"),
                                      (25,"x;DROP"), (25,"token"), (25,"sk-abcdefghijk"), (3802,"{}")])
def test_invalid_key_type_or_value(oid, value):
    with pytest.raises(sql.Unclear):
        sql.specification("club","members",credit(value),{"members":relation(oid)}, "rewards")


@pytest.mark.parametrize("schema", ["pg_catalog", "information_schema", "x.y", "x' OR true", "pg_temp", ""])
def test_schema_rejected(schema):
    with pytest.raises(sql.Unclear):
        sql.metadata(schema)


@pytest.mark.parametrize("fault", ["composite", "cross_schema", "related_type", "rls", "unknown_balance"])
def test_unsafe_target(fault):
    entry = relation(23)
    meta = {"members":entry, "child":dict(relation(23), cols={"body":3802})}
    if fault == "composite":
        entry["pk"] = None
    if fault == "cross_schema":
        entry["refs"] = [[None, "parent", 1, "member_ref"]]
    if fault == "related_type":
        entry["refs"] = [["child", "parent", 1, "member_ref"]]
    if fault == "rls":
        entry["ok"] = False
    if fault == "unknown_balance":
        entry["cols"]["points"] = 20
    with pytest.raises(sql.Unclear):
        sql.specification("club","members",credit(1),meta, "rewards")


@pytest.mark.skipif(not os.getenv("PORTABLE_TEST_KEY"), reason="Только копия club_check отдельного стенда")
def test_portable_db(tmp_path):
    path = tmp_path / "test.db"
    initialize(path)
    config = SSHConfig("target", "ops", Path("/run/key/id_ed25519"))
    fingerprint = os.environ["PORTABLE_TEST_KEY"]
    with connection(path, write=True) as db:
        db.execute("INSERT INTO ssh_hosts(host,port,fingerprint) VALUES ('target',22,?)", (fingerprint,))
    target = "target:22 " + fingerprint
    pg, ops, tasks = Postgres(config,path), Mock(), Tasks(path)
    worker = Orchestrator(path, ops=ops, postgres=pg, verify=VerifyAgent(config,path))
    template = Plan("проверка","план","риск",target,"tmp","сверка",True,1,("пример",),"дамп")
    view = dict(database="club_check", schema="rewards",table="cards",
                columns=["card_code","points_balance"],equals={"card_code":"A-1"})
    spec = dict(credit("A-1"), balance="points_balance")
    task = tasks.ask("Проверка текстового ключа")
    ops.investigate.return_value = pg.prepare(task,template,spec,view)
    assert worker.step()
    tasks.approve(task)
    assert worker.step() and worker.step() and tasks.status(task)[0]["state"]=="done"
    assert pg.query(task,target,"club_check","SELECT points_balance FROM rewards.cards") == "25"
    task = tasks.ask("Изменения после согласования")
    ops.investigate.return_value = pg.prepare(task,template,spec,view)
    assert worker.step()
    tasks.approve(task)
    cmd = "sudo -n -u postgres -- psql -X -d club_check -c 'UPDATE rewards.telemetry SET samples=ARRAY[42]'"
    assert pg.remote(task, target, cmd, cmd).exit_code == 0
    assert worker.step() and tasks.status(task)[0]["state"] == "investigating"
    assert pg.query(task,target,"club_check","SELECT points_balance FROM rewards.cards") == "25"
    view.update(table="members", columns=["member_uuid"], equals={"sandbox":True})
    with pytest.raises(sql.Unclear, match="связанные"):
        pg.prepare(task, template, dict(kind="delete",unlinked=False),view)


@pytest.mark.skipif(not os.getenv("PORTABLE_TEST_KEY"), reason="Только Node.js на отдельном стенде")
def test_portable_node(tmp_path):
    from agent.services import discovered
    from agent.tools import Diagnostics
    path = tmp_path / "test.db"
    initialize(path)
    config = SSHConfig("target", "ops", Path("/run/key/id_ed25519"))
    with connection(path, write=True) as db:
        db.execute("INSERT INTO ssh_hosts(host,port,fingerprint) VALUES ('target',22,?)",
                   (os.environ["PORTABLE_TEST_KEY"],))
    probe = Diagnostics(Tasks(path).ask("Проверить Node.js"), config, path=path)
    found = discovered(probe.run("discover_services"))
    app = found["supervisor:rewards_web"]
    proof = app["proof"]
    assert proof["uid"] > 0 and proof["pid"] > 0 and proof["launcher"] == "node"
    assert proof["port"] == 9321 and proof["directory"] == "/srv/rewards"
    assert app["web"]["port"] == 9443 and "HTTP 200" in probe.run("web", **app["web"]).stdout

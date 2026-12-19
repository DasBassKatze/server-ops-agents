"""Проверки реального исполнителя с заменой только SSH-транспорта."""
import json
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent.executor import Executor
from agent.models import Conflict, Plan
from agent.ops import propose
from agent.orchestrator import Orchestrator
from agent.services import discovered, managed_services
from agent.storage import connection, initialize
from agent.tasks import Tasks
from agent.tools import Result, SSHConfig
from agent.verify import VerifyAgent


def systemd(active=True, reloadable="yes", unit="shop.service"):
    return (f"Names={unit}\nId={unit}\nLoadState=loaded\nCanReload={reloadable}\nNeedDaemonReload=no\n"
            "StateChangeTimestampMonotonic=1337\nResult=success\n" +
            ("ActiveState=active\nSubState=running\nMainPID=55\n" if active else
             "ActiveState=inactive\nSubState=dead\nMainPID=0\n"))


def observation(name, out, args, rc=0):
    return dict(name=name, args=args, exit_code=rc, truncated=False, stdout=out, stderr="")


def inventory(manager, name, pid, config="a"*64):
    data = {"front":443,"tls":True,"port":8000,"candidates":[
        dict(manager=manager,name=name,aliases=[name],pid=pid,owns=True,
             launcher="nginx" if name=="nginx" else "uvicorn",config=config, uid=1001, directory="/opt/shop")]}
    return Result(0,json.dumps(data),"",False)


def build(manager="supervisor", name="shop", verb="start"):
    params = dict(manager=manager, name=name)
    stopped = verb == "start"
    if manager == "systemd":
        out = systemd(not stopped, unit=name + ".service")
    else:
        out = name + (" STOPPED Dec 10 01:00 PM" if stopped else " RUNNING pid 55, uptime 0:00:20")
    obs = {1: observation("service", out, params, 3 if stopped and manager == "supervisor" else 0),
           2: observation("web", "HTTP 502 time=0.1", {})}
    found = discovered(inventory(manager,name,0 if stopped else 55))
    obs[3] = observation("discover_services",json.dumps(found),{})
    args = dict(kind="service", operation=dict(params, verb=verb), diagnosis="HTTP 502",
                rationale="Ошибка прокси", action="не выполнять этот текст", risk="простой",
                rollback="ручная проверка", check="ответ приложения",
                evidence=[dict(observation=1, quote=out.strip().splitlines()[0]),
                          dict(observation=2, quote="HTTP 502")])
    return args, obs


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("MANAGED_SERVICES", ",".join(
        f"{manager}:{name}=https:443:/" for manager in ("systemd", "supervisor") for name in ("nginx", "shop")))
    db = tmp_path / "test.db"
    initialize(db)
    with connection(db, write=True) as conn:
        conn.execute("INSERT INTO ssh_hosts(host,port,fingerprint) VALUES ('host',22,'SHA256:key')")
    config = SSHConfig("host", "ops", tmp_path / "key")
    ops = Mock()
    executor = Executor(config, db)
    worker = Orchestrator(db, ops=ops, executor=executor, verify=VerifyAgent(config, db))
    tasks = Tasks(db)
    task = tasks.ask("Восстанови сайт")
    e = SimpleNamespace(db=db, executor=executor, worker=worker, tasks=tasks, task=task,
                        commands=[], fail=None, http=200, pid=88, running=True)

    def prepare(manager="supervisor", name="shop", verb="start", approve=True):
        args, e.obs = build(manager, name, verb)
        e.plan = propose(args, e.obs, "host:22 SHA256:key")
        ops.investigate.return_value = e.plan
        assert worker.step()
        assert tasks.status()[0]["state"] == "awaiting_approval"
        if approve:
            tasks.approve(task)
        return e.plan

    def read(config, trust, command):
        op = e.plan.operation
        if "def meaningful(body)" in command:
            info = dict(front=200, upstream=200, meaningful=True, same=True)
            return Result(0, json.dumps(info | getattr(e, "content", {})), "", False)
        if command.endswith(" route"):
            return Result(0, json.dumps(dict(front=443, tls=True, port=8000, path="/")), "", False)
        if "/usr/bin/python3 -I" in command:
            pid = (e.pid if e.running else 0) if e.commands else e.plan.before.pid
            return inventory(op.manager, op.name, pid, "b"*64 if e.fail=="config" else "a"*64)
        web = command.startswith("curl ")
        if not e.commands:
            obs = e.obs[2 if web else 1]
            return Result(obs["exit_code"], obs["stdout"].replace("0:00:20", "0:00:36"), "", False)
        if web:
            return Result(0, f"HTTP {e.http}", "", False)
        if op.manager == "systemd":
            return Result(0, systemd(e.running, unit=op.name + ".service").replace("PID=55", f"PID={e.pid}"), "", False)
        out = f"{op.name} RUNNING pid {e.pid}, uptime 0:01:00" if e.running else f"{op.name} STOPPED"
        return Result(0 if e.running else 3, out, "", False)

    def send(config, trust, command, *, before_send):
        trust.fingerprint = "SHA256:other" if e.fail == "host" else "SHA256:key"
        before_send()
        with connection(db) as conn:
            assert conn.execute("SELECT state FROM operations").fetchone()[0] == "started"
        e.commands.append(command)
        if e.fail == "disconnect":
            raise EOFError
        if e.fail == "crash":
            raise SystemExit
        return Result(1 if e.fail == "rc" else 0, "", "", False)

    monkeypatch.setattr("agent.tools.ssh._exchange", read)
    monkeypatch.setattr("agent.executor._exchange", send)
    e.prepare = prepare
    e.state = lambda: tasks.status()[0]["state"]
    return e


@pytest.mark.parametrize("manager", ["systemd", "supervisor"])
@pytest.mark.parametrize("verb", ["start", "restart", "reload"])
def test_typed_lifecycle(env, manager, verb):
    e = env
    name = "nginx" if verb == "reload" else "shop"
    plan = e.prepare(manager, name, verb)
    assert Plan.load(plan.serialize()) == plan
    assert "не выполнять этот текст" not in plan.describe()
    assert e.worker.step() and e.state() == "verifying"
    if manager == "systemd":
        expected = f"sudo -n -- systemctl {verb} -- {name}.service"
    else:
        expected = f"sudo -n -- supervisorctl {'signal HUP' if verb == 'reload' else verb} {name}"
    assert e.commands == [expected]
    with pytest.raises(Conflict):
        e.executor.execute(e.task, 1, plan)
    assert e.worker.step() and e.state() == "done"
    assert not e.worker.step() and len(e.commands) == 1
    with connection(e.db) as db:
        events = db.execute("SELECT * FROM events WHERE type='command' ORDER BY id").fetchall()
        assert [r["actor"] for r in events] == ["ops"]*4 + ["verify"]*5
        assert events[3]["content"] == expected and events[3]["exit_code"] == 0


@pytest.mark.parametrize("name", ["sshd", "ssh", "ssh.socket", "NetworkManager", "networking",
                                  "systemd-networkd", "nftables", "wg-quick", "docker", "supervisord",
                                  "postgresql", "poweroff", "reboot", "all", "x:group", "-h", "x;id", "shop.service"])
def test_critical_and_malformed_even_in_config(monkeypatch, name):
    monkeypatch.setenv("MANAGED_SERVICES", f"systemd:{name}=https:443:/")
    with pytest.raises(ValueError):
        managed_services()


@pytest.mark.parametrize("problem", ["service", "args", "manager", "stop", "reload", "unit", "alias",
                                     "endpoint", "missing", "cannot_reload", "wrong_action"])
def test_rejected_plan(env, problem):
    args, obs = build("systemd", verb="reload")
    if problem == "service":
        args["operation"]["name"] = "unlisted"
    elif problem == "args":
        args["operation"]["command"] = "whoami"
    elif problem == "manager":
        args["operation"]["manager"] = "unknown"
    elif problem == "stop":
        args["operation"]["verb"] = "stop"
    elif problem == "reload":
        args, obs = build(verb="reload")
    elif problem == "unit":
        obs[1]["args"]["name"] = "nginx"
    elif problem == "alias":
        obs[1]["stdout"] = systemd(unit="sshd.service")
    elif problem == "endpoint":
        obs[2]["args"]["port"] = 8000
    elif problem == "missing":
        del args["operation"]
    elif problem == "cannot_reload":
        obs[1]["stdout"] = systemd(reloadable="no")
    else:
        args["operation"]["verb"] = "start"
    with pytest.raises(ValueError):
        propose(args, obs, "host:22 SHA256:key")


@pytest.mark.parametrize("fault", ["approval", "version", "digest", "parameters", "decision"])
def test_guard(env, fault):
    e = env
    plan = e.prepare(approve=fault != "approval")
    if fault == "parameters":
        with pytest.raises(ValueError):
            replace(plan.operation, name="nginx")
        op = replace(plan.operation, name="nginx",
                     proof=replace(plan.operation.proof, launcher="nginx", aliases=("nginx",)))
        plan = replace(plan, operation=op, action=op.describe(), fingerprint=plan.before.fingerprint(plan.target, op))
    if fault in ("approval", "decision", "digest"):
        with connection(e.db, write=True) as db:
            if fault == "approval":
                db.execute("UPDATE tasks SET state='executing'")
            elif fault == "decision":
                db.execute("UPDATE decisions SET decision='rejection'")
            else:
                db.execute("DROP TRIGGER immutable_plan")
                db.execute("UPDATE plans SET body=body||' '")
    with pytest.raises(Conflict):
        e.executor.execute(e.task, 2 if fault == "version" else 1, plan)
    assert not e.commands


@pytest.mark.parametrize("fault", ["host", "config", "policy", "pid", "http", "state", "expired"])
def test_stale_requires_fresh_approval(env, monkeypatch, fault):
    e = env
    e.prepare(verb="restart")
    e.fail = fault
    if fault == "policy":
        monkeypatch.setenv("MANAGED_SERVICES", "supervisor:shop=https:443:/health")
    if fault == "pid":
        e.obs[1]["stdout"] = "shop RUNNING pid 99, uptime 0:02:00"
    if fault == "state":
        e.obs[1]["stdout"] = "shop STOPPED"
    if fault == "http":
        e.obs[2]["stdout"] = "HTTP 200"
    if fault == "expired":
        monkeypatch.setattr("agent.executor.time.time", lambda: 10**12)
    assert e.worker.step() and e.state() == "investigating"
    assert e.worker.step() and e.state() == "awaiting_approval"
    assert not e.worker.step() and not e.commands
    with connection(e.db) as db:
        assert not db.execute("SELECT * FROM operations").fetchall()
        assert db.execute("SELECT version FROM tasks").fetchone()[0] == 2


@pytest.mark.parametrize("fault", ["disconnect", "crash", "rc"])
def test_no_automatic_replay(env, fault):
    e = env
    e.prepare()
    e.fail = fault
    if fault == "crash":
        with pytest.raises(SystemExit):
            e.worker.step()
    else:
        e.worker.step()
    e.worker.recover()
    assert e.state() == "failed" and not e.worker.step() and len(e.commands) == 1
    with connection(e.db) as db:
        op, = db.execute("SELECT * FROM operations")
        assert op["state"] == ("completed" if fault == "rc" else "unknown")
        last = db.execute("SELECT * FROM events WHERE json_extract(details,'$.tool')='service_operation' "
                          "ORDER BY id DESC").fetchone()
        assert last["exit_code"] == (1 if fault == "rc" else None)
        assert json.loads(last["details"])["phase"] == ("completed" if fault == "rc" else "unknown")
        fact = json.loads(db.execute("SELECT value FROM memory").fetchone()[0])
        assert fact["outcome"] == ("command_failed" if fault == "rc" else "unknown")


@pytest.mark.parametrize("fault", ["service", "http", "pid"])
def test_verify_rejects_bad_postcondition(env, fault):
    e = env
    e.prepare(verb="restart")
    if fault == "service":
        e.running = False
    if fault == "http":
        e.http = 502
    if fault == "pid":
        e.pid = 55
    assert e.worker.step() and e.state() == "verifying"
    assert e.worker.step() and e.state() == "investigating"
    assert e.worker.step() and e.state() == "failed"
    with pytest.raises(Conflict):
        e.tasks.approve(e.task)
    assert len(e.commands) == 1


def test_duplicate_while_result_pending(env):
    e = env
    plan = e.prepare()
    assert e.executor.execute(e.task, 1, plan) == 0
    assert e.state() == "executing"
    with pytest.raises(Conflict, match="зарегистрирована"):
        e.executor.execute(e.task, 1, plan)
    assert len(e.commands) == 1
    e.worker.recover()
    assert e.state() == "failed" and not e.worker.step()


@pytest.mark.parametrize("reason", ["expired", "revoked"])
def test_second_authorization_check_after_ssh_probes(env, monkeypatch, reason):
    e = env
    e.prepare()
    from agent.executor import observe

    def change_after_probe(probe, op):
        result = observe(probe, op)
        if reason == "expired":
            monkeypatch.setattr("agent.executor.time.time", lambda: 10**12)
        else:
            with connection(e.db, write=True) as db:
                db.execute("DELETE FROM decisions")
        return result

    monkeypatch.setattr("agent.executor.observe", change_after_probe)
    assert e.worker.step() and not e.commands
    assert e.state() == ("investigating" if reason == "expired" else "failed")
    with connection(e.db) as db:
        assert not db.execute("SELECT * FROM operations").fetchall()


@pytest.mark.parametrize("http", [200, 502])
def test_memory_only_verified_repair(env, http):
    from agent.memory import recall
    e = env
    plan = e.prepare()
    e.http = http
    assert e.worker.step()
    with connection(e.db) as db:
        assert not recall(db, plan.target, 2, "сайт")
    assert e.worker.step()
    with connection(e.db) as db:
        item, = recall(db, plan.target, 2, "сайт")
        assert item["facts"] == dict(service="shop", manager="supervisor", verb="start",
                                     port=443, before="stopped", http_before=502, http_after=http,
                                     outcome="verified" if http == 200 else "unconfirmed")
        assert not recall(db, plan.target, 2, "начисли бонусы")


def test_replay_under_another_alias_and_verb(env):
    from agent.tasks import check_replay
    e = env
    first = e.prepare("systemd", "shop", "start")
    assert e.worker.step() and e.worker.step()
    args, observations = build("systemd", "shop", "restart")
    second = propose(args, observations, first.target)
    op = second.operation
    renamed = replace(op, name="store", proof=replace(op.proof, aliases=("shop", "store")))
    plan = replace(second, operation=renamed, action=renamed.describe(),
                   fingerprint=second.before.fingerprint(first.target, renamed))
    with connection(e.db) as db:
        with pytest.raises(Conflict, match="Повтор"):
            check_replay(db, e.task, plan)
    assert len(e.commands) == 1


@pytest.mark.parametrize("bad", [{"front": 500}, {"same": False}, {"meaningful": False}, {"upstream": 503}])
def test_proxy_alone_does_not_confirm_repair(env, bad):
    env.content = bad
    env.prepare()
    assert env.worker.step() and env.worker.step()
    assert env.state() == "investigating" and len(env.commands) == 1

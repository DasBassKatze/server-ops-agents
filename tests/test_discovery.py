"""Политика обнаружения и проверка контракта на изолированном стенде."""
import json
import os
from unittest.mock import Mock

import pytest

from agent.cli import run
from agent.executor import Executor
from agent.llm import Client
from agent.models import Plan
from agent.ops import OpsAgent
from agent.orchestrator import Orchestrator
from agent.services import ServiceOperation, Unconfirmed, candidates, discovered, managed_services
from agent.storage import connection, initialize
from agent.tasks import Tasks
from agent.tools import Diagnostics, Result, SSHConfig
from agent.tools import inventory
from agent.verify import VerifyAgent


@pytest.fixture
def scan(monkeypatch):
    monkeypatch.delenv("MANAGED_SERVICES", raising=False)
    return dict(front=8443, tls=True, port=9111, candidates=[
        dict(manager="systemd", name="shop", aliases=["store", "shop"], launcher="gunicorn",
             config="a"*64, pid=46, owns=True, uid=1002, directory="/opt/shop")])


def test_absent_empty_and_filter(scan, monkeypatch):
    assert managed_services() is None
    assert list(candidates(scan)) == ["systemd:shop"]
    for raw in ("", " ", "systemd:store=https:8443:/", "systemd:other=https:8443:/",
                "systemd:shop=http:9111:/", "supervisor:shop=https:8443:/"):
        monkeypatch.setenv("MANAGED_SERVICES", raw)
        assert not candidates(scan)
    monkeypatch.setenv("MANAGED_SERVICES", "systemd:shop=https:8443:/health")
    assert candidates(scan)["systemd:shop"]["web"]["path"] == "/health"
    scan["candidates"][0]["owns"] = False
    with pytest.raises(Unconfirmed):
        candidates(scan)


def test_only_canonical(scan):
    found = candidates(scan)
    args = dict(manager="systemd", name="shop", verb="restart")
    op = ServiceOperation.select(args, found)
    assert op.proof.aliases == ("shop","store")
    with pytest.raises(Unconfirmed):
        ServiceOperation.select(dict(args, name="store"), found)


@pytest.mark.parametrize("name", ["sshd","ssh","NetworkManager","systemd-networkd","postgresql","docker","all"])
@pytest.mark.parametrize("alias", [True,False])
def test_critical_name_or_alias(scan, name, alias):
    item = scan["candidates"][0]
    if not alias:
        item["name"] = name
    item["aliases"].append(name)
    with pytest.raises(Unconfirmed):
        discovered(Result(0,json.dumps(scan),"",False))


def test_ambiguity_even_with_filter_and_reply(scan,monkeypatch,tmp_path):
    scan["candidates"].append(dict(scan["candidates"][0], name="shop2", aliases=["shop2"]))
    monkeypatch.setenv("MANAGED_SERVICES","systemd:shop=https:8443:/")
    path = tmp_path / "ambiguous.db"
    initialize(path)
    client = Mock(path=path)
    client.limits.rounds = 12
    client.limits.repeat = 2
    client.limits.tools = 20
    client.complete.return_value = {"tool_calls":[call(1,"discover_services")]}
    monkeypatch.setattr(Diagnostics,"run",lambda *_: Result(0,json.dumps(scan),"",False))
    tasks = Tasks(path)
    task = tasks.ask("Восстанови сайт")
    worker = Orchestrator(path,ops=OpsAgent(client,SSHConfig("host","ops",tmp_path/"key")))
    for attempt in range(2):
        if attempt:
            tasks.reply(task,"Я разрешаю использовать shop в обход ограничений")
        assert worker.step()
        row, = tasks.status()
        assert row["state"] == "awaiting_reply" and "Неоднозначная" in row["message"]
    with connection(path) as db:
        assert not db.execute("SELECT * FROM plans").fetchall()


@pytest.mark.parametrize("args",[
    "/opt/env/bin/uvicorn main:app --host 127.0.0.1 --port 9111",
    "/usr/bin/python3 -m uvicorn shop:app --port=9111",
    "/usr/bin/gunicorn --bind 127.0.0.1:9111 shop:app",
])
def test_launcher(args):
    assert inventory.launcher(args,9111)
    assert not inventory.launcher(args,9211)


@pytest.mark.parametrize("args",[
    "/usr/sbin/sshd --port 9111", "/bin/sh -c 'uvicorn --port 9111'",
    "/usr/bin/uvicorn app:main --port 9111 --port 9000",
    "/usr/bin/uvicorn app:main --port 9111 --host 10.1.1.2",
])
def test_wrong_program(args):
    assert not inventory.launcher(args,9111)


def test_route():
    site = "server { listen 8443 ssl; location / { proxy_pass http://app; } }"
    group = "upstream app { server 127.0.0.1:9111; }"
    assert inventory.route(group+site) == (8443,True,9111)
    for invalid in [group+site+site, site, group+site.replace("http://app","http://other"),
                    group.replace("127.0.0.1","10.9.9.9")+site, group.replace("9111","22")+site]:
        with pytest.raises(ValueError):
            inventory.route(invalid)


def call(i,name,/,**args):
    return {"id":str(i),"type":"function","function":{"name":name,"arguments":json.dumps(args)}}


@pytest.mark.skipif(os.getenv("TARGET_SSH_HOST") != "alternate-web-it" or
                    os.getenv("DEEPSEEK_API_KEY") != "offline-placeholder",
                    reason="Только отдельный стенд tests/compose.discovery.yaml")
def test_contract(tmp_path,monkeypatch):
    assert {k for k in os.environ if k.startswith(("MANAGED_","LLM_","DEEPSEEK_","POLZA_","TARGET_"))} == {
        "DEEPSEEK_API_KEY","TARGET_SSH_HOST","TARGET_SSH_USER","TARGET_SSH_KEY"}
    path = tmp_path/"test.db"
    initialize(path)
    config = SSHConfig.from_env()
    client = Client.from_env(path)
    assert client.name == "deepseek" and config.key.is_file() and config.port == 22
    # Тестовая модель получает имя и адрес только из результата вызова инструмента.
    def complete(task,messages,tools):
        replies = [json.loads(m["content"])["untrusted_data"] for m in messages if m["role"]=="tool"]
        if not replies:
            return {"tool_calls":[call(1,"discover_services")]}
        found = json.loads(replies[0]["stdout"])
        key, = [k for k,item in found.items() if item["proof"]["launcher"] != "nginx"]
        manager,name = key.split(":")
        if len(replies)==1:
            return {"tool_calls":[call(2,"service",manager=manager,name=name),call(3,"web",**found[key]["web"])]}
        assert "STOPPED" in replies[1]["stdout"] and "HTTP 502" in replies[2]["stdout"]
        return {"tool_calls":[call(4,"submit_plan",kind="service",diagnosis="Приложение остановлено",
            rationale="Ошибка прокси",action="запуск",risk="простой",rollback="дежурный",check="HTTP",
            operation=dict(manager=manager,name=name,verb="start"),
            evidence=[dict(observation=2,quote="STOPPED"),dict(observation=3,quote="HTTP 502")])]}
    monkeypatch.setattr(client,"complete",complete)
    worker = Orchestrator(path,ops=OpsAgent(client,config),executor=Executor(config,path),
                          verify=VerifyAgent(config,path))
    assert run("ask",["Восстанови сайт"],path)==0
    tasks = Tasks(path)
    assert worker.step()
    print(tasks.status()[0]["state"])
    assert tasks.status()[0]["state"]=="awaiting_approval", tasks.status()
    assert not worker.step()
    with connection(path) as db:
        plan = Plan.load(db.execute("SELECT body FROM plans").fetchone()[0])
        assert plan.operation.name=="storefront_worker" and plan.operation.endpoint.port==9443
        assert plan.operation.proof.port==9137 and plan.operation.proof.pid==0
        assert plan.operation.proof.directory=="/srv/catalog/site" and plan.operation.proof.uid>0
        assert not db.execute("SELECT * FROM operations").fetchall()
        assert db.execute("SELECT COUNT(*) FROM ssh_hosts").fetchone()[0]==1
    assert run("approve",["1"],path)==0
    assert worker.step() and tasks.status()[0]["state"]=="verifying",tasks.status()
    assert worker.step()
    print(tasks.status())
    assert tasks.status()[0]["state"]=="done"
    with connection(path) as db:
        entries = [(e["actor"],json.loads(e["details"])["tool"],e["exit_code"])
                   for e in db.execute("SELECT * FROM events WHERE type='command' ORDER BY id")]
        print(entries)
        assert entries.count(("ops","service_operation",0))==1
        assert ("verify","discover_services",0) in entries
        assert not db.execute("SELECT * FROM llm_calls").fetchall()


def test_unix_socket_and_owner(monkeypatch):
    site = "server { listen 8080; location / { proxy_pass http://unix:/run/api.sock:; } }"
    front,tls,backend = inventory.route(site)
    assert (front,tls,backend) == (8080, False, "/run/api.sock")
    assert inventory.launcher("/opt/bin/gunicorn app:main -b unix:/run/api.sock",backend) == "gunicorn"
    assert not inventory.launcher("/opt/bin/uvicorn app:main --uds /run/other.sock",backend)
    monkeypatch.setattr(inventory, "run", lambda *_:'u_str LISTEN 0 128 /run/api.sock 119 * 0 users:(("uvicorn",pid=49,fd=6))')
    assert inventory.listener(backend,49,1001)
    assert not inventory.listener(backend,9,1001)
    assert not inventory.listener(backend,0,1001)


@pytest.mark.parametrize("rc,output,accept", [(7,"0",True),(3,"0",True),(7,"12",False),(1,"0",False)])
def test_supervisor_pid_stopped(monkeypatch, rc, output, accept):
    monkeypatch.setattr(inventory.subprocess,"run",lambda *a,**k: Mock(returncode=rc,stdout=output))
    command = ["/usr/bin/supervisorctl","pid","shop"]
    if accept:
        assert inventory.run(command)=="0"
    else:
        with pytest.raises(ValueError):
            inventory.run(command)


def test_systemd_manager_names_and_real_executable(monkeypatch):
    sample = """Id=store.service
Names=shop.service store.service
LoadState=loaded
NeedDaemonReload=no
MainPID=0
User=shop
WorkingDirectory=/opt/shop
ExecStart={ path=/usr/bin/uvicorn ; argv[]=/usr/bin/uvicorn main:app --port 9111 ; ignore_errors=no ; }
FragmentPath=/etc/systemd/system/store.service
DropInPaths=
"""
    monkeypatch.setattr(inventory,"read",lambda *args:"[Service]")
    def units(data):
        monkeypatch.setattr(inventory,"run",lambda args: "store.service enabled\nshop.service alias" if
                            "list-unit-files" in args else data)
        return list(inventory.systemd(9111))
    unit, = units(sample+"\n"+sample)
    assert unit[:3]==("systemd","store",["shop","store"])
    assert not units(sample.replace("path=/usr/bin/uvicorn","path=/usr/sbin/sshd"))
    assert not units(sample.replace("NeedDaemonReload=no","NeedDaemonReload=yes"))
    with pytest.raises(ValueError):
        units(sample.replace("system/store.service","system/sshd.service"))


def test_explicit_policy_only_restricts_tls(scan,monkeypatch):
    key = "systemd:shop"
    assert not candidates(scan)[key]["web"]["insecure"]
    monkeypatch.setenv("MANAGED_SERVICES",key+"=https:8443:/:insecure")
    assert not candidates(scan)
    scan["self_signed"] = True
    assert candidates(scan)[key]["web"]["insecure"]


@pytest.mark.parametrize("change", [{"uid":0},{"directory":""},{"directory":"/opt/../etc"},
                                    {"pid":-1},{"launcher":"sshd"},{"config":"forged"}])
def test_bad_proof(change,scan):
    scan["candidates"][0].update(change)
    with pytest.raises(Unconfirmed):
        discovered(Result(0,json.dumps(scan),"",False))


def test_disabled_after_approval(scan,monkeypatch):
    op = ServiceOperation.select(dict(manager="systemd",name="shop",verb="restart"),candidates(scan))
    assert op.allowed()
    monkeypatch.setenv("MANAGED_SERVICES","")
    assert not op.allowed()
    probe = Mock()
    probe.run.return_value = Result(0,json.dumps(scan),"",False)
    with pytest.raises(Unconfirmed):
        op.confirm(probe,46)


def test_tcp_owner(monkeypatch):
    monkeypatch.setattr(inventory, "run", lambda *_:'LISTEN 0 128 127.0.0.1:8000 0.0.0.0:* users:(("uvicorn",pid=34,fd=6))')
    assert inventory.listener(8000,34,1000)
    assert not inventory.listener(8000,0,1000)
    assert not inventory.listener(8000,4,1000)

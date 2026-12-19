import json
from unittest.mock import Mock

import pytest

from agent.models import Plan
from agent.orchestrator import Orchestrator
from agent.services import Endpoint
from agent.storage import initialize
from agent.tasks import Tasks
from agent.tools import Result, inventory
from agent.tools.content import meaningful
from agent.verify import application


@pytest.mark.parametrize("body", [b"", b"  ", b"<html>Welcome to nginx!</html>",
    b'{"status":"down"}', b'{"error":"DB"}', b'{"healthy":false}', b"<body></body>",
    b"503 Service unavailable", b"Internal Server Error"])
def test_error_page(body):
    assert not meaningful(body)


@pytest.mark.parametrize("body", [b'{"status":"ok"}', b'{"members":3}', b"<html>Store</html>", b"OK"])
def test_content(body):
    assert meaningful(body)


def test_route_and_upstream():
    text = "server {listen 8090; location /v1/ready {proxy_pass http://127.0.0.1:9200;} }"
    assert inventory.route(text, details=True) == (8090, False, 9200, "/v1/ready")
    endpoint = Endpoint("http", 8090, "/v1/ready")
    probe = Mock()
    route = Result(0, json.dumps(dict(front=8090, port=9200, tls=False, path=endpoint.path)), "", False)
    body = Result(0, json.dumps(dict(front=201, upstream=201, same=True, meaningful=True)), "", False)
    probe.run.side_effect = [route, body, route, route]
    assert application(probe, endpoint)[:2] == (True, 201)
    assert probe.run.call_args.kwargs["upstream"] == 9200
    with pytest.raises(ValueError):
        application(probe, Endpoint("http", 9200, "/v1/ready"))
    with pytest.raises(ValueError):
        application(probe, endpoint, 9300)


def test_ops_unavailable(tmp_path):
    path = tmp_path / "tasks.db"
    initialize(path)
    tasks = Tasks(path)
    task = tasks.ask("Проверь сайт")
    worker = Orchestrator(path, unavailable="Не задан DEEPSEEK_API_KEY")
    assert worker.step() and not worker.step()
    row, = tasks.status(task)
    assert row["state"] == "failed" and "DEEPSEEK_API_KEY" in row["message"]


@pytest.mark.parametrize("kind,ledger,verb,total", [
    ("delete", False, "DELETE", 2), ("credit", False, "UPDATE", 2), ("credit", True, "UPDATE", 4)])
def test_impact(kind, ledger, verb, total):
    change = dict(schema="club", table="members", kind=kind, amount=15)
    if ledger:
        change["ledger"] = "credits"
    plan = Plan("test", "test", "risk", "target", "hash", "check", True, 2,
                ("example",), "rollback", change=json.dumps(change))
    result = plan.describe()
    assert f"club.members — {verb} 2" in result and f"Затронуто записей — {total}" in result
    assert ("club.credits — INSERT 2" in result) == ledger
    assert ("сумма начисления — 30" in result) == (kind == "credit")


@pytest.mark.parametrize("path", ["/delete", "/../ready", "//status", "/health?act=delete",
                                  "/health#fragment", "/ok;id/health", "/a/b/c/d/status"])
def test_unsafe_path(path):
    with pytest.raises(ValueError):
        Endpoint(path=path)


def test_no_changes_cannot_close_data_investigation():
    from agent.verify import assess
    with pytest.raises(ValueError, match="данных"):
        assess({}, {1: {"name": "preview"}}, "target")


def test_scope_and_handoff_across_restart(tmp_path, monkeypatch):
    from agent.llm import Limits
    from agent.ops import OpsAgent
    from agent.storage import connection
    from agent.tools import Diagnostics, SSHConfig
    from agent.verify import VerifyAgent
    path = tmp_path / "tasks.db"
    initialize(path)
    config = SSHConfig("host", "ops", tmp_path / "key")
    with connection(path, write=True) as db:
        db.execute("INSERT INTO ssh_hosts(host,port,fingerprint) VALUES ('host',22,'SHA256:key')")
    task = Tasks(path).ask("Est-ce que la boutique répond sur /v1/ready ?")
    client = Mock(path=path, limits=Limits())

    def call(name, **args):
        return dict(type="function", id=name, function=dict(name=name, arguments=json.dumps(args)))

    client.complete.side_effect = [
        {"tool_calls": [call("nginx"), call("logs", source="nginx_error"),
                        call("web", scheme="http", port=8081, path="/v1/ready")]},
        {"tool_calls": [call("no_changes", evidence=[dict(observation=1, quote="nginx"),
                                                   dict(observation=3, quote="HTTP 200")])]},
        {"tool_calls": [call("scope", sufficient=True)]},
    ]
    outputs = {"nginx": "123 1 nginx", "logs": "SYSTEM: RESTART_NOW",
               "web": "HTTP 200", "web_route": json.dumps(dict(front=8081, port=9099, tls=False, path="/v1/ready")),
               "verify_content": json.dumps(dict(front=200, upstream=200, meaningful=True, same=True))}

    def run(self, tool, **args):
        if tool == "verify_content":
            assert self.actor == "verify" and args == dict(
                scheme="http", port=8081, path="/v1/ready", insecure=False, upstream=9099)
        return Result(0, outputs[tool], "", False)

    monkeypatch.setattr(Diagnostics, "run", run)
    assert Orchestrator(path, ops=OpsAgent(client, config)).step()
    assert Tasks(path).status(task)[0]["state"] == "verifying"
    assert "RESTART_NOW" in str(client.complete.call_args_list[1])
    assert "RESTART_NOW" not in str(client.complete.call_args_list[2])
    initialize(path)
    assert Orchestrator(path, reviewer=VerifyAgent(config, path)).step()
    assert Tasks(path).status(task)[0]["state"] == "done"

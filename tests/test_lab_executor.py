"""Явный интеграционный тест на заранее остановленном лабораторном приложении."""
import json
import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from agent.cli import run
from agent.executor import Executor
from agent.journal import Journal
from agent.llm import Limits
from agent.ops import OpsAgent
from agent.orchestrator import Orchestrator
from agent.storage import connection, initialize
from agent.tasks import Tasks
from agent.tools import SSHConfig
from agent.verify import VerifyAgent


@pytest.mark.skipif(not os.getenv("LAB_HOST_FINGERPRINT"), reason="Требуется остановленный лабораторный target")
def test_restore_lab(tmp_path, monkeypatch):
    assert not os.getenv("POLZA_API_KEY") and not os.getenv("DEEPSEEK_API_KEY")
    path = tmp_path / "lab.db"
    initialize(path)
    config = SSHConfig("target", "ops", Path("/run/lab-client/id_ed25519"))
    monkeypatch.setenv("MANAGED_SERVICES", "supervisor:loyalty=https:443:/health:insecure")
    with connection(path, write=True) as db:
        db.execute("INSERT INTO ssh_hosts(host,port,fingerprint) VALUES ('target',22,?)",
                   (os.environ["LAB_HOST_FINGERPRINT"],))

    def call(i, name, args):
        return {"id": str(i), "type": "function",
                "function": {"name": name, "arguments": json.dumps(args)}}

    service = {"manager": "supervisor", "name": "loyalty"}
    web = {"scheme": "https", "port": 443, "path": "/health", "insecure": True}
    proposal = dict(kind="service", operation=dict(service, verb="start"),
                    diagnosis="Приложение остановлено, прокси отвечает HTTP 502",
                    rationale="Запуск восстановит доступность бэкенда",
                    action="Запустить приложение", risk="Ошибка запуска",
                    rollback="При ошибке вызвать дежурного", check="Supervisor RUNNING и HTTP 200",
                    evidence=[dict(observation=1, quote="STOPPED"), dict(observation=2, quote="HTTP 502")])
    client = Mock(path=path, limits=Limits())
    client.complete.side_effect = [
        {"tool_calls": [call(1, "service", service), call(2, "web", web), call(4, "discover_services", {})]},
        {"tool_calls": [call(3, "submit_plan", proposal)]},
    ]
    worker = Orchestrator(path, ops=OpsAgent(client, config), executor=Executor(config, path),
                          verify=VerifyAgent(config, path))
    assert run("ask", ["Восстанови работу сайта"], path) == 0
    tasks = Tasks(path)

    def state(expected):
        row, = tasks.status()
        print(row["state"], row["message"].replace(os.environ["LAB_HOST_FINGERPRINT"], "<ключ хоста>"))
        assert row["state"] == expected

    assert worker.step()
    state("awaiting_approval")
    assert not worker.step()
    with connection(path) as db:
        assert not db.execute("SELECT * FROM operations").fetchall()
    assert run("approve", ["1"], path) == 0
    state("executing")
    assert worker.step()
    state("verifying")
    worker.recover()
    assert worker.step()
    state("done")
    assert not worker.step()
    log = tmp_path / "journal.jsonl"
    Journal(path, log).flush()
    commands = [event for event in map(json.loads, log.read_text().splitlines()) if event["type"] == "command"]
    for event in commands:
        print(event["actor"], event["exit_code"], event["details"])
    writes = [e["content"] for e in commands if e["details"]["tool"] == "service_operation"]
    assert writes == ["sudo -n -- supervisorctl start loyalty"]
    statuses = [e["details"]["summary"]["http_status"] for e in commands if e["details"]["tool"] == "web"]
    assert statuses == [502, 502, 200]
    assert [e["actor"] for e in commands[-2:]] == ["verify", "verify"]
    with connection(path) as db:
        assert not db.execute("SELECT * FROM llm_calls").fetchall()

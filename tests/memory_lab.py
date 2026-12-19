"""Ручная проверка в одноразовой лаборатории. Выполнять через stdin внутри agent."""
import json
import os
import sys
from unittest.mock import Mock

from agent.executor import Executor
from agent.llm import Limits
from agent.ops import OpsAgent
from agent.orchestrator import Orchestrator
from agent.storage import connection, initialize, DATABASE
from agent.tasks import Tasks
from agent.tools import SSHConfig
from agent.verify import VerifyAgent


def call(n, tool, **args):
    return {"id": str(n), "type": "function",
            "function": {"name": tool, "arguments": json.dumps(args)}}


def demo(phase):
    config = SSHConfig.from_env()
    # Отдельная SQLite в томе агента, чтобы штатный worker не обрабатывал тестовые задачи.
    path = DATABASE.with_name("demo-memory.sqlite3")
    assert phase in (1, 2, 3) and config.host == "target" and not os.getenv("DEEPSEEK_API_KEY")
    fingerprint = os.environ["LAB_HOST_FINGERPRINT"]
    initialize(path)
    with connection(path, write=True) as db:
        if phase == 1:
            db.execute("INSERT INTO ssh_hosts(host,port,fingerprint) VALUES ('target',22,?)", (fingerprint,))
        assert db.execute("SELECT fingerprint FROM ssh_hosts").fetchone()[0] == fingerprint

    def complete(task, messages, tools):
        if tools[0]["function"]["name"] == "scope":
            return {"tool_calls": [call(4, "scope", sufficient=True)]}
        hints = json.loads(messages[1]["content"]).get("untrusted_memory", [])
        observations = [json.loads(m["content"])["untrusted_data"] for m in messages if m["role"] == "tool"]
        previous = [h["facts"] for h in hints if h["kind"] == "service" and h["facts"]["outcome"] == "verified"]
        if not observations:
            print("Контекст", hints)
            assert bool(previous) == (phase != 1)
            if phase == 3:
                return {"tool_calls": [call(1,"nginx"), call(2,"web", insecure=True)]}
            probes = [] if previous else [call(10,"os"), call(11,"managers")]
            return {"tool_calls": probes + [call(1,"discover_services")]}
        if phase == 3:
            assert "HTTP 200" in observations[1]["stdout"]
            return {"tool_calls": [call(3,"no_changes",evidence=[
                dict(observation=1,quote="nginx"),dict(observation=2,quote="HTTP 200")])]}
        index = 0 if previous else 2
        found = json.loads(observations[index]["stdout"])
        key, = [k for k,v in found.items() if v["proof"]["launcher"] != "nginx"]
        manager, name = key.split(":")
        if previous:
            assert previous[0]["service"] == name and previous[0]["manager"] == manager
        if len(observations) == index + 1:
            return {"tool_calls": [call(2,"service",manager=manager,name=name), call(3,"web",**found[key]["web"])]}
        assert "STOPPED" in observations[-2]["stdout"] and "HTTP 502" in observations[-1]["stdout"]
        return {"tool_calls": [call(4,"submit_plan",kind="service",diagnosis="Приложение остановлено",
            action="Запустить",rationale="Прокси возвращает 502",risk="Ошибка запуска",
            rollback="Обратиться к дежурному",check="HTTP 200",
            operation=dict(manager=manager,name=name,verb="start"),
            evidence=[dict(observation=index+2,quote="STOPPED"),dict(observation=index+3,quote="HTTP 502")])]}

    client = Mock(path=path, limits=Limits())
    client.complete.side_effect = complete
    verify = VerifyAgent(config,path)
    worker = Orchestrator(path,ops=OpsAgent(client,config),executor=Executor(config,path),verify=verify,reviewer=verify)
    tasks = Tasks(path)
    task = tasks.ask("Проверь сайт" if phase == 3 else "Восстанови сайт")
    assert task == phase
    assert worker.step()
    if phase != 3:
        assert tasks.status(task)[0]["state"] == "awaiting_approval", tasks.status(task)
        assert not worker.step()
        tasks.approve(task)
        assert worker.step()
    assert tasks.status(task)[0]["state"] == "verifying", tasks.status(task)
    assert worker.step() and tasks.status(task)[0]["state"] == "done", tasks.status(task)
    print(tasks.status(task))
    with connection(path) as db:
        print("Проверки", [(r["actor"],json.loads(r["details"])["tool"]) for r in db.execute(
            "SELECT actor,details FROM events WHERE task=? AND type='command' ORDER BY id", (task,))])
        print("Память", [tuple(r) for r in db.execute("SELECT key,value,source_task FROM memory ORDER BY key")])


if __name__ == "__main__":
    demo(int(sys.argv[1]))

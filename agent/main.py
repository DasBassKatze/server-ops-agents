import fcntl
import logging
import signal
import sqlite3
from threading import Event

from agent.llm import Client, OpsError
from agent.ops import OpsAgent
from agent.executor import Executor
from agent.services import managed_services
from agent.verify import VerifyAgent
from agent.tools import SSHConfig
from agent.journal import Journal
from agent.orchestrator import Orchestrator
from agent.storage import DATABASE, initialize


def main():
    stop = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    with DATABASE.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        initialize()
        reviewer = executor = unavailable = None
        try:
            config = SSHConfig.from_env()
            managed_services()
            reviewer = VerifyAgent(config)
            executor = Executor(config)
            ops = OpsAgent(Client.from_env(), config)
        except OpsError as exc:
            unavailable = str(exc)
            logging.warning("%s", exc)
            ops = None
        except (ValueError, KeyError):
            unavailable = "Некорректная конфигурация SSH или MANAGED_SERVICES. Проверьте параметры."
            logging.warning("%s", unavailable)
            ops = None
        worker = Orchestrator(ops=ops, unavailable=unavailable, reviewer=reviewer, verify=reviewer, executor=executor,
                              postgres=reviewer.postgres if reviewer else None)
        journal = Journal()
        recovering = True
        while True:
            try:
                if recovering:
                    worker.recover()
                    recovering = False
                if journal.flush():
                    continue
                if stop.is_set():
                    break
                if not worker.step():
                    stop.wait(0.5)
            except (OSError, sqlite3.Error) as exc:
                logging.error("Хранилище недоступно (%s)", type(exc).__name__)
                recovering = True
                if stop.wait(2):
                    break


if __name__ == "__main__":
    main()

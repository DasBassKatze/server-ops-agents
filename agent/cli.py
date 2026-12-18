#!/usr/local/bin/python
import json
import sqlite3
import sys
from pathlib import Path

from agent.models import Conflict
from agent.storage import DATABASE, initialize
from agent.tasks import Tasks


def run(command, args, path=DATABASE):
    try:
        if command not in ("ask", "status", "approve", "reject", "reply"):
            raise Conflict("Неизвестная команда")
        if len(args) not in {"ask": (1,), "status": (0, 1), "approve": (1,),
                              "reject": (2,), "reply": (2,)}[command]:
            raise Conflict("Неверное количество аргументов")
        if command != "ask" and args:
            value = args[0]
            if not (value.isascii() and value.isdigit() and len(value) <= 19
                    and 0 < int(value) < 2**63):
                raise Conflict("Некорректный ID задачи")
            args = [int(value), *args[1:]]
        initialize(path)
        tasks = Tasks(path)
        if command == "ask":
            print(tasks.ask(*args))
        elif command == "status":
            print(json.dumps(tasks.status(*args), ensure_ascii=False))
        elif command == "approve":
            tasks.approve(*args)
        elif command == "reject":
            tasks.reject(*args)
        else:
            tasks.reply(*args)
        return 0
    except Conflict as exc:
        print(exc, file=sys.stderr)
        return 2
    except (sqlite3.Error, OSError, RuntimeError) as exc:
        print(f"Ошибка хранилища ({type(exc).__name__})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(run(Path(sys.argv[0]).name, sys.argv[1:]))

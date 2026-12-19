"""Явный запуск одной диагностики для открытой задачи, без смены её состояния."""
import argparse
import json
import sqlite3
import sys
from dataclasses import asdict

from agent.storage import initialize
from agent.tools import Diagnostics, SSHConfig, SSHError


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task", type=int)
    parser.add_argument("tool")
    parser.add_argument("params", nargs="?", default="{}")
    args = parser.parse_args()
    try:
        params = json.loads(args.params)
        if not isinstance(params, dict) or not 0 < args.task < 2**63:
            raise ValueError("Нужны номер задачи и объект JSON")
        initialize()
        result = Diagnostics(args.task, SSHConfig.from_env()).run(args.tool, **params)
        print(json.dumps(asdict(result), ensure_ascii=False))
        return 0 if result.exit_code == 0 else 1
    except (ValueError, SSHError) as exc:
        print(str(exc), file=sys.stderr)
    except (KeyError, OSError, sqlite3.Error, TypeError):
        print("Проверьте параметры, настройки SSH и доступность SQLite", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())

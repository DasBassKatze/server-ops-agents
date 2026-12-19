"""Однократная отправка согласованной операции по SSH."""
import time

from agent.journal import record
from agent.models import Conflict, Plan, State
from agent.services import Manager, ServiceOperation, Verb, observe
from agent.storage import DATABASE, connection
from agent.tasks import check_replay, current_plan, task_row
from agent.tools import Diagnostics, SSHError
from agent.tools.ssh import _exchange, _Trust, identity


class Stale(Exception):
    """Отправки ещё не было. Нужен новый план."""


def command_for(op: ServiceOperation) -> str:
    if not isinstance(op, ServiceOperation) or not op.allowed():
        raise Stale("Изменились разрешения или адрес приложения.")
    if op.manager == Manager.SYSTEMD:
        return f"sudo -n -- systemctl {op.verb} -- {op.name}.service"
    if op.verb == Verb.RELOAD:
        return "sudo -n -- supervisorctl signal HUP nginx"
    return f"sudo -n -- supervisorctl {op.verb} {op.name}"


class Executor:
    def __init__(self, config, path=DATABASE):
        self.config, self.path = config, path

    @staticmethod
    def _check(db, task, version, plan):
        row = task_row(db, task)
        if row["state"] != State.EXECUTING or row["version"] != version:
            raise Conflict("Задача не ожидает эту операцию")
        stored = current_plan(db, row, approved=True)
        if not plan.operation or plan.data_change or stored["body"] != plan.serialize():
            raise Conflict("Операция отличается от одобренной")
        if db.execute("SELECT 1 FROM operations WHERE task=? AND version=?", (task, version)).fetchone():
            raise Conflict("Операция уже зарегистрирована")
        check_replay(db, task, plan)
        if time.time() >= stored["expires_at"]:
            raise Stale("Истёк срок действия плана.")

    def execute(self, task: int, version: int, plan: Plan) -> int:
        with connection(self.path) as db:
            self._check(db, task, version, plan)
        if identity(self.path, self.config) != plan.target:
            raise Stale("Изменилась идентичность сервера.")
        op = plan.operation
        command = command_for(op)
        trust = _Trust(self.path, self.config)
        claimed = False

        def claim():
            nonlocal claimed
            if f"{self.config.host}:{self.config.port} {trust.fingerprint}" != plan.target:
                raise Stale("Другой ключ SSH-сервера.")
            try:
                probe = Diagnostics(task, self.config, path=self.path)
                now = observe(probe, op)
                op.confirm(probe, now.pid)
            except ValueError:
                raise Stale("Не подтверждены состояние или принадлежность службы.") from None
            if now.fingerprint(plan.target, op) != plan.fingerprint or not op.allowed():
                raise Stale("Изменились служба, приложение или политика.")
            # Уникальный ключ (task,version) фиксируется до первой возможной отправки.
            with connection(self.path, write=True) as db:
                self._check(db, task, version, plan)
                db.execute("INSERT INTO operations(task,version,state) VALUES (?,?,'started')", (task, version))
                record(db, task, "system", "result", f"Операция зарегистрирована — {op.describe()}.",
                       version=version)
            claimed = True

        code = -1
        try:
            result = _exchange(self.config, trust, command, before_send=claim)
            code = result.exit_code
            if code < 0:
                raise SSHError("Нет кода завершения операции")
            return code
        finally:
            if claimed:
                with connection(self.path, write=True) as db:
                    record(db, task, "ops", "command", command, version=version, exit_code=code,
                           details={"tool": "service_operation", "args": {
                               "manager": op.manager, "name": op.name, "verb": op.verb}})

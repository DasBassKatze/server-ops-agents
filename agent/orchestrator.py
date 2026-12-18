import time
from typing import Protocol

from agent.journal import record
from agent.models import Conflict, Plan, Question, State, Verdict, digest, required
from agent.storage import DATABASE, connection
from agent.tasks import current_plan, invalidate, move, task_row


class Ops(Protocol):
    def investigate(self, request: str, history: list[dict]) -> Question | Plan: ...


class Executor(Protocol):
    """Доверенный исполнитель обязан также проверять условия в момент записи."""
    def fingerprint(self, plan: Plan) -> str: ...
    def verified_backup(self, plan: Plan) -> str: ...
    def execute(self, plan: Plan) -> str: ...


class Verify(Protocol):
    def check(self, request: str, plan: Plan) -> Verdict: ...


class Orchestrator:
    def __init__(self, path=DATABASE, *, ops: Ops | None = None,
                 executor: Executor | None = None, verify: Verify | None = None,
                 ttl=900):
        self.path = path
        self.ops, self.executor, self.verify = ops, executor, verify
        self.ttl = ttl

    def recover(self):
        # Между началом операции и фиксацией результата возможен обрыв связи.
        with connection(self.path, write=True) as db:
            for op in db.execute("SELECT task FROM operations WHERE state='started'").fetchall():
                self._fail(db, task_row(db, op["task"]), "Результат операции неизвестен. Нужна ручная проверка.")

    def step(self):
        handlers = {}
        if self.ops is not None:
            handlers[State.INVESTIGATING] = self._investigate
        if self.executor is not None and self.verify is not None:
            handlers[State.EXECUTING] = self._execute
        if self.verify is not None:
            handlers[State.VERIFYING] = self._verify
        if not handlers:
            return False
        with connection(self.path) as db:
            marks = ",".join("?" for _ in handlers)
            row = db.execute(
                f"""SELECT * FROM tasks WHERE state IN ({marks}) ORDER BY
                    CASE state WHEN 'verifying' THEN 0 WHEN 'executing' THEN 1 ELSE 2 END,
                    updated_at,id LIMIT 1""",
                tuple(handlers),
            ).fetchone()
        if row is None:
            return False
        try:
            handlers[row["state"]](row)
        except Exception as exc:
            with connection(self.path, write=True) as db:
                if task_row(db, row["id"])["revision"] == row["revision"]:
                    self._fail(db, row, f"Ошибка обработки ({type(exc).__name__}).")
        return True

    @staticmethod
    def _fail(db, row, message):
        unknown = db.execute(
            "UPDATE operations SET state='unknown' WHERE task=? AND version=? AND state='started'",
            (row["id"], row["version"]),
        ).rowcount
        if unknown:
            message = "Результат операции неизвестен. Автоповтор запрещён, нужна ручная проверка."
        move(db, row, State.FAILED, message)
        record(db, row["id"], "system", "result", message, version=row["version"])

    def _investigate(self, row):
        task = row["id"]
        with connection(self.path) as db:
            history = [dict(e) for e in db.execute(
                "SELECT actor,type,content,version FROM events WHERE task=? ORDER BY id", (task,)
            )]
        answer = self.ops.investigate(row["request"], history)
        with connection(self.path, write=True) as db:
            if isinstance(answer, Question):
                move(db, row, State.REPLY, answer.text)
                record(db, task, "ops", "question", answer.text)
                return
            if not isinstance(answer, Plan):
                raise Conflict("Ожидался вопрос или план")
            version = row["version"] + 1
            body = answer.serialize()
            expires = int(time.time()) + self.ttl
            token = digest(task, version, body, expires)
            db.execute("INSERT INTO plans(task,version,body,digest,expires_at) VALUES (?,?,?,?,?)",
                       (task, version, body, token, expires))
            message = f"План №{version} ({token[:12]})\n{body}"
            move(db, row, State.APPROVAL, message, version=version)
            record(db, task, "ops", "plan", message, version=version)

    def _execute(self, row):
        task, version = row["id"], row["version"]
        with connection(self.path) as db:
            stored = current_plan(db, row, approved=True)
        plan = Plan.load(stored["body"])
        valid = (time.time() < stored["expires_at"] and
                 self.executor.fingerprint(plan) == plan.fingerprint)
        backup = None
        if valid and plan.data_change:
            backup = required(self.executor.verified_backup(plan))
            valid = self.executor.fingerprint(plan) == plan.fingerprint
        with connection(self.path, write=True) as db:
            fresh = task_row(db, task)
            if fresh["revision"] != row["revision"]:
                raise Conflict("Задача изменилась")
            current_plan(db, fresh, approved=True)
            if not valid or time.time() >= stored["expires_at"]:
                invalidate(db, row)
                return
            db.execute("INSERT INTO operations(task,version,state,backup_ref) VALUES (?,?,'started',?)",
                       (task, version, backup))
        result = required(self.executor.execute(plan))
        with connection(self.path, write=True) as db:
            db.execute("UPDATE operations SET state='completed',result=? WHERE task=? AND version=?",
                       (result, task, version))
            move(db, row, State.VERIFYING, "Операция выполнена. Требуется проверка Verify.")
            record(db, task, "ops", "result", result, version=version)

    def _verify(self, row):
        with connection(self.path) as db:
            plan = current_plan(db, row, approved=True)
            if not db.execute(
                "SELECT 1 FROM operations WHERE task=? AND version=? AND state='completed'",
                (row["id"], row["version"]),
            ).fetchone():
                raise Conflict("Нет результата исполнения")
        verdict = self.verify.check(row["request"], Plan.load(plan["body"]))
        if not isinstance(verdict, Verdict) or type(verdict.passed) is not bool:
            raise Conflict("Неверный результат проверки")
        with connection(self.path, write=True) as db:
            state = State.DONE if verdict.passed else State.INVESTIGATING
            move(db, row, state, verdict.message)
            record(db, row["id"], "verify", "verify", verdict.message, version=row["version"])
            record(db, row["id"], "system", "result", state, version=row["version"])

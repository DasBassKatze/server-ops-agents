import json
from dataclasses import asdict
import time

from agent.services import Endpoint
from typing import Protocol

from agent import memory
from agent.executor import Executor, Stale
from agent.pgexecutor import Postgres
from agent.llm import OpsError
from agent.journal import record, recover_pending
from agent.models import Conflict, NoChanges, Plan, Question, State, Verdict, digest, required
from agent.storage import DATABASE, connection
from agent.tasks import check_replay, current_plan, invalidate, move, task_row


class Ops(Protocol):
    def investigate(self, task: int, request: str, history: list[dict]) -> Question | Plan | NoChanges: ...


class DataExecutor(Protocol):
    """Доверенный исполнитель обязан также проверять условия в момент записи."""
    def fingerprint(self, plan: Plan) -> str: ...
    def verified_backup(self, plan: Plan) -> str: ...
    def execute(self, plan: Plan) -> str: ...


class Verify(Protocol):
    def check(self, task: int, request: str, plan: Plan) -> Verdict: ...


class DiagnosticVerify(Protocol):
    def check_no_changes(self, task: int, request: str, target: str, endpoint: Endpoint) -> Verdict: ...


class Orchestrator:
    def __init__(self, path=DATABASE, *, ops: Ops | None = None,
                 executor: Executor | None = None, verify: Verify | None = None,
                 reviewer: DiagnosticVerify | None = None,
                 data_executor: DataExecutor | None = None, postgres: Postgres | None = None, ttl=900, unavailable=None):
        self.unavailable = unavailable
        self.postgres = postgres
        self.data_executor = data_executor
        self.reviewer = reviewer
        self.path = path
        self.ops, self.executor, self.verify = ops, executor, verify
        self.ttl = ttl

    def recover(self):
        # Между началом операции и фиксацией результата возможен обрыв связи.
        with connection(self.path, write=True) as db:
            interrupted = recover_pending(db)
            for op in db.execute("SELECT task FROM operations WHERE state='started'").fetchall():
                interrupted.discard(op["task"])
                self._fail(db, task_row(db, op["task"]), "Результат операции неизвестен. Нужна ручная проверка.")

            for task in interrupted:
                row = task_row(db, task)
                if row["state"] in (State.INVESTIGATING, State.EXECUTING, State.VERIFYING):
                    self._fail(db, row, "Прервана удалённая команда. Повторный запуск заблокирован.")

    def step(self):
        handlers = {}
        if self.ops is not None:
            handlers[State.INVESTIGATING] = self._investigate
        if (self.executor or self.data_executor or self.postgres) and self.verify is not None:
            handlers[State.EXECUTING] = self._execute
        if self.verify is not None or self.reviewer is not None:
            handlers[State.VERIFYING] = self._verify
        if self.unavailable:
            for state in (State.INVESTIGATING, State.EXECUTING, State.VERIFYING):
                handlers.setdefault(state, self._unavailable)
        if not handlers:
            return False
        with connection(self.path) as db:
            marks = ",".join("?" for _ in handlers)
            row = db.execute(
                f"""SELECT tasks.*, n.target AS review_target, n.endpoint FROM tasks
                    LEFT JOIN no_changes n ON n.task=tasks.id AND n.revision=tasks.revision
                    WHERE state IN ({marks}) AND (state!='verifying' OR
                        CASE WHEN n.task IS NULL THEN ? ELSE ? END) ORDER BY
                    CASE state WHEN 'verifying' THEN 0 WHEN 'executing' THEN 1 ELSE 2 END,
                    updated_at,id LIMIT 1""",
                (*handlers, self.verify is not None or bool(self.unavailable), self.reviewer is not None or bool(self.unavailable)),
            ).fetchone()
        if row is None:
            return False
        try:
            handlers[row["state"]](row)
        except Exception as exc:
            with connection(self.path, write=True) as db:
                if task_row(db, row["id"])["revision"] == row["revision"]:
                    message = str(exc) if isinstance(exc, OpsError) else f"Ошибка обработки ({type(exc).__name__})."
                    self._fail(db, row, message)
        return True

    def _unavailable(self, row):
        with connection(self.path, write=True) as db:
            self._fail(db, row, "Ops недоступен. " + self.unavailable)

    def _fail(self, db, row, message):
        unknown = db.execute(
            "UPDATE operations SET state='unknown' WHERE task=? AND version=? AND state='started'",
            (row["id"], row["version"]),
        ).rowcount
        if unknown:
            try:
                plan = Plan.load(current_plan(db, row, approved=True)["body"])
            except (ValueError, KeyError, TypeError):
                # Повреждённому плану нельзя доверять даже как источнику подсказок.
                plan = None
            if plan:
                memory.outcome(db, row["id"], plan.target, plan, "unknown")
            message = "Результат операции неизвестен. Автоповтор запрещён, нужна ручная проверка."
            if plan and plan.change and self.postgres and self.verify:
                message = "Исход транзакции неизвестен. Назначена сверка без повторной записи."
                move(db, row, State.VERIFYING, message)
                record(db, row["id"], "system", "result", message, version=row["version"])
                return
        move(db, row, State.FAILED, message)
        record(db, row["id"], "system", "result", message, version=row["version"])

    def _reconcile(self, row, plan):
        task, version = row["id"], row["version"]
        result = self.postgres.reconcile(task, plan)
        messages = {
            "expected": "Состояние соответствует согласованному результату. Требуется независимая проверка.",
            "original": "Виден исходный снимок. Завершение транзакции не доказано.",
            "different": "Состояние отличается от обоих снимков.",
            "unavailable": "Не удалось получить достоверный снимок.",
        }
        with connection(self.path, write=True) as db:
            if task_row(db, task)["revision"] != row["revision"]:
                raise Conflict("Задача уже изменилась")
            message = "Сверка PostgreSQL. " + messages[result]
            record(db, task, "ops", "result", message, version=version,
                   details={"reconciliation": result})
            if result != "expected":
                self._fail(db, row, message + " Повтор заблокирован. Нужна ручная проверка.")
                return False
            db.execute("UPDATE operations SET state='completed',result=? "
                       "WHERE task=? AND version=? AND state='unknown'",
                       ("Ожидаемое состояние подтверждено сверкой", task, version))
            if row["state"] == State.INVESTIGATING:
                move(db, row, State.VERIFYING, message)
        return True

    def _investigate(self, row):
        task = row["id"]
        with connection(self.path) as db:
            history = [dict(e) for e in db.execute(
                "SELECT actor,type,content,version FROM events WHERE task=? ORDER BY id", (task,)
            )]
            executed = db.execute("SELECT 1 FROM operations WHERE task=? AND version=? "
                                  "AND state='completed' AND result IS NOT 'ROLLBACK'",
                                  (task, row["version"])).fetchone()
            prior = Plan.load(current_plan(db, row, approved=True)["body"]) if executed else None
        if prior and prior.change and self.postgres:
            # После отрицательного Verify Ops сверяет исходный план, не формирует новый.
            self._reconcile(row, prior)
            return
        answer = self.ops.investigate(task, row["request"], history)
        with connection(self.path, write=True) as db:
            if isinstance(answer, Question):
                move(db, row, State.REPLY, answer.text)
                record(db, task, "ops", "question", answer.text)
                return
            if isinstance(answer, NoChanges):
                if row["version"] or not isinstance(answer.endpoint, Endpoint):
                    raise Conflict("Нельзя подменить план проверкой доступности")
                move(db, row, State.VERIFYING, answer.summary)
                db.execute("INSERT INTO no_changes(task,revision,target,insecure,endpoint) VALUES (?,?,?,?,?)",
                           (task, row["revision"] + 1, required(answer.target), answer.endpoint.insecure,
                            json.dumps(asdict(answer.endpoint))))
                record(db, task, "ops", "result", answer.summary)
                return
            if not isinstance(answer, Plan):
                raise Conflict("Ожидался вопрос или план")
            try:
                check_replay(db, task, answer)
            except Conflict as exc:
                self._fail(db, row, str(exc))
                return
            version = row["version"] + 1
            body = answer.serialize()
            expires = int(time.time()) + self.ttl
            token = digest(task, version, body, expires)
            db.execute("INSERT INTO plans(task,version,body,digest,expires_at) VALUES (?,?,?,?,?)",
                       (task, version, body, token, expires))
            deadline = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(expires))
            message = f"План №{version} ({token[:12]}), действует до {deadline}\n{answer.describe()}"
            move(db, row, State.APPROVAL, message, version=version)
            record(db, task, "ops", "plan", message, version=version)

    def _execute(self, row):
        task, version = row["id"], row["version"]
        with connection(self.path) as db:
            stored = current_plan(db, row, approved=True)
        plan = Plan.load(stored["body"])
        if plan.change and plan.data_change and self.postgres:
            try:
                applied = self.postgres.execute(task, version, plan)
            except Stale as exc:
                with connection(self.path, write=True) as db:
                    memory.outcome(db, task, plan.target, plan, "stale")
                    invalidate(db, row, str(exc))
                return
            if applied:
                self._completed(row, "Транзакция PostgreSQL подтверждена.")
            else:
                with connection(self.path, write=True) as db:
                    db.execute("UPDATE operations SET state='completed',result='ROLLBACK' "
                               "WHERE task=? AND version=? AND state='started'", (task,version))
                    memory.outcome(db, task, plan.target, plan, "rollback")
                    invalidate(db, row, "Транзакция отменена из-за расхождения или блокировки.")
            return
        if plan.operation is not None and self.executor is not None:
            try:
                code = self.executor.execute(task, version, plan)
            except Stale as exc:
                with connection(self.path, write=True) as db:
                    memory.outcome(db, task, plan.target, plan, "stale")
                    invalidate(db, row, str(exc))
                return
            result = f"{plan.operation.describe()} — код завершения {code}."
            self._completed(row, result, failed=code != 0)
            return
        if not plan.data_change or self.data_executor is None:
            raise OpsError("Для этого типа плана нет исполнителя. Изменения не отправлены.")
        valid = (time.time() < stored["expires_at"] and
                 self.data_executor.fingerprint(plan) == plan.fingerprint)
        backup = None
        if valid and plan.data_change:
            backup = required(self.data_executor.verified_backup(plan))
            valid = self.data_executor.fingerprint(plan) == plan.fingerprint
        with connection(self.path, write=True) as db:
            fresh = task_row(db, task)
            if fresh["revision"] != row["revision"]:
                raise Conflict("Задача изменилась")
            current_plan(db, fresh, approved=True)
            if not valid or time.time() >= stored["expires_at"]:
                invalidate(db, row)
                return
            check_replay(db, task, plan)
            db.execute("INSERT INTO operations(task,version,state,backup_ref) VALUES (?,?,'started',?)",
                       (task, version, backup))
        self._completed(row, required(self.data_executor.execute(plan)))

    def _completed(self, row, result, *, failed=False):
        task, version = row["id"], row["version"]
        with connection(self.path, write=True) as db:
            changed = db.execute(
                "UPDATE operations SET state='completed',result=? WHERE task=? AND version=? AND state='started'",
                (result, task, version))
            if changed.rowcount != 1:
                raise Conflict("Нет начатой операции")
            if failed:
                plan = Plan.load(current_plan(db, row, approved=True)["body"])
                memory.outcome(db, task, plan.target, plan, "command_failed")
                move(db, row, State.FAILED, result + " Проверьте состояние вручную. Автоповтор запрещён.")
            else:
                move(db, row, State.VERIFYING, "Операция выполнена. Требуется проверка Verify.")
            record(db, task, "ops", "result", result, version=version)

    def _verify_operation(self, row):
        with connection(self.path) as db:
            plan = current_plan(db, row, approved=True)
            op = db.execute("SELECT state,result FROM operations WHERE task=? AND version=?",
                            (row["id"], row["version"])).fetchone()
        approved = Plan.load(plan["body"])
        if not op or op["result"] == "ROLLBACK":
            raise Conflict("Нет результата исполнения")
        if op["state"] == "unknown" and approved.change and self.postgres:
            if not self._reconcile(row, approved):
                return None
        elif op["state"] != "completed":
            raise Conflict("Нет результата исполнения")
        return approved, self.verify.check(row["id"], row["request"], approved)

    def _verify(self, row):
        if row["review_target"] is not None:
            plan = None
            verdict = self.reviewer.check_no_changes(
                row["id"], row["request"], row["review_target"],
                Endpoint(**json.loads(row["endpoint"])) if row["endpoint"] else None)
        else:
            checked = self._verify_operation(row)
            if checked is None:
                return
            plan, verdict = checked
        if not isinstance(verdict, Verdict) or type(verdict.passed) is not bool:
            raise Conflict("Неверный результат проверки")
        with connection(self.path, write=True) as db:
            state = State.DONE if verdict.passed else State.INVESTIGATING
            memory.outcome(db, row["id"], plan.target if plan else row["review_target"], plan,
                           "verified" if verdict.passed else "unconfirmed", verdict.http,
                           endpoint=row["endpoint"])
            message = verdict.message
            if (not verdict.passed and plan and plan.change and db.execute(
                    "SELECT 1 FROM events WHERE task=? AND version=? AND type='verify'",
                    (row["id"], row["version"])).fetchone()):
                state = State.FAILED
                message += " Повторная проверка не пройдена. Запись заблокирована, нужна ручная сверка."
            move(db, row, state, message)
            record(db, row["id"], "verify", "verify", verdict.message, version=row["version"])
            record(db, row["id"], "system", "result", state, version=row["version"])

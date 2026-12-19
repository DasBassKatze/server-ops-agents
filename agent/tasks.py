import time

from agent.journal import record
from agent.models import Conflict, Plan, State, check_transition, digest, required
from agent.storage import DATABASE, connection


def task_row(db, task):
    row = db.execute("SELECT * FROM tasks WHERE id=?", (task,)).fetchone()
    if row is None:
        raise Conflict("Задача не найдена")
    return row


def move(db, row, state, message, *, version=None):
    """Только для контроллера и оркестратора. Проверка снимка защищает от поздних ответов."""
    check_transition(row["state"], state)
    changed = db.execute(
        """UPDATE tasks SET state=?, message=?, version=coalesce(?,version),
           revision=revision+1, updated_at=CURRENT_TIMESTAMP
           WHERE id=? AND revision=? AND state=?""",
        (state, required(message), version, row["id"], row["revision"], row["state"]),
    )
    if changed.rowcount != 1:
        raise Conflict("Задача уже изменилась")


def current_plan(db, row, *, approved=False):
    key = row["id"], row["version"]
    plan = db.execute("SELECT * FROM plans WHERE task=? AND version=?", key).fetchone()
    if plan is None or digest(*key, plan["body"], plan["expires_at"]) != plan["digest"]:
        raise Conflict("Нарушена целостность плана")
    if approved and not db.execute(
        """SELECT 1 FROM decisions WHERE task=? AND version=? AND digest=?
           AND decision='approval'""", (*key, plan["digest"])
    ).fetchone():
        raise Conflict("Нет согласования для этой версии плана")
    return plan


def check_replay(db, task, plan):
    """Проверяется также под BEGIN IMMEDIATE непосредственно перед отправкой."""
    rows = db.execute("""SELECT version,state,result FROM operations
                         WHERE task=? ORDER BY version""", (task,))
    for op in rows:
        if op["state"] == "completed" and op["result"] == "ROLLBACK":
            continue
        if op["state"] != "completed":
            raise Conflict("Исход предыдущей операции неизвестен. Повтор заблокирован.")
        previous = Plan.load(current_plan(db, {"id": task, "version": op["version"]}, approved=True)["body"])
        if previous.target != plan.target:
            raise Conflict("После исполнения операции нельзя сменить сервер в этой задаче.")
        if previous.data_change or plan.data_change:
            # Новый фильтр, список ID или UUID не должны открывать вторую запись.
            raise Conflict("В задаче уже выполнена операция. Для изменения данных нужна отдельная задача.")
        if not previous.operation or not plan.operation or (
                set(previous.operation.proof.aliases) & set(plan.operation.proof.aliases)):
            raise Conflict("Службой уже управляли в этой задаче. Повтор заблокирован.")


def invalidate(db, row, reason=""):
    message = "План устарел. Требуются повторная диагностика и новое одобрение."
    if reason:
        message += " " + reason
    move(db, row, State.INVESTIGATING, message)
    record(db, row["id"], "system", "result", message, version=row["version"])


class Tasks:
    def __init__(self, path=DATABASE):
        self.path = path

    def ask(self, text):
        with connection(self.path, write=True) as db:
            task = db.execute(
                "INSERT INTO tasks(request,state,message) VALUES (?,?,?)",
                (required(text), State.INVESTIGATING, "Задача принята. Ожидает диагностики Ops."),
            ).lastrowid
            record(db, task, "human", "task", text)
            return task

    def status(self, task=None):
        with connection(self.path) as db:
            rows = db.execute(
                """SELECT CAST(id AS TEXT) AS id, state, message FROM tasks
                   WHERE (? IS NULL OR tasks.id=?) ORDER BY tasks.id""", (task, task)
            )
            return [dict(r) for r in rows]

    def reply(self, task, text):
        with connection(self.path, write=True) as db:
            row = task_row(db, task)
            if row["state"] != State.REPLY:
                raise Conflict("Задача не ожидает ответа")
            record(db, task, "human", "reply", required(text))
            move(db, row, State.INVESTIGATING, "Ответ получен. Ожидает диагностики Ops.")

    def approve(self, task):
        self._decide(task, "approval", "План одобрен")

    def reject(self, task, reason):
        self._decide(task, "rejection", required(reason))

    def _decide(self, task, kind, reason):
        with connection(self.path, write=True) as db:
            row = task_row(db, task)
            if row["state"] != State.APPROVAL:
                raise Conflict("Задача не ожидает согласования")
            plan = current_plan(db, row)
            if kind == "approval" and plan["expires_at"] <= time.time():
                invalidate(db, row)
            else:
                if kind == "approval":
                    check_replay(db, task, Plan.load(plan["body"]))
                db.execute(
                    "INSERT INTO decisions(task,version,digest,decision,reason) VALUES (?,?,?,?,?)",
                    (task, row["version"], plan["digest"], kind, reason),
                )
                record(db, task, "human", kind, reason, version=row["version"])
                if kind == "approval":
                    move(db, row, State.EXECUTING, f"Одобрен план №{row['version']}. Ожидает исполнения.")
                else:
                    move(db, row, State.INVESTIGATING, "План отклонён. Требуется пересмотр.")
                return
        # Сначала фиксируем аннулирование, затем сообщаем об отказе.
        raise Conflict("Срок действия плана истёк")

import hashlib
import json
from dataclasses import asdict, dataclass
from enum import StrEnum

from agent.services import Endpoint, ServiceOperation, Snapshot


class Conflict(ValueError):
    """Недопустимый запрос либо устаревшее состояние задачи."""


class State(StrEnum):
    INVESTIGATING = "investigating"
    APPROVAL = "awaiting_approval"
    REPLY = "awaiting_reply"
    EXECUTING = "executing"
    VERIFYING = "verifying"
    DONE = "done"
    FAILED = "failed"


TRANSITIONS = {
    State.INVESTIGATING: {State.APPROVAL, State.REPLY, State.VERIFYING, State.FAILED},
    State.APPROVAL: {State.EXECUTING, State.INVESTIGATING, State.FAILED},
    State.REPLY: {State.INVESTIGATING, State.FAILED},
    State.EXECUTING: {State.INVESTIGATING, State.VERIFYING, State.FAILED},
    State.VERIFYING: {State.INVESTIGATING, State.DONE, State.FAILED},
    State.DONE: set(),
    State.FAILED: set(),
}


def check_transition(old, new):
    if new not in TRANSITIONS[old]:
        raise Conflict(f"Переход {old} → {new} запрещён")


def required(text):
    if not isinstance(text, str) or not text.strip():
        raise Conflict("Текст не может быть пустым")
    return text


@dataclass(frozen=True)
class Question:
    text: str


@dataclass(frozen=True)
class NoChanges:
    target: str
    endpoint: Endpoint
    summary: str


@dataclass(frozen=True)
class Plan:
    diagnosis: str
    action: str
    risk: str
    target: str
    fingerprint: str
    check: str
    data_change: bool = False
    count: int | None = None
    examples: tuple[str, ...] = ()
    rollback: str = ""
    rationale: str = ""
    evidence: tuple[str, ...] = ()
    selection: str = ""
    change: str = ""
    operation: ServiceOperation | None = None
    before: Snapshot | None = None

    def __post_init__(self):
        for text in (self.diagnosis, self.action, self.risk, self.target, self.fingerprint, self.check):
            required(text)
        if self.operation is not None or self.before is not None:
            if (self.data_change or not isinstance(self.operation, ServiceOperation)
                    or not isinstance(self.before, Snapshot) or not self.before.supports(self.operation.verb)
                    or self.before.pid != self.operation.proof.pid or self.action != self.operation.describe()
                    or self.fingerprint != self.before.fingerprint(self.target, self.operation)):
                raise Conflict("Операция не соответствует плану")
        if type(self.data_change) is not bool:
            raise Conflict("Не указан тип операции")
        if self.data_change:
            if type(self.count) is not int or self.count < 1 or not self.examples:
                raise Conflict("Для изменения данных нужны количество записей и примеры")
            for example in self.examples:
                required(example)
            required(self.rollback)

    def impact(self):
        if not self.change:
            return f"Затронуто записей — {self.count}"
        c = json.loads(self.change)
        schema = c.get("schema", "public")
        operation = "DELETE" if c["kind"] == "delete" else "UPDATE"
        tables = [f"{schema}.{c['table']} — {operation} {self.count}"]
        total = self.count
        if c.get("ledger"):
            tables.append(f"{schema}.{c['ledger']} — INSERT {self.count}")
            total += self.count
        if c["kind"] == "credit":
            tables.append(f"Получателей — {self.count}, сумма начисления — {self.count * c['amount']}")
        return "\n".join([*tables, f"Затронуто записей — {total}"])

    def describe(self):
        lines = [
            f"Сервер — {self.target}", f"Диагноз — {self.diagnosis}",
            *(f"Наблюдение — {e}" for e in self.evidence),
            f"Обоснование — {self.rationale}", f"Предложение — {self.action}",
        ]
        if self.operation:
            lines.append("Принадлежность — " + self.operation.proof.describe())
            lines.extend([f"Исходное состояние — {self.before.state}, PID {self.before.pid}, "
                          f"HTTP {self.before.http or 'нет ответа'} (curl {self.before.curl})",
                          f"Контроль приложения — {self.operation.endpoint.describe()}, ожидаются HTTP 2xx и совпадающие ответы Nginx и приложения"])
        if self.data_change:
            lines.extend([
                f"Выборка — {self.selection}", self.impact(),
                "Примеры — " + ", ".join(self.examples),
                "Перед изменением обязательны повторная проверка выборки и проверенная резервная копия.",
            ])
        lines.extend([f"Риск — {self.risk}", f"Откат — {self.rollback}", f"Проверка — {self.check}"])
        return "\n".join(lines)

    def serialize(self):
        return json.dumps(asdict(self), ensure_ascii=False, sort_keys=True)

    @classmethod
    def load(cls, body):
        fields = json.loads(body)
        fields["examples"] = tuple(fields["examples"])
        fields["evidence"] = tuple(fields.get("evidence", ()))
        if fields.get("operation") is not None:
            fields["operation"] = ServiceOperation.load(fields["operation"])
            fields["before"] = Snapshot(**fields["before"])
        return cls(**fields)


def digest(task, version, body, expires_at):
    return hashlib.sha256(f"{task}:{version}:{expires_at}:{body}".encode()).hexdigest()


@dataclass(frozen=True)
class Verdict:
    passed: bool
    message: str
    http: int | None = None

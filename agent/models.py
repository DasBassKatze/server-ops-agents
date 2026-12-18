import hashlib
import json
from dataclasses import asdict, dataclass
from enum import StrEnum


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
    State.INVESTIGATING: {State.APPROVAL, State.REPLY, State.FAILED},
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

    def __post_init__(self):
        for text in (self.diagnosis, self.action, self.risk, self.target, self.fingerprint, self.check):
            required(text)
        if type(self.data_change) is not bool:
            raise Conflict("Не указан тип операции")
        if self.data_change:
            if type(self.count) is not int or self.count < 1 or not self.examples:
                raise Conflict("Для изменения данных нужны количество записей и примеры")
            for example in self.examples:
                required(example)
            required(self.rollback)

    def serialize(self):
        return json.dumps(asdict(self), ensure_ascii=False, sort_keys=True)

    @classmethod
    def load(cls, body):
        fields = json.loads(body)
        fields["examples"] = tuple(fields["examples"])
        return cls(**fields)


def digest(task, version, body, expires_at):
    return hashlib.sha256(f"{task}:{version}:{expires_at}:{body}".encode()).hexdigest()


@dataclass(frozen=True)
class Verdict:
    passed: bool
    message: str

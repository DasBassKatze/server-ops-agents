import fcntl
import json
import os
from uuid import uuid4
from pathlib import Path

from agent.redact import mask
from agent.storage import DATABASE, connection

JOURNAL = Path("/var/log/agent/journal.jsonl")


def record(db, task, actor, kind, content, *, version=None, exit_code=None, details=None):
    """Вызывается в той же транзакции, что и изменение задачи."""
    event = db.execute(
        "INSERT INTO events(task,actor,type,content,version,exit_code) VALUES (?,?,?,?,?,?)",
        (task, actor, kind, mask(content), version, exit_code),
    )
    if details is not None:
        db.execute("UPDATE events SET details=? WHERE id=?",
                   (json.dumps(details, ensure_ascii=False, allow_nan=False), event.lastrowid))

    return event.lastrowid


def encode(row):
    event = {k: v for k, v in dict(row).items() if v is not None}
    event["content"] = mask(event["content"])
    if "details" in event:
        event["details"] = json.loads(event["details"])
    event["task"] = str(event["task"])
    return (json.dumps(event, ensure_ascii=False) + "\n").encode()


class Journal:
    """Единственный писатель. SQLite хранит события и границу подтверждённой записи."""

    def __init__(self, path=DATABASE, file=JOURNAL):
        self.path = path
        self.file = file

    def flush(self):
        # Ручная диагностика может выгружать журнал одновременно с worker.
        with self.file.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return self._flush()

    def _flush(self):
        with connection(self.path) as db:
            last, offset = db.execute("SELECT event_id,byte_offset FROM journal_cursor").fetchone()
            rows = db.execute("SELECT * FROM events WHERE id>? ORDER BY id LIMIT 100", (last,)).fetchall()
        if not self.file.exists():
            self.file.touch(mode=0o600)
        size = self.file.stat().st_size
        if size < offset:
            # Том журнала потерян. События остаются в БД.
            with connection(self.path, write=True) as db:
                db.execute("UPDATE journal_cursor SET event_id=0,byte_offset=0")
            return True
        if not rows and size == offset:
            return False
        if size > offset:
            # При потере БД нельзя затирать старый журнал на сохранившемся томе.
            # Если хвост не совпадает с ожидаемой выгрузкой, сохраняем исходный файл.
            expected = b"".join(encode(row) for row in rows)
            with self.file.open("rb") as source:
                source.seek(offset)
                tail = source.read(len(expected) + 1)
            if not expected.startswith(tail):
                self.file.rename(self.file.with_suffix(f".{uuid4().hex}.jsonl"))
                return True
        with self.file.open("r+b") as output:
            output.seek(offset)
            # Сбой между записью и commit мог оставить неполную строку или дубли.
            output.truncate()
            for row in rows:
                output.write(encode(row))
            output.flush()
            os.fsync(output.fileno())
            end = output.tell()
        if rows:
            with connection(self.path, write=True) as db:
                db.execute("UPDATE journal_cursor SET event_id=?,byte_offset=?", (rows[-1]["id"], end))
        return len(rows) == 100


def _finish(db, event_id, code=None, summary=None):
    row = db.execute("SELECT e.* FROM pending_commands p JOIN events e ON e.id=p.event_id "
                     "WHERE p.event_id=?", (event_id,)).fetchone()
    if row is None:
        return
    details = json.loads(row["details"])
    if summary is not None:
        details["summary"] = summary
    known = type(code) is int and code >= 0
    details["phase"] = "completed" if known else "unknown"
    record(db, row["task"], row["actor"], "command" if known else "result",
           row["content"] if known else "Код завершения команды неизвестен. Автоповтор запрещён.",
           version=row["version"], exit_code=code if known else None, details=details)
    db.execute("DELETE FROM pending_commands WHERE event_id=?", (event_id,))


def recover_pending(db):
    pending = db.execute("SELECT event_id, task FROM pending_commands JOIN events ON id=event_id").fetchall()
    for row in pending:
        _finish(db, row["event_id"])
    return {row["task"] for row in pending}


class CommandAudit:
    """Намерение должно пережить SIGKILL до получения кода от SSH."""

    def __init__(self, path, task, actor, content, **details):
        self.path, self.task, self.actor = path, task, actor
        self.content = content
        self.details = dict(details, command_id=uuid4().hex, phase="intent")
        self.event_id = None

    def _flush(self):
        if self.path == DATABASE:
            journal = Journal(self.path, JOURNAL)
            while journal.flush():
                pass

    def start(self):
        with connection(self.path, write=True) as db:
            version = db.execute("SELECT version FROM tasks WHERE id=?", (self.task,)).fetchone()[0]
            event_id = record(db, self.task, self.actor, "result", self.content,
                              version=version or None, details=self.details)
            db.execute("INSERT INTO pending_commands VALUES (?)", (event_id,))
        self.event_id = event_id
        self._flush()

    def finish(self, code, summary=None):
        if self.event_id is not None:
            with connection(self.path, write=True) as db:
                _finish(db, self.event_id, code, summary)
            self._flush()

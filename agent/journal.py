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

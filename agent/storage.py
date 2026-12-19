import sqlite3
from contextlib import contextmanager
from pathlib import Path

DATABASE = Path("/var/lib/agent/tasks.sqlite3")


@contextmanager
def connection(path=DATABASE, *, write=False):
    db = sqlite3.connect(path, timeout=5, isolation_level=None)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        if write:
            db.execute("BEGIN IMMEDIATE")
        yield db
        if write:
            db.commit()
    finally:
        # При исключении закрытие соединения откатывает незавершённую транзакцию.
        db.close()


def initialize(path=DATABASE):
    with connection(path) as db:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(Path(__file__).with_name("sql").joinpath("schema.sql").read_text())
        if version in (0, 1):
            db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS ssh_hosts (
                    host TEXT NOT NULL, port INTEGER NOT NULL,
                    fingerprint TEXT NOT NULL, first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY(host, port)
                );
                PRAGMA user_version=2;
                COMMIT;
            """)
        elif version != 2:
            raise RuntimeError("Неизвестная версия схемы SQLite")

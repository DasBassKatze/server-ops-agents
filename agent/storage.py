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
        if version in (0, 1, 2):
            db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS llm_calls (
                    id INTEGER PRIMARY KEY,
                    task INTEGER NOT NULL REFERENCES tasks(id),
                    provider TEXT NOT NULL, model TEXT NOT NULL,
                    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    finished_at TEXT,
                    status TEXT NOT NULL DEFAULT 'pending',
                    prompt_tokens INTEGER, completion_tokens INTEGER, total_tokens INTEGER,
                    reserved INTEGER NOT NULL, cost_rub REAL,
                    cached_tokens INTEGER
                );
                CREATE INDEX IF NOT EXISTS llm_task ON llm_calls(task);
                CREATE VIEW IF NOT EXISTS task_usage AS
                    SELECT task, provider, model, count(*) AS calls,
                           sum(prompt_tokens) AS prompt_tokens,
                           sum(completion_tokens) AS completion_tokens,
                           sum(total_tokens) AS total_tokens,
                           count(*) - count(total_tokens) AS unknown_calls,
                           sum(cost_rub) AS cost_rub
                    FROM llm_calls GROUP BY task, provider, model;
                PRAGMA user_version=3;
                COMMIT;
            """)
        elif version not in (3, 4, 5, 6):
            raise RuntimeError("Неизвестная версия схемы SQLite")
    if version < 4:
        with connection(path, write=True) as db:
            if "details" not in {r["name"] for r in db.execute("PRAGMA table_info(events)")}:
                db.execute("ALTER TABLE events ADD COLUMN details TEXT")
            db.execute("""
                CREATE TABLE IF NOT EXISTS no_changes (
                    task INTEGER NOT NULL REFERENCES tasks(id),
                    revision INTEGER NOT NULL, target TEXT NOT NULL,
                    insecure INTEGER NOT NULL CHECK(insecure IN (0,1)),
                    PRIMARY KEY(task, revision)
                )
            """)
            db.execute("PRAGMA user_version=4")
    if version < 5:
        with connection(path, write=True) as db:
            db.execute("CREATE TABLE IF NOT EXISTS pending_commands "
                       "(event_id INTEGER PRIMARY KEY REFERENCES events(id))")
            db.execute("PRAGMA user_version=5")
    if version < 6:
        with connection(path, write=True) as db:
            if "endpoint" not in {r["name"] for r in db.execute("PRAGMA table_info(no_changes)")}:
                db.execute("ALTER TABLE no_changes ADD COLUMN endpoint TEXT")
            db.execute("PRAGMA user_version=6")

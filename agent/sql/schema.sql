BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('investigating','awaiting_approval','awaiting_reply',
                                        'executing','verifying','done','failed')),
    message TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 0,
    revision INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS tasks_state ON tasks(state, id);

CREATE TABLE IF NOT EXISTS plans (
    task INTEGER NOT NULL REFERENCES tasks(id),
    version INTEGER NOT NULL,
    body TEXT NOT NULL,
    digest TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY(task, version),
    UNIQUE(task, version, digest)
);
CREATE TRIGGER IF NOT EXISTS immutable_plan BEFORE UPDATE ON plans
BEGIN SELECT RAISE(ABORT, 'План неизменяем'); END;

CREATE TABLE IF NOT EXISTS decisions (
    task INTEGER NOT NULL,
    version INTEGER NOT NULL,
    digest TEXT NOT NULL,
    decision TEXT NOT NULL CHECK(decision IN ('approval','rejection')),
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(task, version),
    FOREIGN KEY(task, version, digest) REFERENCES plans(task, version, digest)
);
CREATE TABLE IF NOT EXISTS operations (
    task INTEGER NOT NULL,
    version INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('started','completed','unknown')),
    backup_ref TEXT,
    result TEXT,
    PRIMARY KEY(task, version),
    FOREIGN KEY(task, version) REFERENCES decisions(task, version)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    task INTEGER NOT NULL REFERENCES tasks(id),
    actor TEXT NOT NULL CHECK(actor IN ('human','ops','verify','watcher','system')),
    type TEXT NOT NULL CHECK(type IN ('task','plan','approval','rejection','question',
                                     'reply','command','verify','result')),
    content TEXT NOT NULL,
    version INTEGER,
    exit_code INTEGER,
    CHECK(type != 'command' OR exit_code IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS task_events ON events(task, id);
CREATE TABLE IF NOT EXISTS journal_cursor (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    event_id INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL
);
INSERT OR IGNORE INTO journal_cursor VALUES (1,0,0);
CREATE TABLE IF NOT EXISTS memory (
    server_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    source_task INTEGER REFERENCES tasks(id),
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(server_id, key)
);
PRAGMA user_version=1;
COMMIT;

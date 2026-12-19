from pathlib import Path
import json
import time
from types import SimpleNamespace

import paramiko
import pytest

from agent.journal import Journal, record
from agent.redact import mask
from agent.storage import connection, initialize
from agent.tasks import Tasks
from agent.tools import Diagnostics, HostChanged, SSHConfig, SSHError
from agent.tools.catalog import compile_tool
from agent.tools.ssh import _receive, _Trust


@pytest.fixture
def api(tmp_path):
    path = tmp_path / "tasks.db"
    initialize(path)
    task = Tasks(path).ask("Проверка token=hidden123")
    return Diagnostics(task, SSHConfig("test", "ops", tmp_path / "key"), path=path)


BASE = dict(database="shop", table="customers", columns=["id"])


@pytest.mark.parametrize("tool,params", [
    ("shell", {"command": "whoami"}),
    ("service", {"name": "nginx; echo test"}),
    ("service", {"name": "nginx", "action": "stop"}),
    ("service", {"name": "--help"}),
    ("restart", {"name": "nginx"}),
    ("logs", {"source": "/etc/shadow"}),
    ("logs", {"source": "journal", "lines": True}),
    ("logs", {"source": "journal", "lines": 101}),
    ("web", {"port": 0}),
    ("web", {"path": "https://example.org/"}),
    ("web", {"path": "/delete"}),
    ("web", {"method": "POST"}),
    ("tables", {"database": "host=elsewhere"}),
    ("tables", {"database": "-c"}),
    ("columns", {"database": "shop", "table": "users\n"}),
    ("preview", {**BASE, "table": "users; DELETE FROM users"}),
    ("preview", {**BASE, "schema": "pg_catalog"}),
    ("preview", {**BASE, "columns": ["*"]}),
    ("preview", {**BASE, "columns": ["api_key"]}),
    ("preview", {**BASE, "columns": ["pg_sleep(1)"]}),
    ("preview", {**BASE, "limit": True}),
    ("preview", {**BASE, "limit": 21}),
    ("preview", {**BASE, "equals": {"id": "1'; UPDATE users SET id=2; --"}}),
    ("preview", {**BASE, "sql": "DROP TABLE users"}),
    ("query", {"sql": "INSERT INTO users DEFAULT VALUES"}),
])
def test_refuse_before_connect(api, tool, params, monkeypatch):
    monkeypatch.setattr("agent.tools.ssh._exchange", lambda *_: pytest.fail("SSH запрещён"))
    with pytest.raises(ValueError):
        api.run(tool, **params)


def test_tofu(api):
    first = _Trust(api.path, api.config)
    second = _Trust(api.path, api.config)
    first.missing_host_key(None, "test", SimpleNamespace(fingerprint="SHA256:first"))
    second.missing_host_key(None, "test", SimpleNamespace(fingerprint="SHA256:other"))
    first.pin()
    with pytest.raises(HostChanged):
        second.pin()
    initialize(api.path)
    again = _Trust(api.path, api.config)
    again.missing_host_key(None, "test", SimpleNamespace(fingerprint="SHA256:first"))
    with pytest.raises(HostChanged):
        again.missing_host_key(None, "test", SimpleNamespace(fingerprint="SHA256:other"))
    with connection(api.path) as db:
        assert db.execute("SELECT fingerprint FROM ssh_hosts").fetchone()[0] == "SHA256:first"


class Channel:
    closed = False
    eof_received = False
    code = 0

    def __init__(self, out=b"", err=b""):
        self.out, self.err = out, err

    def recv_ready(self):
        return bool(self.out)

    def recv_stderr_ready(self):
        return bool(self.err)

    def recv(self, n):
        block, self.out = self.out[:n], self.out[n:]
        return block

    def recv_stderr(self, n):
        block, self.err = self.err[:n], self.err[n:]
        return block

    def recv_exit_status(self):
        return self.code


def test_timeout_and_disconnect():
    channel = Channel()
    with pytest.raises(TimeoutError):
        _receive(channel, time.monotonic() + 0.02, 64)
    channel.closed = True
    channel.code = -1
    with pytest.raises(EOFError):
        _receive(channel, time.monotonic() + 1, 64)


def test_limits_and_masking():
    channel = Channel(b"password=hidden123\n" + b"x"*9000, b"Authorization: Bearer hidden123")
    channel.closed = True
    result = _receive(channel, time.monotonic()+1, 8500)
    assert result.truncated and len((result.stdout+result.stderr).encode()) <= 8500
    assert "hidden123" not in repr(result)
    assert not channel.out and not channel.err


@pytest.mark.parametrize("exception", [TimeoutError, EOFError, paramiko.SSHException,
                                       paramiko.AuthenticationException, ConnectionError])
def test_transport_errors_logged_once(api, exception, monkeypatch):
    def fail(*args):
        raise exception("hidden123")
    monkeypatch.setattr("agent.tools.ssh._exchange", fail)
    with pytest.raises(SSHError) as err:
        api.run("os")
    assert "hidden123" not in str(err.value)
    with connection(api.path) as db:
        events = db.execute("SELECT * FROM events WHERE details IS NOT NULL ORDER BY id").fetchall()
        intent, unknown = [json.loads(e["details"]) for e in events]
        assert intent["command_id"] == unknown["command_id"]
        assert [intent["phase"], unknown["phase"]] == ["intent", "unknown"]
        assert all(e["type"] == "result" and e["exit_code"] is None
                   and "hidden123" not in e["content"] for e in events)


def test_audit(api, tmp_path):
    command, audit = compile_tool("preview", {**BASE, "equals": {"status": "hidden123"}})
    assert "hidden123" in command and "hidden123" not in audit
    assert "BEGIN READ ONLY" in audit and "SET LOCAL ROLE pg_read_all_data" in audit
    with connection(api.path, write=True) as db:
        record(db, api.task, "ops", "command", audit, exit_code=0)
        record(db, api.task, "ops", "result", "API_KEY=hidden123")
    journal = tmp_path / "journal.jsonl"
    Journal(api.path, journal).flush()
    assert "hidden123" not in journal.read_text()
    assert len([json.loads(s) for s in journal.read_text().splitlines()]) == 3


@pytest.mark.parametrize("value", [
    "Authorization: Bearer hidden123", "Set-Cookie: id=hidden123; Secure",
    'PASSWORD="a hidden123 b"', "postgres://user:hidden123@db/shop",
    '{"api_key":"hidden123"}', "hidden123@example.com", "GET /?code=hidden123",
    "-----BEGIN OPENSSH PRIVATE KEY-----\nhidden123\n-----END OPENSSH PRIVATE KEY-----",
    "token=hidden123", "Пароль: hidden123", "Bearer hidden123", "sk-hidden123"
])
def test_mask(value):
    assert "hidden123" not in mask(value)


def test_migration_from_v1(tmp_path):
    path = tmp_path / "v1.db"
    with connection(path) as db:
        db.executescript((Path(__file__).parents[1] /
                          "agent/sql/schema.sql").read_text())
    task = Tasks(path).ask("до обновления")
    initialize(path)
    assert Tasks(path).status(task)[0]["state"] == "investigating"
    with connection(path) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 6
        assert not db.execute("SELECT * FROM ssh_hosts").fetchall()


def test_connect_with_nondefault_key(api, monkeypatch, tmp_path):
    key = tmp_path / "external"
    paramiko.RSAKey.generate(2048).write_private_key_file(str(key))
    monkeypatch.setenv("TARGET_SSH_KEY", str(key))
    monkeypatch.setenv("TARGET_SSH_USER", "operator")
    monkeypatch.setenv("TARGET_SSH_HOST", "test")
    monkeypatch.setenv("TARGET_SSH_PORT", "2222")
    api.config = SSHConfig.from_env()
    seen = []

    def connect(client, host, **kwargs):
        seen.append((host, kwargs))
        raise paramiko.AuthenticationException()

    monkeypatch.setattr(paramiko.SSHClient, "connect", connect)
    with pytest.raises(SSHError):
        api.run("memory")
    (host, opts), = seen
    assert host == "test" and opts["port"] == 2222 and opts["username"] == "operator"
    assert not opts["allow_agent"] and not opts["look_for_keys"]
    assert isinstance(opts["pkey"], paramiko.RSAKey)
    with connection(api.path) as db:
        assert not db.execute("SELECT * FROM ssh_hosts").fetchall()


def test_failed_command_preserves_exit_code(api, monkeypatch):
    from agent.tools import Result
    monkeypatch.setattr("agent.tools.ssh._exchange", lambda *_: Result(3, "", "error", False))
    assert api.run("service", name="nginx").exit_code == 3
    with connection(api.path) as db:
        row, = db.execute("SELECT * FROM events WHERE type='command'")
        assert row["exit_code"] == 3 and row["actor"] == "ops"


@pytest.mark.parametrize("stdout,rc,status", [
    ("HTTP 200 time=0.003", 0, 200), ("HTTP 502 time=0.005", 0, 502),
    ("HTTP 000 time=0.02", 60, None), ("HTTP 200\nhidden123", 0, None),
])
def test_http_summary(api, tmp_path, monkeypatch, stdout, rc, status):
    from agent.tools import Result
    monkeypatch.setattr("agent.tools.ssh._exchange", lambda *_: Result(rc, stdout, "hidden123", False))
    api.run("web", path="/health")
    file = tmp_path / "test.jsonl"
    Journal(api.path, file).flush()
    assert "hidden123" not in file.read_text()
    event = json.loads(file.read_text().splitlines()[-1])
    assert event["exit_code"] == rc
    assert event["details"]["summary"]["http_status"] == status
    if rc == 60:
        assert event["details"]["summary"]["error"] == "tls_certificate"


def test_minimal_summaries_and_invalid_args(api, tmp_path, monkeypatch):
    from agent.tools import Result
    out = "hidden123 RUNNING\nname@example.com\n"
    monkeypatch.setattr("agent.tools.ssh._exchange", lambda *_: Result(0, out, "hidden123", True))
    api.run("supervisor_services")
    api.run("logs", source="journal")
    api.run("preview", **BASE, equals={"id": "hidden123"})
    with pytest.raises(ValueError):
        api.run("web", port=0, path="/")
    file = tmp_path / "diagnostics.jsonl"
    Journal(api.path, file).flush()
    assert "hidden123" not in file.read_text() and "example.com" not in file.read_text()
    _, services, logs, preview, rejected = [
        e for e in map(json.loads, file.read_text().splitlines())
        if e.get("details", {}).get("phase") != "intent"]
    assert services["details"]["summary"]["states"] == {"RUNNING": 1}
    for event in (logs, preview):
        assert event["details"]["summary"] == {"lines": 2, "truncated": True}
    assert rejected["type"] == "result" and "65535" in rejected["content"]
    assert rejected["details"] == {"reason": "invalid_arguments", "tool": "web",
                                   "args": {"port": 0, "path": "/"}}

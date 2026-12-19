"""SSH-транспорт. Наружу доступны только операции из реестра диагностики."""
import os
import socket
import time
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Timer

import paramiko

from agent.journal import record
from agent.redact import mask
from agent.storage import DATABASE, connection
from agent.tasks import task_row
from agent.tools.summary import safe_args, summary


class SSHError(Exception):
    pass


class HostChanged(SSHError):
    pass


@dataclass(frozen=True)
class SSHConfig:
    host: str
    user: str
    key: Path
    port: int = 22
    timeout: float = 10
    max_bytes: int = 32768

    def __post_init__(self):
        if not self.host or not self.user or not self.key.is_absolute():
            raise ValueError("Нужны адрес, пользователь и абсолютный путь к ключу")
        if not 1 <= self.port <= 65535 or not 0 < self.timeout <= 60:
            raise ValueError("Недопустимый порт или таймаут")
        if not 1 <= self.max_bytes <= 1024 * 1024:
            raise ValueError("Недопустимый размер ответа")

    @classmethod
    def from_env(cls):
        return cls(os.environ["TARGET_SSH_HOST"], os.environ["TARGET_SSH_USER"],
                   Path(os.environ["TARGET_SSH_KEY"]), int(os.getenv("TARGET_SSH_PORT", "22")))


@dataclass(frozen=True)
class Result:
    exit_code: int
    stdout: str
    stderr: str
    truncated: bool


def identity(path, config):
    with connection(path) as db:
        row = db.execute("SELECT fingerprint FROM ssh_hosts WHERE host=? AND port=?",
                         (config.host.lower(), config.port)).fetchone()
    return f"{config.host}:{config.port} {row[0]}" if row else None


class _Trust(paramiko.MissingHostKeyPolicy):
    def __init__(self, path, config):
        self.path = path
        self.endpoint = (config.host.lower(), config.port)
        self.fingerprint = None

    def _check(self, db):
        saved = db.execute("SELECT fingerprint FROM ssh_hosts WHERE host=? AND port=?",
                           self.endpoint).fetchone()
        if saved and saved[0] != self.fingerprint:
            raise HostChanged("Ключ SSH-хоста изменился. Подключение отклонено.")

    def missing_host_key(self, client, hostname, key):
        self.fingerprint = key.fingerprint
        with connection(self.path) as db:
            self._check(db)

    def pin(self):
        # Сохраняем только после успешной аутентификации. При гонке первый ключ побеждает.
        if not self.fingerprint:
            raise SSHError("Нет отпечатка SSH-хоста")
        with connection(self.path, write=True) as db:
            db.execute("INSERT OR IGNORE INTO ssh_hosts(host,port,fingerprint) VALUES (?,?,?)",
                       (*self.endpoint, self.fingerprint))
            self._check(db)


def _receive(channel, deadline, limit):
    streams = [bytearray(), bytearray()]
    truncated = False
    while True:
        if time.monotonic() >= deadline:
            raise TimeoutError
        busy = False
        for buf, ready, read in (
            (streams[0], channel.recv_ready, channel.recv),
            (streams[1], channel.recv_stderr_ready, channel.recv_stderr),
        ):
            if ready():
                block = read(8192)
                if not block:
                    raise EOFError
                busy = True
                buf.extend(block[:limit])
                truncated |= len(block) > limit
                limit = max(0, limit - len(block))
        if busy:
            continue
        if channel.closed or (channel.eof_received and channel.exit_status_ready()):
            if channel.recv_ready() or channel.recv_stderr_ready():
                continue
            code = channel.recv_exit_status()
            if code < 0:
                raise EOFError
            budget = limit + sum(map(len, streams))
            safe = []
            for block in streams:
                filtered = mask(block.decode("utf-8", "replace")).encode()
                truncated |= len(filtered) > budget
                safe.append(filtered[:budget].decode("utf-8", "ignore"))
                budget -= len(safe[-1].encode())
            return Result(code, *safe, truncated)
        time.sleep(0.01)


def _exchange(config, trust, command, *, before_send=None, receiver=None):
    try:
        private = paramiko.PKey.from_path(config.key)
    except (OSError, ValueError, TypeError, paramiko.SSHException, paramiko.UnknownKeyType):
        raise SSHError("SSH-ключ недоступен или имеет неподдерживаемый формат") from None
    with paramiko.SSHClient() as client:
        client.set_missing_host_key_policy(trust)
        timeout = config.timeout
        client.connect(config.host, port=config.port, username=config.user, pkey=private,
                       allow_agent=False, look_for_keys=False, timeout=timeout,
                       auth_timeout=timeout, banner_timeout=timeout, channel_timeout=timeout)
        trust.pin()
        transport = client.get_transport()
        # settimeout сам по себе не прерывает ожидание ответа на запрос exec.
        def interrupt():
            try:
                transport.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        timer = Timer(timeout, interrupt)
        with transport.open_session(timeout=timeout) as channel:
            channel.settimeout(timeout)
            if before_send is not None:
                before_send()
            deadline = time.monotonic() + timeout
            timer.start()
            try:
                channel.exec_command(command)
                channel.shutdown_write()
                return (receiver or _receive)(channel, deadline, config.max_bytes)
            except (OSError, EOFError, paramiko.SSHException):
                if time.monotonic() >= deadline:
                    raise TimeoutError from None
                raise
            finally:
                timer.cancel()


class Diagnostics:
    def __init__(self, task: int, config: SSHConfig, *, path=DATABASE, actor="ops"):
        if actor not in ("ops", "verify", "watcher"):
            raise ValueError("Недопустимая роль")
        self.task, self.config, self.path, self.actor = task, config, path, actor

    def run(self, tool: str, **args) -> Result:
        from agent.tools.catalog import _FIXED, _TOOLS, compile_tool
        try:
            command, description = compile_tool(tool, args)
        except (ValueError, TypeError) as exc:
            known = isinstance(tool, str) and (tool in _FIXED or tool in _TOOLS)
            reason = str(exc) if isinstance(exc, ValueError) else "Неверный тип аргумента"
            with connection(self.path, write=True) as db:
                record(db, self.task, self.actor, "result", reason,
                       details={"tool": tool if known else "unknown", "args": safe_args(tool, args) if known else {},
                                "reason": "invalid_arguments"})
            raise ValueError(reason) from None
        with connection(self.path) as db:
            row = task_row(db, self.task)
            if row["state"] in ("failed", "done"):
                raise ValueError("Задача закрыта")
        code = -1
        error = None
        try:
            result = _exchange(self.config, _Trust(self.path, self.config), command)
            code = result.exit_code
            if tool == "logs" and args.get("source") == "supervisor":
                lines = result.stdout.splitlines(keepends=True)
                count = args.get("lines", 20)
                result = replace(result, stdout="".join(lines[-count:]),
                                 truncated=result.truncated or len(lines) > count)
            return result
        except SSHError as exc:
            error = exc
        except TimeoutError:
            error = SSHError("Истёк таймаут SSH")
        except paramiko.AuthenticationException:
            error = SSHError("Ошибка аутентификации SSH")
        except (EOFError, OSError, paramiko.SSHException):
            error = SSHError("Не удалось установить SSH-соединение либо связь потеряна")
        finally:
            if code == -1:
                description += f" [код сервера неизвестен: {error or 'сбой транспорта'}]"
            with connection(self.path, write=True) as db:
                record(db, self.task, self.actor, "command", description, exit_code=code,
                       version=row["version"] or None,
                       details={"tool": tool, "args": safe_args(tool, args),
                                "summary": summary(tool, result) if code != -1 else {"error": "ssh"}})
        raise error

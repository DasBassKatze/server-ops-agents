"""Реестр разрешённых операций. Аргументы проверяются до открытия SSH-соединения."""
import hashlib
import inspect
import re
import shlex
from pathlib import Path
from typing import Literal

from agent.tools import postgres


def number(value: int, maximum: int) -> int:
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"Допустимы целые числа от 1 до {maximum}")
    return value


def unit(name: str) -> str:
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_@.-]{0,95}", name):
        raise ValueError("Недопустимое имя службы")
    return name


def service(name: str, manager: Literal["systemd", "supervisor"] = "systemd") -> str:
    name = unit(name)
    if manager == "systemd":
        return ("systemctl --no-pager show -p LoadState -p ActiveState -p SubState "
                "-p MainPID -p Result -p Id -p CanReload -p NeedDaemonReload "
                f"-p Names -p InvocationID -p StateChangeTimestampMonotonic -- {name}")
    if manager == "supervisor":
        return f"sudo -n -- supervisorctl status {name}"
    raise ValueError("Неизвестный менеджер служб")


def logs(source: Literal["journal", "supervisor", "nginx_error", "nginx_access"],
         name: str | None = None, lines: int = 20) -> str:
    lines = number(lines, 100)
    if source == "journal":
        suffix = "" if name is None else f" -u {unit(name)}"
        return f"sudo -n -- journalctl --no-pager -q -n {lines}{suffix}"
    if source == "supervisor":
        # supervisorctl ограничивает хвост в байтах.
        return f"sudo -n -- supervisorctl tail -16384 {unit(name)} stdout"
    if source in ("nginx_error", "nginx_access") and name is None:
        kind = source.split("_")[1]
        return f"sudo -n -- tail -n {lines} -- /var/log/nginx/{kind}.log"
    raise ValueError("Некорректный источник журнала")


def web(port: int = 443, path: Literal["/", "/health", "/healthz", "/ready"] = "/",
        scheme: Literal["http", "https"] = "https", insecure: bool = False) -> str:
    if scheme not in ("http", "https") or path not in ("/", "/health", "/healthz", "/ready"):
        raise ValueError("Разрешены только локальные проверки доступности")
    if type(insecure) is not bool or (insecure and scheme != "https"):
        raise ValueError("Некорректная настройка TLS")
    args = ["curl", "-q", "--noproxy", "*", "--connect-timeout", "2", "--max-time", "5",
            "-sS", "-o", "/dev/null", "-w", "HTTP %{http_code} time=%{time_total}"]
    if insecure:
        args.append("--insecure")
    return shlex.join([*args, f"{scheme}://127.0.0.1:{number(port, 65535)}{path}"])


_FIXED = {
    "discover_services": "sudo -n -- /usr/bin/python3 -I -S -c " + shlex.quote(
        Path(__file__).with_name("inventory.py").read_text()),
    "os": "uname -srm && cat /etc/os-release",
    "processes": "ps -eo pid,ppid,user,stat,pcpu,pmem,comm --sort=-pcpu",
    "managers": ("ps -p 1 -o comm=; for m in systemctl supervisorctl service rc-service; "
                 "do command -v \"$m\" || :; done"),
    "systemd_services": "systemctl list-units --type=service --all --no-pager --no-legend",
    "supervisor_services": "sudo -n -- supervisorctl status",
    "disk": "df -hP",
    "memory": "free -b",
    "nginx": "nginx -v 2>&1 && ps -C nginx -o pid,ppid,comm",
    "nginx_config": (
        "grep -hE '^[[:space:]]*(listen|server_name|proxy_pass|upstream|include)"
        "[[:space:]]' /etc/nginx/nginx.conf; "
        "for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do "
        "if test -f \"$f\"; then grep -hE '^[[:space:]]*(listen|server_name|proxy_pass|upstream)"
        "[[:space:]]' \"$f\"; fi; done"
    ),
    "listeners": "ss -ltn",
    "postgres": "sudo -n -u postgres -- pg_isready -t 3",
}
_TOOLS = {"service": service, "logs": logs, "web": web, **postgres.TOOLS}


def compile_tool(tool: str, args: dict) -> tuple[str, str]:
    if not isinstance(tool, str):
        raise ValueError("Неверное имя инструмента")
    if tool in _FIXED and not args:
        command = _FIXED[tool]
        if tool == "discover_services":
            checksum = hashlib.sha256(command.encode()).hexdigest()
            return command, f"sudo -n -- /usr/bin/python3 -I -S -c <inventory.py> (SHA-256 команды {checksum})"
        return command, command
    if tool not in _TOOLS:
        raise ValueError("Неизвестный инструмент или лишние параметры")
    builder = _TOOLS[tool]
    try:
        inspect.signature(builder).bind(**args)
    except TypeError:
        raise ValueError("Неверные параметры инструмента") from None
    command = builder(**args)
    if tool in postgres.TOOLS:
        return command
    return command, command

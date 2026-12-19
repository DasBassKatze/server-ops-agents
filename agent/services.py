"""Политика управляемых служб, типизированная операция и снимок состояния."""
import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass
from enum import StrEnum



class Manager(StrEnum):
    SYSTEMD = "systemd"
    SUPERVISOR = "supervisor"


class Verb(StrEnum):
    START = "start"
    RESTART = "restart"
    RELOAD = "reload"


# Запрет действует и при ошибочной записи в списке разрешений.
CRITICAL = re.compile(
    r"ssh|network|netplan|systemd|firewall|iptables|nftables|ufw|fail2ban|"
    r"dhcp|dhclient|dns|resolved|resolvconf|wicked|netctl|connman|wireguard|wg-quick|"
    r"vpn|ipsec|tailscale|zerotier|routing|route|ifup|ifdown|netfilter|"
    r"docker|containerd|kube|supervisor|dbus|polkit|sudo|postgres|mysql|mariadb|"
    r"cron|auditd|journald|sssd|login|udev|timesync|multipath|iscsi|lvm|"
    r"shutdown|poweroff|reboot|rescue|emergency|halt|kexec|suspend|hibernate|getty|"
    r"netdev|wpa.supplicant|modemmanager|openvswitch|strongswan|ip6tables|nm-dispatcher|"
    r"^(all|default|init|net|ip|lo|frr|bird|ss|nm|wpa_supplicant|tor)$", re.I)


@dataclass(frozen=True)
class Endpoint:
    scheme: str = "https"
    port: int = 443
    path: str = "/"
    insecure: bool = False

    def __post_init__(self):
        from agent.tools.catalog import web
        web(**asdict(self))

    def describe(self):
        return (f"{self.scheme}://127.0.0.1:{self.port}{self.path}"
                + (" (без проверки сертификата)" if self.insecure else ""))


def validate_name(name):
    if (not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,62}", name)
            or CRITICAL.search(name)):
        raise ValueError("Запрещённое или некорректное имя службы")


def managed_services():
    policy = {}
    raw = os.getenv("MANAGED_SERVICES", "").strip()
    if not raw:
        return policy
    for entry in raw.split(","):
        key, value = entry.strip().split("=")
        manager, name = key.split(":")
        validate_name(name)
        Manager(manager)
        scheme, port, path, *flags = value.split(":")
        if flags not in ([], ["insecure"]) or key in policy:
            raise ValueError("Некорректная политика служб")
        policy[key] = Endpoint(scheme, int(port), path, bool(flags))
    return policy


@dataclass(frozen=True)
class ServiceOperation:
    manager: Manager
    name: str
    verb: Verb
    endpoint: Endpoint

    def __post_init__(self):
        validate_name(self.name)
        if not (isinstance(self.manager, Manager) and isinstance(self.verb, Verb)
                and isinstance(self.endpoint, Endpoint)):
            raise ValueError("Неверный тип параметра службы")
        if self.manager == Manager.SUPERVISOR and self.verb == Verb.RELOAD and self.name != "nginx":
            raise ValueError("Supervisor поддерживает адресный reload только для nginx")

    @classmethod
    def select(cls, raw):
        if not isinstance(raw, dict) or set(raw) != {"manager", "name", "verb"}:
            raise ValueError("Нужны manager, name и verb")
        validate_name(raw["name"])
        manager, verb = Manager(raw["manager"]), Verb(raw["verb"])
        endpoint = managed_services().get(f"{manager}:{raw['name']}")
        if endpoint is None:
            raise ValueError("Служба не разрешена")
        return cls(manager, raw["name"], verb, endpoint)

    @classmethod
    def load(cls, raw):
        return cls(Manager(raw["manager"]), raw["name"], Verb(raw["verb"]), Endpoint(**raw["endpoint"]))

    def allowed(self):
        return managed_services().get(f"{self.manager}:{self.name}") == self.endpoint

    def describe(self):
        return f"{self.manager} / {self.name} / {self.verb}"


@dataclass(frozen=True)
class Snapshot:
    state: str
    pid: int
    generation: str
    reloadable: bool
    http: int | None
    curl: int

    @property
    def running(self):
        return self.state == "running" and self.pid > 0

    def supports(self, verb):
        if verb == Verb.START:
            return self.state in ("stopped", "failed", "exited") and self.pid == 0
        return self.running and (verb != Verb.RELOAD or self.reloadable)

    def fingerprint(self, target, operation):
        body = json.dumps([target, asdict(operation), asdict(self)], sort_keys=True)
        return hashlib.sha256(body.encode()).hexdigest()


def service_state(op, result):
    if result.truncated:
        raise ValueError("Обрезан ответ менеджера")
    if op.manager == Manager.SUPERVISOR:
        match = re.fullmatch(re.escape(op.name) + r"[ \t]+(RUNNING|STOPPED|EXITED|FATAL)(?:[ \t]+(.*))?",
                             result.stdout.strip())
        if not match:
            raise ValueError("Неизвестный ответ Supervisor")
        state, detail = match.groups()
        if state == "RUNNING":
            pid = re.match(r"pid ([1-9][0-9]*),", detail or "")
            if not pid or result.exit_code:
                raise ValueError("Нет подтверждения PID")
            return "running", int(pid[1]), "", op.name == "nginx"
        if result.exit_code not in (0, 3):
            raise ValueError("Ошибка статуса Supervisor")
        return ("failed" if state == "FATAL" else state.lower()), 0, hashlib.sha256(
            (detail or "").encode()).hexdigest(), False

    fields = dict(line.split("=", 1) for line in result.stdout.splitlines())
    if (result.exit_code or fields.get("Id") != op.name + ".service"
            or fields.get("LoadState") != "loaded" or fields.get("NeedDaemonReload") != "no"):
        raise ValueError("Юнит не загружен, является псевдонимом или требует daemon-reload")
    state = {("active", "running"): "running", ("inactive", "dead"): "stopped",
             ("failed", "failed"): "failed"}.get((fields.get("ActiveState"), fields.get("SubState")))
    if not state or not re.fullmatch(r"[0-9]+", fields.get("MainPID", "")):
        raise ValueError("Нет устойчивого состояния systemd")
    generation = ":".join(fields.get(k, "") for k in ("InvocationID", "StateChangeTimestampMonotonic", "Result"))
    return state, int(fields["MainPID"]), generation, fields.get("CanReload") == "yes"


def snapshot(op, status, response):
    from agent.tools.summary import http_status
    code = http_status(response.stdout)
    if response.truncated or (response.exit_code == 0 and code is None) or response.exit_code not in (0, 7, 28):
        raise ValueError("Неподтверждённый HTTP-результат")
    return Snapshot(*service_state(op, status), code, response.exit_code)


def observe(probe, op):
    response = probe.run("web", **asdict(op.endpoint))
    status = probe.run("service", name=op.name, manager=op.manager)
    return snapshot(op, status, response)

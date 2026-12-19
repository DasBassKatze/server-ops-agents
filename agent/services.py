"""Политика управляемых служб, типизированная операция и снимок состояния."""
import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, replace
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
    if "MANAGED_SERVICES" not in os.environ:
        return None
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


class Unconfirmed(ValueError):
    """Нет однозначной связи с приложением."""


@dataclass(frozen=True)
class Proof:
    port: int | str
    launcher: str
    aliases: tuple[str, ...]
    config: str
    pid: int
    uid: int
    directory: str

    def __post_init__(self):
        tcp = type(self.port) is int and 1024 <= self.port <= 65535
        unix = (isinstance(self.port, str) and ".." not in self.port
                and re.fullmatch(r"/(?:run|var/run|srv|opt)/[\w./-]+\.sock", self.port))
        if (not (tcp or unix)
                or type(self.pid) is not int or self.pid < 0
                or not re.fullmatch("[0-9a-f]{64}", self.config)
                or self.launcher not in ("nginx","uvicorn","gunicorn","hypercorn","daphne","waitress-serve","node","java")):
            raise ValueError("Недостаточно доказательств")
        if type(self.uid) is not int or self.uid < 0:
            raise ValueError("Недопустимый UID")
        if self.launcher != "nginx" and (not self.uid or ".." in self.directory
                or not re.fullmatch(r"/[A-Za-z0-9_./-]{1,180}", self.directory)):
            raise ValueError("Не подтверждены пользователь или каталог приложения")
        for alias in self.aliases:
            validate_name(alias)

    def describe(self):
        socket = f"слушатель принадлежит PID {self.pid}" if self.pid else "нет слушателя, служба остановлена"
        address = f"порт {self.port}" if isinstance(self.port, int) else f"Unix-сокет {self.port}"
        process = f", UID {self.uid}, каталог {self.directory}" if self.directory else ""
        return (f"Nginx → {address}, запуск {self.launcher}{process}, {socket}. "
                f"Имена — {', '.join(self.aliases)}. SHA-256 конфигурации — {self.config}")


def candidates(inventory):
    """Сначала проверяем неоднозначность и запреты, затем применяем фильтр оператора."""
    policy = managed_services()
    if policy == {}:
        return {}
    front, tls, port = inventory["front"], inventory["tls"], inventory["port"]
    if type(tls) is not bool or front == port:
        raise ValueError
    endpoint = Endpoint("https" if tls else "http", front, inventory.get("path", "/"), tls and inventory.get("self_signed") is True)
    services = {}
    seen = set()
    names = set()
    for item in inventory["candidates"]:
        manager = Manager(item["manager"])
        name = item["name"]
        validate_name(name)
        if not isinstance(item["aliases"], list) or len(item["aliases"]) > 16:
            raise ValueError
        aliases = tuple(sorted(item["aliases"]))
        if (name not in aliases or len(set(aliases)) != len(aliases)
                or names.intersection(aliases) or (manager == Manager.SUPERVISOR and aliases != (name,))):
            raise ValueError
        names.update(aliases)
        proof = Proof(port, item["launcher"], aliases, item["config"], item["pid"],
                      item["uid"], item["directory"])
        proxy = name == "nginx"
        if (proof.launcher == "nginx") != proxy or proxy in seen:
            raise Unconfirmed("Неоднозначная связь служб с Nginx. Уточните приложение и проверьте настройки запуска.")
        seen.add(proxy)
        if item["owns"] is not True:
            raise Unconfirmed("Не подтверждён владелец порта или сокета. Уточните назначение службы.")
        key = f"{manager}:{name}"
        if policy is not None and key not in policy:
            continue
        web = endpoint if policy is None else policy[key]
        if ((web.scheme, web.port) != (endpoint.scheme, endpoint.port)
                or (endpoint.path != "/" and web.path != endpoint.path)
                or (web.insecure and not endpoint.insecure)):
            continue
        services[key] = {"web": asdict(web), "proof": asdict(proof)}
    return services


def discovered(result):
    if result.exit_code or result.truncated:
        raise Unconfirmed("Не удалось проверить принадлежность службы. Уточните маршрут приложения.")
    try:
        return candidates(json.loads(result.stdout))
    except Unconfirmed:
        raise
    except (ValueError, KeyError, TypeError):
        raise Unconfirmed("Не подтверждена безопасная связь с Nginx. Уточните приложение и его настройки.") from None


@dataclass(frozen=True)
class ServiceOperation:
    manager: Manager
    name: str
    verb: Verb
    endpoint: Endpoint
    proof: Proof

    def __post_init__(self):
        validate_name(self.name)
        if not (isinstance(self.manager, Manager) and isinstance(self.verb, Verb)
                and isinstance(self.endpoint, Endpoint) and isinstance(self.proof, Proof)
                and self.name in self.proof.aliases and (self.name == "nginx") == (self.proof.launcher == "nginx")):
            raise ValueError("Неверный тип параметра службы")
        if self.manager == Manager.SUPERVISOR and self.verb == Verb.RELOAD and self.name != "nginx":
            raise ValueError("Supervisor поддерживает адресный reload только для nginx")

    @classmethod
    def select(cls, raw, services):
        if not isinstance(raw, dict) or set(raw) != {"manager", "name", "verb"}:
            raise ValueError("Нужны manager, name и verb")
        validate_name(raw["name"])
        manager, verb = Manager(raw["manager"]), Verb(raw["verb"])
        item = services.get(f"{manager}:{raw['name']}")
        if not item:
            raise Unconfirmed("Служба не подтверждена или запрещена политикой. Уточните обслуживаемое приложение.")
        return cls.load(dict(raw, endpoint=item["web"], proof=item["proof"]))

    @classmethod
    def load(cls, raw):
        if "proof" not in raw:
            raise ValueError("Старый план без доказательств")
        proof = Proof(**dict(raw["proof"], aliases=tuple(raw["proof"]["aliases"])))
        return cls(Manager(raw["manager"]), raw["name"], Verb(raw["verb"]), Endpoint(**raw["endpoint"]), proof)

    def allowed(self):
        policy = managed_services()
        return policy is None or policy.get(f"{self.manager}:{self.name}") == self.endpoint

    def confirm(self, probe, pid, *, after=False):
        services = discovered(probe.run("discover_services"))
        current = self.select(dict(manager=self.manager, name=self.name, verb=self.verb), services)
        expected = replace(self.proof, pid=pid) if after else self.proof
        if current.endpoint != self.endpoint or current.proof != expected or current.proof.pid != pid:
            raise Unconfirmed("Изменились маршрут, конфигурация или владелец порта.")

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
    names = fields.get("Names","").split()
    if sorted(names) != sorted(name + ".service" for name in op.proof.aliases):
        raise ValueError("Изменились псевдонимы systemd")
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

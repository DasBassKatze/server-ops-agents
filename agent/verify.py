"""Независимая проверка службы и локальной доступности приложения."""
import json
from dataclasses import asdict

from agent import pgverify
from agent.models import NoChanges, Plan, Verdict
from agent.services import Endpoint, Verb, observe
from agent.storage import DATABASE
from agent.tools.ssh import identity
from agent.tools import Diagnostics, SSHError
from agent.tools.summary import http_status, nginx_count


def assess(sources, observations, target):
    if any(obs["name"] in ("preview", "triggers", "constraints", "foreign_keys") for obs in observations.values()):
        raise ValueError("Исследование данных нельзя завершить только проверкой сайта")
    last = {obs["name"]: i for i, obs in observations.items()}
    nginx, web = last.get("nginx"), last.get("web")
    if nginx not in sources or web not in sources:
        raise ValueError("Нужны последние наблюдения nginx и web для проверяемого маршрута")
    for obs in (sources[nginx], sources[web]):
        if obs["exit_code"] or obs["truncated"]:
            raise ValueError("Ошибка или обрезанный результат проверки сайта")
    code = http_status(sources[web]["stdout"])
    if not nginx_count(sources[nginx]["stdout"]) or not code or not 200 <= code < 300:
        raise ValueError("Нет подтверждения процесса Nginx и ответа HTTP 2xx")
    endpoint = Endpoint(**sources[web]["args"])
    message = (f"Ops не предлагает изменений. Nginx работает [{nginx}], "
               f"{endpoint.describe()} вернул HTTP {code} [{web}]. Требуется проверка Verify.")
    return NoChanges(target, endpoint, message)


def application(probe, endpoint, expected=None):
    route = probe.run("web_route")
    if route.exit_code or route.truncated:
        raise ValueError
    data = json.loads(route.stdout)
    if (type(data["tls"]) is not bool or data["front"] != endpoint.port
            or endpoint.scheme != ("https" if data["tls"] else "http")
            or data["path"] not in ("/", endpoint.path)
            or (endpoint.insecure and data.get("self_signed") is not True)
            or (expected is not None and data["port"] != expected)):
        raise ValueError
    result = probe.run("verify_content", **asdict(endpoint), upstream=data["port"])
    if result.exit_code or result.truncated:
        return False, None, "Не удалось прочитать ответы прокси и приложения."
    info = json.loads(result.stdout)
    front, back = info["front"], info["upstream"]
    if type(front) is not int or type(back) is not int:
        raise ValueError
    ok = 200 <= front < 300 and front == back and info["meaningful"] is True and info["same"] is True
    explanation = "Содержимое совпадает." if ok else "Ответы различаются или содержат признаки ошибки."
    return ok, front, f"Nginx HTTP {front}, приложение HTTP {back}. {explanation}"


class VerifyAgent:
    def __init__(self, config, path=DATABASE):
        from agent.pgexecutor import Postgres
        self.postgres = Postgres(config, path)
        self.config, self.path = config, path

    def check(self, task: int, request: str, plan: Plan) -> Verdict:
        if plan.data_change and plan.change:
            return pgverify.verify(self.postgres.query, task, plan)
        op = plan.operation
        if not op or not op.allowed() or plan.target != identity(self.path, self.config):
            return Verdict(False, "Verify не подтвердил сервер или политику проверки службы.")
        probe = Diagnostics(task, self.config, path=self.path, actor="verify")
        try:
            fresh = observe(probe, op)
            op.confirm(probe, fresh.pid, after=True)
        except (SSHError, ValueError):
            return Verdict(False, "Verify не получил достоверные данные о службе и приложении.")
        passed = fresh.running and fresh.curl == 0 and fresh.http is not None and 200 <= fresh.http < 300
        message = (f"Verify — {op.manager} / {op.name} — {fresh.state}, PID {fresh.pid}. "
                   f"{op.endpoint.describe()} — HTTP {fresh.http or 'нет ответа'}, curl {fresh.curl}.")
        if op.verb == Verb.RESTART and fresh.pid == plan.before.pid:
            return Verdict(False, message + " Смена PID после restart не подтверждена.", fresh.http)
        if passed:
            try:
                passed, _, detail = application(probe, op.endpoint, op.proof.port)
                message += " " + detail
            except (SSHError, ValueError, TypeError, KeyError):
                return Verdict(False, message + " Не подтверждён маршрут или ответ приложения.", fresh.http)
        return Verdict(passed, message + (" Проверка пройдена." if passed else " Проверка не пройдена."), fresh.http)

    def check_no_changes(self, task, request, target, endpoint):
        if not endpoint or not target or target != identity(self.path, self.config):
            return Verdict(False, "Verify не подтвердил маршрут или идентичность сервера.")
        probe = Diagnostics(task, self.config, path=self.path, actor="verify")
        try:
            nginx = probe.run("nginx")
            if nginx.exit_code or nginx.truncated or not nginx_count(nginx.stdout):
                return Verdict(False, "Verify не подтвердил процесс Nginx.")
            passed, code, detail = application(probe, endpoint)
        except (SSHError, ValueError, TypeError, KeyError):
            return Verdict(False, "Verify не подтвердил маршрут Nginx или ответ приложения.")
        message = f"{endpoint.describe()}. {detail}"
        if endpoint.insecure:
            message += " Сертификат не проверялся."
        return Verdict(passed, message + " Изменений не вносили.", code)

"""Независимая проверка локальной доступности сайта без изменения сервера."""
import re

from agent.models import NoChanges, Verdict
from agent.storage import DATABASE, connection
from agent.tools import Diagnostics, SSHError
from agent.tools.summary import http_status, nginx_count


def identity(path, config):
    with connection(path) as db:
        row = db.execute("SELECT fingerprint FROM ssh_hosts WHERE host=? AND port=?",
                         (config.host.lower(), config.port)).fetchone()
    return f"{config.host}:{config.port} {row[0]}" if row else None


def web_diagnostic(request):
    # Не разрешаем закрыть произвольную задачу по двум проверкам веб-сервера.
    if "/" in request:
        return False
    words = set(re.findall(r"\w+", request.lower()))
    return bool(words & {"сайт", "сайта", "nginx", "веб", "website", "site"}) and words <= {
        "проверь", "проверить", "проверьте", "проверка", "пожалуйста", "диагностика",
        "доступность", "доступен", "доступна", "работает", "работоспособность", "состояние",
        "статус", "работу", "ли", "и", "сайт", "сайта", "веб", "сервер", "сервера",
        "nginx", "локально", "без", "изменений", "проведи", "диагностику", "главная", "страница", "открывается", "сейчас",
        "check", "health", "status", "website", "site", "and", "web", "server",
    }


def assess(request, sources, observations, target):
    if not web_diagnostic(request):
        raise ValueError("Задача выходит за рамки проверки сайта")
    nginx = web = None
    for i, obs in observations.items():
        args = obs["args"]
        if obs["name"] == "nginx":
            nginx = i
        if (obs["name"] == "web" and args.get("path", "/") == "/"
                and args.get("scheme", "https") == "https" and args.get("port", 443) == 443):
            web = i
    if nginx not in sources or web not in sources:
        raise ValueError("Нужны последние наблюдения nginx и web для HTTPS / на порту 443")
    for obs in (sources[nginx], sources[web]):
        if obs["exit_code"] or obs["truncated"]:
            raise ValueError("Ошибка или обрезанный результат проверки сайта")
    code = http_status(sources[web]["stdout"])
    if not nginx_count(sources[nginx]["stdout"]) or not code or not 200 <= code < 300:
        raise ValueError("Нет подтверждения процесса Nginx и ответа HTTP 2xx")
    insecure = sources[web]["args"].get("insecure", False)
    message = (f"Ops не предлагает изменений. Nginx работает [{nginx}], "
               f"локально HTTPS / вернул HTTP {code} [{web}]. Требуется проверка Verify.")
    if insecure:
        message += " Доверие к сертификату не проверено."
    return NoChanges(target, insecure, message)


class VerifyAgent:
    def __init__(self, config, path=DATABASE):
        self.config, self.path = config, path

    def check_no_changes(self, task, request, target, insecure):
        if not web_diagnostic(request) or not target or target != identity(self.path, self.config):
            return Verdict(False, "Verify не подтвердил цель или идентичность сервера.")
        probe = Diagnostics(task, self.config, path=self.path, actor="verify")
        try:
            nginx = probe.run("nginx")
            web = probe.run("web")
            untrusted = web.exit_code == 60 and insecure
            if untrusted:
                web = probe.run("web", insecure=True)
        except SSHError as exc:
            return Verdict(False, f"Verify не смог выполнить проверку. {exc}")
        running = not nginx.exit_code and not nginx.truncated and nginx_count(nginx.stdout) > 0
        code = http_status(web.stdout)
        passed = running and not web.exit_code and not web.truncated and code is not None and 200 <= code < 300
        message = "Nginx работает" if running else "Работа Nginx не подтверждена"
        message += f", локально HTTPS / — HTTP {code}." if code else ", локально нет HTTP-ответа."
        if untrusted or web.exit_code == 60:
            message += " Сертификат не прошёл проверку."
        if untrusted:
            message += " Повторный запрос выполнен без проверки сертификата."
        if not passed:
            message += f" Проверка не пройдена (nginx rc={nginx.exit_code}, curl rc={web.exit_code})."
        return Verdict(passed, message + (" Изменений не вносили." if passed else ""))

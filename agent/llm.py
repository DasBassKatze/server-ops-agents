"""Ограниченные повторы Chat Completions. Нет переадресации и резервного провайдера."""
import http.client
import json
import math
import os
import time
from email.utils import parsedate_to_datetime
from agent.journal import record
from dataclasses import dataclass, field

from agent.storage import DATABASE, connection


class OpsError(Exception):
    """Только статические сообщения, безопасные для журнала и CLI."""


@dataclass(frozen=True)
class Provider:
    host: str
    endpoint: str
    model: str
    variable: str


PROVIDERS = {
    "deepseek": Provider("api.deepseek.com", "/chat/completions", "deepseek-flash", "DEEPSEEK_API_KEY"),
    "polza": Provider("polza.ai", "/api/v1/chat/completions", "deepseek/deepseek-v4.1-flash", "POLZA_API_KEY"),
}


@dataclass(frozen=True)
class Limits:
    rounds: int = 12
    calls: int = 24
    tools: int = 20
    repeat: int = 2
    context_bytes: int = 49152
    output_tokens: int = 1500
    task_tokens: int = 120000


class APIError(OpsError):
    def __init__(self, reason, message, transient=False, retry_after=None):
        super().__init__(message)
        self.reason, self.transient, self.retry_after = reason, transient, retry_after


def retry_delay(value, attempt):
    fallback = 2 ** (attempt - 1)
    if isinstance(value, str):
        try:
            if value.strip().isdigit():
                return int(value) if len(value) < 10 else 11
            return max(0, math.ceil(parsedate_to_datetime(value).timestamp() - time.time()))
        except (ValueError, OverflowError, TypeError, OSError):
            pass
    return fallback


def _post(provider, key, body):
    conn = http.client.HTTPSConnection(provider.host, timeout=35)
    try:
        conn.request("POST", provider.endpoint, body, {
            "Authorization": "Bearer " + key, "Content-Type": "application/json",
        })
        response = conn.getresponse()
        if response.status != 200:
            code = response.status
            reason, message = {
                401: ("auth", "Ошибка авторизации API"),
                403: ("auth", "Доступ к API запрещён"),
                402: ("payment", "Недостаточно средств API"),
                408: ("timeout", "Таймаут API"),
                429: ("rate_limit", "Превышена частота запросов API"),
            }.get(code, ("server", "Ошибка сервера API") if 500 <= code < 600
                  else ("http", "Ошибка запроса API"))
            raise APIError(reason, f"{message}, HTTP {code}.", code in (408, 429, 500, 502, 503, 504),
                           response.getheader("Retry-After"))
        data = response.read(524289)
        if len(data) > 524288:
            raise OpsError("Слишком большой ответ API.")
        return json.loads(data)
    except TimeoutError:
        raise APIError("timeout", "Таймаут обращения к API.", True) from None
    except (OSError, http.client.HTTPException):
        raise APIError("network", "Сетевая ошибка обращения к API.", True) from None
    except (ValueError, RecursionError):
        raise APIError("invalid_response", "Некорректный JSON ответа API.") from None
    finally:
        conn.close()


def _usage(data, name):
    usage = data.get("usage")
    if not isinstance(usage, dict):
        raise OpsError("API не вернул статистику токенов. Цикл остановлен.")
    numbers = [usage.get(k) for k in ("prompt_tokens", "completion_tokens", "total_tokens")]
    if (not all(type(n) is int and 0 <= n < 2**31 for n in numbers)
            or numbers[2] != numbers[0] + numbers[1] or not numbers[0]):
        raise OpsError("Некорректная статистика токенов.")
    details = usage.get("prompt_tokens_details")
    cached = usage.get("prompt_cache_hit_tokens")
    if cached is None and isinstance(details, dict):
        cached = details.get("cached_tokens")
    if type(cached) is not int or not 0 <= cached <= numbers[0]:
        cached = None
    cost = usage.get("cost_rub", usage.get("cost")) if name == "polza" else None
    if type(cost) not in (int, float) or not 0 <= cost < 1e9 or not math.isfinite(cost):
        cost = None
    return (*numbers, cached, cost)


@dataclass
class Client:
    name: str
    key: str = field(repr=False)
    path: object = DATABASE
    limits: Limits = Limits()

    @classmethod
    def from_env(cls, path=DATABASE):
        name = os.getenv("LLM_PROVIDER", "deepseek").strip().lower()
        if name not in PROVIDERS:
            raise OpsError("Неизвестный LLM_PROVIDER. Ожидается deepseek или polza.")
        key = os.getenv(PROVIDERS[name].variable, "").strip()
        if not key:
            raise OpsError(f"Не задан {PROVIDERS[name].variable}. Ops приостановлен.")
        if not key.isascii() or not key.isprintable() or " " in key:
            raise OpsError(f"Недопустимый формат {PROVIDERS[name].variable}. Проверьте раскладку и пробелы.")
        return cls(name, key, path)

    def complete(self, task, messages, tools):
        provider = PROVIDERS[self.name]
        payload = dict(model=provider.model, messages=messages, tools=tools, tool_choice="auto",
                       stream=False, max_tokens=self.limits.output_tokens)
        if self.name == "deepseek":
            payload["thinking"] = {"type": "disabled"}
        elif self.name == "polza":
            payload["reasoning"] = {"enabled": False}
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
        if len(body) > self.limits.context_bytes:
            raise OpsError("Превышен размер контекста Ops.")
        for attempt in range(1, 4):
            try:
                return self._attempt(task, provider, body, attempt)
            except APIError as exc:
                delay = retry_delay(exc.retry_after, attempt)
                if not exc.transient or attempt == 3 or delay > 10:
                    raise
                time.sleep(delay)

    def _attempt(self, task, provider, body, attempt):
        # Консервативный резерв до получения usage, включая неопределённые вызовы после сбоя.
        reserve = len(body) + 1024 + self.limits.output_tokens
        with connection(self.path, write=True) as db:
            calls, spent = db.execute(
                "SELECT count(*),coalesce(sum(coalesce(total_tokens,reserved)),0) FROM llm_calls WHERE task=?",
                (task,),
            ).fetchone()
            if calls >= self.limits.calls or spent + reserve > self.limits.task_tokens:
                raise OpsError("Исчерпан бюджет обращений или токенов задачи.")
            call = db.execute(
                "INSERT INTO llm_calls(task,provider,model,reserved) VALUES (?,?,?,?)",
                (task, self.name, provider.model, reserve),
            ).lastrowid
        started = time.monotonic()
        reason = None
        status = "error"
        stats = (None,) * 5
        try:
            data = _post(provider, self.key, body)
            if not isinstance(data, dict) or data.get("error"):
                raise OpsError("Провайдер вернул ошибку.")
            stats = _usage(data, self.name)
            if spent + stats[2] > self.limits.task_tokens:
                raise OpsError("Превышен бюджет токенов задачи.")
            choices = data.get("choices")
            if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
                raise OpsError("Ответ API не содержит выбора модели.")
            message = choices[0].get("message")
            if choices[0].get("finish_reason") not in ("stop", "tool_calls") or not isinstance(message, dict):
                raise OpsError("Неполный ответ модели.")
            status = "received"
            return message
        except OpsError as exc:
            reason = exc.reason if isinstance(exc, APIError) else (
                "budget" if spent + (stats[2] or 0) > self.limits.task_tokens else "invalid_response")
            raise
        finally:
            elapsed = round((time.monotonic() - started) * 1000)
            with connection(self.path, write=True) as db:
                db.execute("""UPDATE llm_calls SET status=?, finished_at=CURRENT_TIMESTAMP,
                    prompt_tokens=?, completion_tokens=?, total_tokens=?, cached_tokens=?, cost_rub=?
                    WHERE id=?""", (status, *stats, call))
                record(db, task, "ops", "result", "Обращение к API модели",
                       details=dict(call_id=call, provider=self.name, attempt=attempt, status=status,
                                    duration_ms=elapsed, reason=reason, total_tokens=stats[2]))

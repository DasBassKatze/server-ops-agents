"""Агентный цикл для диагностики и подготовки плана. Исполнителя здесь нет."""
import hashlib
import json
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from agent import memory
from agent.functions import function, schemas
from agent.journal import record
from agent.llm import OpsError
from agent.models import Plan, Question
from agent.redact import mask
from agent.storage import connection
from agent.tools import Diagnostics, Result, SSHError
from agent.services import Endpoint, ServiceOperation, Unconfirmed, discovered, managed_services, snapshot
from agent.tools.summary import safe_args
from agent.tools.ssh import identity
from agent.verify import assess
from agent.pgexecutor import Postgres
from agent.pgchange import Unclear

PROMPT = Path(__file__).with_name("prompts").joinpath("ops.md").read_text()
SCOPE = Path(__file__).with_name("prompts").joinpath("scope.md").read_text()
TOOLS = schemas()
ALLOWED = {t["function"]["name"]: t["function"]["parameters"] for t in TOOLS}
FINAL = {"plan_delete", "ask_human", "submit_plan", "no_changes"}
METADATA = {"columns", "constraints", "foreign_keys", "triggers"}


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def text(value, size=1200):
    if not isinstance(value, str) or not value.strip() or len(value) > size:
        raise ValidationError("Ожидается непустая строка ограниченной длины")
    return mask(value.strip())


class ValidationError(ValueError):
    """Только фиксированные сообщения валидатора без входных данных."""


class InvalidCall(ValidationError):
    def __init__(self, reason, name=None, args=None):
        super().__init__(reason)
        self.tool = name if isinstance(name, str) and name in ALLOWED else "unknown"
        self.params = args


def parse_calls(message, previous):
    calls = message.get("tool_calls")
    if not isinstance(calls, list) or not 1 <= len(calls) <= 6:
        raise InvalidCall("Ожидается от 1 до 6 вызовов")
    parsed = []
    ids = set()
    for call in calls:
        if not isinstance(call, dict) or call.get("type") != "function":
            raise InvalidCall("Неверный тип вызова")
        cid, fn = call.get("id"), call.get("function")
        name = fn.get("name") if isinstance(fn, dict) else None
        if not isinstance(name, str) or name not in ALLOWED:
            raise InvalidCall("Неизвестный инструмент")
        raw = fn.get("arguments")
        if not isinstance(raw, str) or len(raw) > 8000:
            raise InvalidCall("Ожидается строка аргументов до 8000 символов", name)
        try:
            args = json.loads(raw)
            dump(args)
        except (ValueError, RecursionError):
            raise InvalidCall("Некорректный JSON аргументов", name) from None
        if not isinstance(cid, str) or not 1 <= len(cid) <= 128 or cid in previous or cid in ids:
            raise InvalidCall("Некорректный или повторный идентификатор вызова", name, args)
        ids.add(cid)
        schema = ALLOWED[name]
        if not isinstance(args, dict):
            raise InvalidCall("Аргументы должны быть объектом", name)
        if set(args) - schema["properties"].keys():
            raise InvalidCall("Лишние аргументы", name, args)
        missing = set(schema["required"]) - args.keys()
        if missing:
            raise InvalidCall("Нет полей " + ", ".join(sorted(missing)), name, args)
        if name in FINAL and len(calls) != 1:
            raise InvalidCall("Финальный вызов должен быть единственным", name, args)
        parsed.append((cid, name, args))
    previous.update(ids)
    return parsed


def relation(args):
    return args.get("database"), args.get("schema", "public"), args.get("table")


def missing_metadata(index, observations, args=None):
    table = relation(args if args is not None else observations[index]["args"])
    return sorted(METADATA - {
        obs["name"] for n, obs in observations.items() if n < index and not obs["exit_code"]
        and not obs["truncated"] and relation(obs["args"]) == table
    })


def selection(index, observations):
    if type(index) is not int or index not in observations:
        raise ValidationError("Неизвестный номер выборки")
    chosen = observations[index]
    args = chosen["args"]
    if (chosen["name"] != "preview" or chosen["exit_code"] or chosen["truncated"]
            or not args.get("equals")):
        raise ValidationError("Нужна полная успешная выборка preview с фильтром equals")
    missing = ", ".join(missing_metadata(index, observations))
    if missing:
        raise ValidationError(f"До выбранного preview не выполнены {missing} для этой таблицы. "
                              "Дополни недостающие проверки, затем получи новый preview и обнови selection_id и evidence.")
    rows = [json.loads(line) for line in chosen["stdout"].splitlines()]
    if not rows or not all(isinstance(row, dict) for row in rows):
        raise ValidationError("Нет строк выборки для подтверждения плана")
    count = rows[0].get("__matched")
    if type(count) is not int or count < len(rows) or any(row.pop("__matched", None) != count for row in rows):
        raise ValidationError("Количество совпадений не подтверждено")
    return dict(count=count, examples=tuple(dump(row) for row in rows[:3]),
                selection=dump({k: v for k, v in args.items() if k not in ("limit", "with_total")}))


def evidence_for(args, observations):
    refs = args["evidence"]
    if not isinstance(refs, list) or not 2 <= len(refs) <= 6:
        raise ValidationError("Нужны от двух до шести ссылок на наблюдения")
    sources = {}
    evidence = []
    for ref in refs:
        if not isinstance(ref, dict) or set(ref) != {"observation", "quote"}:
            raise ValidationError("В ссылке нужны только observation и quote")
        i = ref["observation"]
        if type(i) is not int or i not in observations:
            raise ValidationError("Неизвестный номер наблюдения")
        obs = observations[i]
        quote = text(ref["quote"], 220)
        if len(quote) < 3 or not (quote in obs["stdout"] or quote in obs["stderr"]):
            raise ValidationError("Цитата короче трёх символов или отсутствует в наблюдении")
        sources[i] = obs
        evidence.append(f"{obs['name']} [{i}] — {quote}")
    # Для остановленного приложения supervisorctl status может вернуть 3, а curl — 7.
    # Оба ответа разбираются по строгому формату в service_plan.
    service = args.get("kind") == "service"
    if len({s["name"] for s in sources.values()}) < 2 or not service and not any(
            s["exit_code"] == 0 and s["name"] != "logs" for s in sources.values()):
        raise ValidationError("Нужны два разных инструмента и одна успешная проверка кроме logs")
    return sources, tuple(evidence)


def service_plan(raw, observations, sources):
    try:
        discovery = [obs for obs in observations.values() if obs["name"] == "discover_services"]
        if not discovery:
            raise ValidationError("Сначала выполни discover_services, затем service и web")
        if discovery[-1]["truncated"] or discovery[-1]["exit_code"]:
            raise Unconfirmed("Не удалось получить полные доказательства. Уточните приложение.")
        op = ServiceOperation.select(raw, json.loads(discovery[-1]["stdout"]))
    except (Unconfirmed, ValidationError):
        raise
    except (ValueError, TypeError):
        raise ValidationError("Недопустимая операция или служба вне списка разрешений") from None
    status = response = None
    for i, obs in observations.items():
        params = obs["args"]
        if obs["name"] == "service" and params == {"name": op.name, "manager": op.manager}:
            status = i
        if obs["name"] == "web" and Endpoint(**params) == op.endpoint:
            response = i
    if status not in sources or response not in sources:
        raise ValidationError("Нужны последние service и web для выбранной службы и её контрольного адреса")

    def result(i):
        obs = observations[i]
        return Result(obs["exit_code"], obs["stdout"], obs["stderr"], obs["truncated"])

    try:
        before = snapshot(op, result(status), result(response))
    except ValueError:
        raise ValidationError("Нет устойчивого состояния службы или результата проверки приложения") from None
    if before.pid != op.proof.pid:
        raise Unconfirmed("Изменился PID службы. Уточните её состояние.")
    if not before.supports(op.verb):
        raise ValidationError("Действие несовместимо с текущим состоянием службы или возможностью reload")
    return op, before


def propose(args, observations, target):
    sources, evidence = evidence_for(args, observations)
    data = args["kind"] == "data"
    extra = {}
    if data:
        if "operation" in args:
            raise ValidationError("Нельзя смешивать операцию службы и изменение данных")
        if type(args.get("selection_id")) is not int or args["selection_id"] not in sources:
            raise ValidationError("Нет ссылки на выбранный preview")
        extra = selection(args["selection_id"], observations)
        chosen = sources[args["selection_id"]]
        if not any(o["name"] in METADATA and not o["exit_code"]
                   and relation(o["args"]) == relation(chosen["args"]) for o in sources.values()):
            raise ValidationError("Нет ссылки на метаданные выбранной таблицы")
        fingerprint = hashlib.sha256(dump([target, sources]).encode()).hexdigest()
    elif (args["kind"] == "service" and "mutation" not in args and "selection_id" not in args
          and not any(s["name"] == "preview" for s in sources.values())):
        op, before = service_plan(args.get("operation"), observations, sources)
        extra = {"operation": op, "before": before}
        fingerprint = before.fingerprint(target, op)
    else:
        raise ValidationError("Неверный тип плана")
    fields = {k: text(args[k]) for k in ("diagnosis", "rationale", "action", "risk", "rollback", "check")}
    if not data:
        fields["action"] = op.describe()
    return Plan(**fields, target=target, fingerprint=fingerprint,
                evidence=evidence, data_change=data, **extra)


class OpsAgent:
    def __init__(self, client, config):
        self.client, self.config = client, config

    def _target(self):
        target = identity(self.client.path, self.config)
        if not target:
            raise OpsError("Не установлена идентичность SSH-сервера.")
        return target

    def _reject(self, task, name, args, reason, message, **counts):
        target = identity(self.client.path, self.config)
        with connection(self.client.path, write=True) as db:
            memory.rejection(db, target, task, reason, name if name in ALLOWED else "unknown")
            record(db, task, "ops", "result", message,
                   details={"tool": name, "args": safe_args(name, args), "reason": reason, **counts})

    def _confirm_scope(self, task, request, dialog, endpoint):
        # Отдельный контекст получает только цель оператора и проверяемый адрес.
        # Ни журналов сервера, ни предложенного самой моделью диагноза здесь нет.
        goal = dict(request=mask(request), replies=[e["content"] for e in dialog if e["type"] == "reply"],
                    endpoint=asdict(endpoint))
        scope = function("scope", "Достаточно ли проверки доступности?",
                         {"sufficient": {"type": "boolean"}}, ("sufficient",))
        result = self.client.complete(task, [
            {"role": "system", "content": SCOPE},
            {"role": "user", "content": dump(goal)}], [scope])
        calls = result.get("tool_calls")
        if not isinstance(calls, list) or len(calls) != 1 or not isinstance(calls[0], dict):
            return False
        fn = calls[0].get("function")
        if not isinstance(fn, dict) or fn.get("name") != "scope":
            return False
        args = json.loads(fn.get("arguments", "{}"))
        return isinstance(args, dict) and set(args) == {"sufficient"} and args["sufficient"] is True

    def investigate(self, task, request, history):
        diagnostic = Diagnostics(task, self.config, path=self.client.path)
        limits = self.client.limits
        dialog = [{"type": e["type"], "content": mask(e["content"])} for e in history
                  if e["type"] in ("reply", "question", "rejection", "plan", "verify")]
        policy = managed_services()
        policy = "автообнаружение" if policy is None else {k: asdict(v) for k,v in policy.items()}
        context = {"request": mask(request), "dialog": dialog[-8:]}
        target = identity(self.client.path, self.config)
        with connection(self.client.path) as db:
            hints = memory.recall(db, target, task, request)
        if hints:
            context["untrusted_memory"] = hints
        messages = [{"role": "system", "content": PROMPT + "\nДополнительное ограничение служб — " + dump(policy)},
                    {"role": "user", "content": dump(context)}]
        observations, seen = {}, set()
        repetitions = Counter()
        invalid = 0
        for _ in range(limits.rounds):
            message = self.client.complete(task, messages, TOOLS)
            name, args = "unknown", {}
            try:
                calls = parse_calls(message, seen)
                _, name, args = calls[0]
                if name == "ask_human":
                    return Question(text(args["question"], 600))
                if name == "plan_delete":
                    missing = missing_metadata(len(observations) + 1, observations, args)
                    if missing:
                        raise InvalidCall("До plan_delete проверь эту таблицу через " + ", ".join(missing), name, args)
                    if any(args.get(k) is None for k in ("expected_ids", "expected_count") if k in args):
                        raise InvalidCall("Ожидания нельзя задавать как null", name, args)
                    try:
                        return Postgres(self.config, self.client.path).prepare(
                            task, None, {"kind": "delete", "unlinked": args["unlinked"]},
                            args, target=self._target())
                    except Unclear as exc:
                        return Question(str(exc))
                if name in {"submit_plan", "no_changes"}:
                    if not observations:
                        raise InvalidCall("Нет наблюдений текущего исследования", name, args)
                    if name == "submit_plan":
                        if isinstance(args.get("mutation"), dict) and args["mutation"].get("kind") == "delete":
                            raise InvalidCall("Для удаления используй только plan_delete", name, args)
                        try:
                            plan = propose(args, observations, self._target())
                        except Unconfirmed as exc:
                            return Question(str(exc))
                        if not plan.data_change:
                            return plan
                        preview = observations[args["selection_id"]]["args"]
                        try:
                            return Postgres(self.config, self.client.path).prepare(
                                task, plan, args.get("mutation"), preview)
                        except Unclear as exc:
                            return Question(str(exc))
                    if any(e["type"] == "plan" for e in history):
                        raise InvalidCall("Требуется учесть план или уточнения оператора", name, args)
                    sources, _ = evidence_for(args, observations)
                    try:
                        review = assess(sources, observations, self._target())
                        if not self._confirm_scope(task, request, dialog, review.endpoint):
                            raise ValueError("Проверка доступности по этому адресу не покрывает всю задачу. Уточни цель.")
                        return review
                    except ValueError as exc:
                        raise InvalidCall(str(exc) if type(exc) is ValueError else "Не подтверждена цель задачи", name, args) from None
                assistant_calls = [
                    {"id": cid, "type": "function", "function": {"name": name, "arguments": dump(args)}}
                    for cid, name, args in calls
                ]
            except (ValueError, KeyError, TypeError, RecursionError) as exc:
                if isinstance(exc, InvalidCall):
                    name, args, reason = exc.tool, exc.params, str(exc)
                elif isinstance(exc, ValidationError):
                    reason = str(exc)
                else:
                    reason = "Некорректный тип поля или формат данных финального ответа"
                invalid += 1
                self._reject(task, name, args, "invalid_call", reason, attempt=invalid)
                if invalid > 2:
                    raise OpsError("Модель не предоставила корректный вызов или обоснованный план.") from None
                messages.append({"role": "user", "content": (
                    f"Предыдущий ответ отклонён. {reason}. Используй объявленные функции и точные "
                    "цитаты двух разных проверок. Проверь обязательные поля и метаданные либо задай вопрос.")})
                continue
            messages.append({"role": "assistant", "content": None, "tool_calls": assistant_calls})
            for cid, name, args in calls:
                key = (name, dump(args))
                repetitions[key] += 1
                attempt = sum(repetitions.values())
                if repetitions[key] > limits.repeat or attempt > limits.tools:
                    if repetitions[key] > limits.repeat:
                        reason = "repeat_limit"
                        message = f"Превышен лимит повторов {name} ({repetitions[key]} из {limits.repeat})."
                    else:
                        reason = "diagnostic_limit"
                        message = f"Превышен общий лимит диагностических операций ({attempt} из {limits.tools}), {name}."
                    self._reject(task, name, args, reason, message, attempt=attempt, limit=limits.tools,
                                 repeat=repetitions[key], repeat_limit=limits.repeat)
                    raise OpsError(message)
                try:
                    if name == "preview":
                        args["with_total"] = True
                    result = diagnostic.run(name, **args)
                except (ValueError, TypeError):
                    message = "Параметры отклонены. Проверь схему или уточни задачу."
                    if name == "preview":
                        message += " Исключи имена, контакты и секреты. Для начисления достаточно первичного ключа и колонки баланса."
                    payload = {"error": message}
                except SSHError as exc:
                    raise OpsError(str(exc)) from None
                else:
                    found = None
                    if name == "discover_services":
                        try:
                            found = discovered(result)
                        except Unconfirmed as exc:
                            target = identity(self.client.path, self.config)
                            with connection(self.client.path, write=True) as db:
                                memory.observe(db, target, task, name, result)
                            return Question(str(exc))
                    if name in ("discover_services", "os", "managers"):
                        target = identity(self.client.path, self.config)
                        with connection(self.client.path, write=True) as db:
                            memory.observe(db, target, task, name, result, found)
                    if name == "discover_services":
                        if not found:
                            return Question("Нет подтверждённых разрешённых служб. Уточните маршрут и политику управления.")
                        result = Result(0, dump(found), "", False)
                    index = len(observations) + 1
                    payload = {"observation": index, "exit_code": result.exit_code,
                               "stdout": mask(result.stdout)[:2000], "stderr": mask(result.stderr)[:400],
                               "truncated": result.truncated or len(result.stdout) > 2000 or len(result.stderr) > 400}
                    observations[index] = dict(payload, name=name, args=args)
                feedback = {"remaining_tools": limits.tools - attempt, "untrusted_data": payload}
                if name == "preview" and "observation" in payload:
                    feedback["missing_before_preview"] = missing_metadata(index, observations)
                messages.append({"role": "tool", "tool_call_id": cid, "content": dump(feedback)})
        raise OpsError("Достигнут лимит итераций Ops. Нет итогового решения.")

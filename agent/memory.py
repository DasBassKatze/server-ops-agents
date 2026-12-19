"""Межзадачные подсказки. В память не копируются сообщения, команды и строки данных."""
import json
import re

from agent.redact import SENSITIVE, mask
from agent.tools.summary import summary
from agent.tools.catalog import safe_path

MAX_ITEMS = 6
MAX_BYTES = 2048
# Срок в днях. Состояние меняется быстрее, чем сведения об инфраструктуре.
TTL = {"health": 1, "route": 3, "system": 7, "service": 14, "data": 14, "error": 7}
WEB = re.compile(r"сайт|сервис|служб|прилож|веб|порт|nginx|https?|прокси|site|web|service|502|503|504|запуст|восстанов", re.I)
DATA = re.compile(r"баз|бд|данн|таблиц|запис|бонус|баланс|пользоват|заказ|начисл|удал|postgres|sql|bonus|credit|delete|user", re.I)


def _safe(value):
    return (isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,63}", value)
            and not SENSITIVE.search(value) and mask(value) == value)


def _save(db, target, task, kind, slot, **facts):
    if not target:
        return
    # В ключе только категории или уже отфильтрованные имена объектов.
    key = f"v1/{kind}/{slot}"
    db.execute("""INSERT INTO memory(server_id,key,value,source_task) VALUES (?,?,?,?)
        ON CONFLICT(server_id,key) DO UPDATE SET value=excluded.value,
        source_task=excluded.source_task,updated_at=CURRENT_TIMESTAMP""",
        (target, key, json.dumps(facts, sort_keys=True), task))


def observe(db, target, task, tool, result, found=None):
    if tool == "discover_services" and target:
        # При противоречии прежний маршрут больше не подсказываем.
        db.execute("DELETE FROM memory WHERE server_id=? AND key LIKE 'v1/route/%'", (target,))
    if result.exit_code or result.truncated or not target:
        return
    if tool == "os":
        os_id = re.search(r'(?m)^ID="?([a-z0-9._-]+)"?$', result.stdout)
        if os_id and _safe(os_id[1]):
            _save(db, target, task, "system", "os", os=os_id[1])
    elif tool == "managers":
        names = summary(tool, result)["available"]
        if names:
            _save(db, target, task, "system", "managers", managers=names)
    elif tool == "discover_services" and found is not None:
        for key, item in found.items():
            manager, name = key.split(":")
            if _safe(name):
                _save(db, target, task, "route", name, manager=manager, service=name,
                      launcher=item["proof"]["launcher"], port=item["web"]["port"],
                      scheme=item["web"]["scheme"])


def rejection(db, target, task, reason, tool):
    advice = {"repeat_limit": "reuse_current_observations",
              "diagnostic_limit": "prioritize_essential_checks",
              "invalid_call": "check_schema_and_evidence"}
    if reason in advice:
        name = tool if _safe(tool) else "unknown"
        _save(db, target, task, "error", f"{reason}/{name}", outcome=reason,
              hint=advice[reason], tool=name)


def outcome(db, task, target, plan, status, http=None, *, endpoint=None):
    """Фиксируется вместе с переходом задачи. Успех поступает только от Verify."""
    if not target:
        return
    verified = status == "verified"
    if plan is None:
        if endpoint:
            route = json.loads(endpoint)
            _save(db, target, task, "health", "nginx", outcome=status,
                  port=route["port"], path=route["path"], scheme=route["scheme"], http=http)
        return
    if plan.operation:
        op = plan.operation
        if not _safe(op.name):
            return
        kind, slot = "service", f"{op.manager}/{op.name}/{op.verb}"
        facts = dict(service=op.name, manager=op.manager, verb=op.verb,
                     port=op.endpoint.port, before=plan.before.state,
                     http_before=plan.before.http, http_after=http)
        db.execute("DELETE FROM memory WHERE server_id=? AND key='v1/health/nginx'", (target,))
    elif plan.change:
        change = json.loads(plan.change)
        database, table = change["database"], change["table"]
        if not _safe(database) or not _safe(table):
            return
        kind, slot = "data", f"{database}/{table}/{change['kind']}"
        method = "delete" if change["kind"] == "delete" else ("ledger" if "ledger" in change else "direct")
        facts = dict(database=database, table=table, verb=change["kind"], method=method)
        if change.get("schema", "public") != "public":
            if not _safe(change["schema"]):
                return
            facts["schema"] = change["schema"]
            slot = change["schema"] + "/" + slot
    else:
        return
    # Ошибка не стирает историю ранее подтверждённого способа восстановления.
    _save(db, target, task, kind, slot + ("/success" if verified else "/issue"),
          outcome=status, **facts)


def recall(db, target, task, request):
    if not target:
        return []
    topics = {"system", "error"}
    if WEB.search(request):
        topics.update(("service", "health", "route"))
    if DATA.search(request):
        topics.add("data")
    if len(topics) == 2:
        topics.update(TTL)
    hints = []
    rows = db.execute("""SELECT key,value,source_task,updated_at,
        julianday('now')-julianday(updated_at) age FROM memory
        WHERE server_id=? AND source_task<>? AND key LIKE 'v1/%'
          AND length(value)<=512 AND updated_at>=datetime('now','-14 days')
        ORDER BY CASE WHEN key LIKE 'v1/system/%' THEN 2
                      WHEN key LIKE 'v1/error/%' THEN 1 ELSE 0 END,
                 updated_at DESC,source_task DESC,key""", (target, task))
    for row in rows:
        kind = row["key"].split("/")[1]
        if kind not in topics or row["age"] is None or not 0 <= row["age"] < TTL[kind]:
            continue
        try:
            facts = json.loads(row["value"])
        except (ValueError, TypeError):
            continue
        if not isinstance(facts, dict) or not all(
            _safe(k) and (v is None or type(v) is int or _safe(v)
                          or (kind == "health" and k == "path" and safe_path(v) and not SENSITIVE.search(v))
                          or (k == "managers" and isinstance(v, list) and all(map(_safe, v))))
            for k, v in facts.items()
        ):
            continue
        if kind == "error":
            tool = facts.get("tool")
            if tool in ("web", "service", "nginx", "discover_services") and "service" not in topics:
                continue
            if tool in ("postgres", "databases", "tables", "preview", "columns", "constraints",
                        "triggers", "foreign_keys") and "data" not in topics:
                continue
        if kind == "data":
            credit = re.search(r"бонус|начисл|credit|bonus", request, re.I)
            delete = re.search(r"удал|delete", request, re.I)
            if bool(credit) != bool(delete) and facts.get("verb") != ("credit" if credit else "delete"):
                continue
        item = dict(kind=kind, source_task=row["source_task"], utc=row["updated_at"], facts=facts)
        if len(json.dumps(hints + [item]).encode()) <= MAX_BYTES:
            hints.append(item)
        if len(hints) >= MAX_ITEMS:
            break
    return hints

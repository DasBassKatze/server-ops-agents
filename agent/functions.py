"""Схемы Chat Completions для разрешённых функций Ops."""
from agent.tools.catalog import _FIXED, _TOOLS

TEXT = {"type": "string"}


def function(name, description, properties=None, required=()):
    return {"type": "function", "function": {
        "name": name, "description": description,
        "parameters": {"type": "object", "properties": properties or {},
                       "additionalProperties": False, "required": list(required)},
    }}


def enum(*values):
    return {"type": "string", "enum": list(values)}


def integer(low, high):
    return {"type": "integer", "minimum": low, "maximum": high}


def schemas():
    static = {
        "discover_services": "Проверка принадлежности служб маршруту Nginx и параметров web перед планом",
        "os": "ОС и ядро", "managers": "PID 1 и менеджеры служб",
        "processes": "Процессы без аргументов", "disk": "Занятость дисков",
        "memory": "Оперативная память", "listeners": "Локальные слушающие порты",
        "systemd_services": "Службы systemd", "supervisor_services": "Процессы Supervisor",
        "web_route": "Локальный маршрут Nginx. front — порт сайта, port — внутренний upstream",
        "nginx": "Версия и процессы Nginx", "nginx_config": "Listen, upstream и proxy_pass",
        "postgres": "Готовность PostgreSQL",
    }
    assert set(static) == set(_FIXED)
    tools = [function(k, v) for k, v in static.items()]
    table = {"database": TEXT, "schema": TEXT, "table": TEXT}
    relation = ("database", "table")
    tools.extend([
        function("service", "Состояние службы", {
            "name": TEXT, "manager": enum("systemd", "supervisor")}, ("name", "manager")),
        function("logs", "Последние события, name для службы", {
            "source": enum("journal", "supervisor", "nginx_access", "nginx_error"),
            "name": TEXT, "lines": integer(1, 100)}, ("source",)),
        function("web", "Проверка локального HTTP без перехода по ссылкам", {
            "port": integer(1, 65535), "scheme": enum("http", "https"),
            "path": {"type": "string", "description": "/ или безопасный путь health, healthz, ready, readyz, live, livez, status с префиксом до трёх сегментов"}, "insecure": {"type": "boolean"}}),
        function("databases", "Список баз", {"database": TEXT}),
        function("tables", "Таблицы и схемы", {"database": TEXT}, ("database",)),
        function("preview", "Выборка с числом совпадений, условия равенства объединены И", {
            **table, "columns": {"type": "array", "items": TEXT, "minItems": 1, "maxItems": 10},
            "limit": integer(1, 20), "equals": {"type": "object",
                "description": "Имя столбца и значение строка, целое или boolean"}},
            (*relation, "columns")),
    ])
    for name in ("columns", "constraints", "foreign_keys", "triggers"):
        tools.append(function(name, "Метаданные PostgreSQL, схема по умолчанию public", table, relation))
    assert {t["function"]["name"] for t in tools} == set(_FIXED) | set(_TOOLS)
    proof = {"type": "object", "properties": {"observation": integer(1, 100), "quote": TEXT},
             "required": ["observation", "quote"], "additionalProperties": False}
    evidence = {"type": "array", "items": proof, "minItems": 2, "maxItems": 6}
    tools.append(function("no_changes", "Передать исправный сайт на независимую проверку Verify",
                          {"evidence": evidence}, ("evidence",)))
    tools.append(function("ask_human", "Уточнить задачу", {"question": TEXT}, ("question",)))
    tools.append(function("plan_delete",
        "Финальный вызов после метаданных. Проверить всю выборку по всем входящим FK и составить план без исполнения.",
        {**table, "equals": {"type": "object", "minProperties": 1, "maxProperties": 5,
                             "description": "Условия И по столбцам целевой таблицы, значения строка, целое или boolean"},
         "unlinked": {"type": "boolean", "description": "Пропускать связанные строки только с согласия оператора"},
         "expected_count": integer(1, 100),
         "expected_ids": {"type": "array", "minItems": 1, "maxItems": 100, "uniqueItems": True,
                          "items": {"anyOf": [{"type": "integer"}, TEXT]}}},
        (*relation, "equals", "unlinked")))
    tools.append(function("submit_plan", "Предложить план без исполнения", {
        "mutation": {"type": "object", "additionalProperties": False, "required": ["kind"],
                     "properties": {"kind": enum("credit"),
                                    "ids": {"type":"array", "items":{"anyOf":[integer(1, 2**63-1), {"type":"string","maxLength":48}]},
                                            "minItems":1, "maxItems":100, "uniqueItems":True},
                                    "amount":integer(1,2**31-1), "balance":TEXT}},
        "operation": {"type": "object", "properties": {
            "manager": enum("systemd", "supervisor"), "name": TEXT,
            "verb": enum("start", "restart", "reload")},
            "required": ["manager", "name", "verb"], "additionalProperties": False},
        "kind": enum("service", "data"), "selection_id": integer(1, 100),
        "diagnosis": TEXT, "rationale": TEXT, "action": TEXT, "risk": TEXT,
        "rollback": TEXT, "check": TEXT,
        "evidence": evidence},
        ("kind", "diagnosis", "rationale", "action", "risk", "rollback", "check", "evidence")))
    return tools

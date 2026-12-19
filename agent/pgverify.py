"""Независимый контроль согласованной дельты PostgreSQL в одном снимке."""
import json
from uuid import UUID

import paramiko

from agent.executor import Stale
from agent.llm import OpsError
from agent.models import Verdict
from agent.pgchange import ident, key_literal, metadata, pk, sha, table
from agent.tools.ssh import SSHError


def snapshot(c, *, after=False):
    """До записи фиксируем всё, что должно сохраниться. После читаем и саму дельту."""
    key = pk(c)
    ids = ",".join(key_literal(c, row[key]) for row in c["rows"])
    selected = f't."{key}" IN ({ids})'
    deleting = c["kind"] == "delete"
    ledger = c.get("ledger")
    if ledger:
        operations = ",".join(f"'{UUID(x)}'" for x in c["operations"])
    checks = []
    for name in c["tables"]:
        where = ""
        row = "to_jsonb(t)"
        if name in c.get("physical", []):
            row = "jsonb_build_array(t.tableoid,t.ctid,t.xmin::text)"
        if name == c["table"]:
            if deleting:
                if not after:
                    where = f" WHERE NOT ({selected})"
            else:
                col = ident(c["balance"])
                row = f"CASE WHEN {selected} THEN to_jsonb(t)-'{col}' ELSE to_jsonb(t) END"
        if after and name == ledger:
            where = f" WHERE operation_id IS NULL OR operation_id NOT IN ({operations})"
        digest = sha("coalesce(string_agg(h,'' ORDER BY h),'')")
        checks.append(f"""SELECT '{ident(name)}' AS name, jsonb_build_array(count(*),{digest}) AS signature
            FROM (SELECT {sha(row)} AS h FROM {table(c, name)} t{where}) rows_to_check""")
    structure = sha("(" + metadata(c["schema"]) + ")")
    preserved = f"""jsonb_build_object('structure',{structure},'tables',
        (SELECT jsonb_object_agg(name,signature) FROM ({" UNION ALL ".join(checks)}) parts))"""
    if not after:
        return preserved

    value = "NULL" if deleting else f't."{col}"'
    rows = f"""SELECT jsonb_agg(jsonb_build_array(t."{key}",{value}))
               FROM {table(c, c['table'])} t WHERE {selected}"""
    links = "false"
    if deleting:
        links = " OR ".join(
            f'EXISTS(SELECT FROM {table(c, child)} WHERE "{ident(field)}" IN ({ids}))'
            for child, field in c["refs"]) or "false"
    entries = "NULL"
    if ledger:
        entries = f"""SELECT jsonb_agg(jsonb_build_array(operation_id,"{ident(c['fk'])}",amount,reason))
                      FROM {table(c, ledger)} WHERE operation_id IN ({operations})"""
    return f"""SELECT jsonb_build_object('preserved',{preserved},'rows',coalesce(({rows}),'[]'::jsonb),
               'linked',({links}),'entries',coalesce(({entries}),'[]'::jsonb))"""


def compare(c, count, actual):
    key = pk(c)
    before = {row[key]: row for row in c["rows"]}
    if not count or len(before) != count or len(c["rows"]) != count:
        return Verdict(False, "Verify выявил расхождение списка идентификаторов плана.")
    if actual["linked"] is not False or actual["preserved"] != c["verification"]:
        return Verdict(False, "Verify выявил изменение структуры, зависимостей или защищённых данных.")
    rows, entries = [], []
    if c["kind"] == "credit":
        if len(c["ids"]) != count or set(c["ids"]) != before.keys():
            return Verdict(False, "Verify выявил расхождение получателей.")
        rows = [[i, before[i][c["balance"]] + c["amount"]] for i in c["ids"]]
        if "ledger" in c:
            entries = [[op, i, c["amount"], "approved bonus"]
                       for op, i in zip(c["operations"], c["ids"], strict=True)]
    elif c["kind"] != "delete" or any(row["_linked"] for row in before.values()):
        return Verdict(False, "Verify не подтвердил условия удаления.")

    # Сравниваем мультимножества с сохранением типов JSON и кратности строк.
    def canonical(values):
        return sorted(json.dumps(item, allow_nan=False) for item in values)

    if canonical(actual["rows"]) != canonical(rows) or canonical(actual["entries"]) != canonical(entries):
        return Verdict(False, "Verify выявил расхождение ID, балансов или записей начислений.")
    return Verdict(True, f"Verify подтвердил изменения для {count} записей и сохранность остальных проверенных данных схемы.")


def verify(query, task, plan):
    try:
        c = json.loads(plan.change)
        if c.get("verification"):
            raw = query(task, plan.target, c["database"], snapshot(c, after=True), actor="verify")
            return compare(c, plan.count, json.loads(raw))
    except (Stale, OpsError, OSError, EOFError, paramiko.SSHException, SSHError, ValueError, TypeError, KeyError):
        pass
    return Verdict(False, "Verify не смог подтвердить результат PostgreSQL.")

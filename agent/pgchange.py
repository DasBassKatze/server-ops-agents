"""Ограниченный компилятор изменений простых прикладных таблиц PostgreSQL."""
import re
import uuid

from agent.redact import SENSITIVE
from agent.tools.postgres import identifier


class Unclear(ValueError):
    """Безопасное пояснение для оператора."""


def need(condition, reason="Уточните структуру БД и правила изменения данных."):
    if not condition:
        raise Unclear(reason)


def ident(name):
    need(isinstance(name, str) and re.fullmatch("[a-z][a-z0-9_]{0,62}", name)
         and not SENSITIVE.search(name) and not name.startswith("pg_"))
    return identifier(name)


def table(name):
    return 'public."' + ident(name) + '"'


def sha(expr):
    return f"encode(sha256(convert_to(({expr})::text,'UTF8')),'hex')"


# Каталоги входят в контрольный снимок вместе с функциями триггеров.
META = """SELECT jsonb_object_agg(c.relname,jsonb_build_object(
 'oid',c.oid,'ok',c.relkind='r' AND NOT c.relrowsecurity AND NOT c.relhassubclass
 AND NOT c.relispartition AND NOT c.relhasrules AND n.nspname='public',
 'cols',(SELECT jsonb_object_agg(attname,atttypid::int) FROM pg_attribute
 WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped),
 'constraints',(SELECT jsonb_agg(pg_get_constraintdef(oid) ORDER BY oid)
 FROM pg_constraint WHERE conrelid=c.oid),
 'refs',(SELECT jsonb_agg(jsonb_build_array(conrelid::regclass::text,
 (SELECT attname FROM pg_attribute WHERE attrelid=conrelid AND attnum=conkey[1]),
 cardinality(conkey), (SELECT attname FROM pg_attribute WHERE attrelid=confrelid AND attnum=confkey[1]))
 ORDER BY oid) FROM pg_constraint WHERE confrelid=c.oid AND contype='f'),
 'triggers',(SELECT jsonb_agg(jsonb_build_array(tgenabled,tgtype,pg_get_triggerdef(t.oid),
 p.prosrc,p.prosecdef,p.proconfig,l.lanname) ORDER BY t.oid)
 FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid JOIN pg_language l ON l.oid=p.prolang
 WHERE tgrelid=c.oid AND NOT tgisinternal)
 )) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND c.relkind IN ('r','p','f')"""


def specification(database, name, spec, meta):
    need(ident(database) not in ("postgres", "template0", "template1"))
    need(isinstance(meta, dict) and 1 <= len(meta) <= 24 and ident(name) in meta)
    for key, info in meta.items():
        ident(key)
        need(info["ok"] and info["cols"] and all(t in (16,20,21,23,25,700,701,1042,1043,1082,1114,1184,1700,2950)
                                               for t in info["cols"].values()))
    info = meta[name]
    cols = info["cols"]
    need("PRIMARY KEY (id)" in (info["constraints"] or []) and cols.get("id") in (20,21,23))
    need(not info["triggers"], "На целевой таблице есть пользовательские триггеры. Уточните их назначение.")
    refs = []
    for child, field, size, target in info["refs"] or []:
        need(size == 1 and target == "id" and child in meta and child != name)
        refs.append((ident(child), ident(field)))
    need(isinstance(spec, dict))
    if spec.get("kind") == "delete":
        need(set(spec) == {"kind", "unlinked"} and type(spec["unlinked"]) is bool)
    else:
        need(spec.get("kind") == "credit" and set(spec) == {"kind", "ids", "amount", "balance"})
        ids, amount, balance = spec["ids"], spec["amount"], ident(spec["balance"])
        need(isinstance(ids, list) and 1 <= len(ids) <= 100
             and all(type(i) is int and 0 < i < 2**63 for i in ids) and len(ids) == len(set(ids)))
        need(type(amount) is int and 0 < amount < 2**31 and cols.get(balance) in (20,21,23)
             and balance in ("balance", "bonus_balance", "points", "bonuses", "bonus_points"))
        need(len(set(cols) & {"balance","bonus_balance","points","bonuses","bonus_points"}) == 1,
             "Обнаружено несколько балансов. Какой из них используется для начислений?")
        ledgers = []
        for child, field in refs:
            other = meta[child]
            if not other["triggers"] and not re.search("bonus|point|ledger|transaction|reward", child):
                continue
            triggers = other["triggers"] or []
            need(len(triggers) == 1, "Обнаружена возможная история начислений. Как она связана с балансом?")
            enabled, events, definition, body, security, config, lang = triggers[0]
            need(enabled == "O" and events in (5,29) and " WHEN " not in definition
                 and not security and not config and lang == "plpgsql")
            # Принимаем только известные тела с однозначным пересчётом.
            body = " ".join(body.split())
            simple = (f"BEGIN UPDATE {name} SET {balance} = {balance} + NEW.amount "
                      f"WHERE id = NEW.{field}; RETURN NEW; END;")
            standard = (f"BEGIN IF TG_OP = 'UPDATE' AND NEW.{field} = OLD.{field} THEN "
                        f"UPDATE {name} SET {balance} = {balance} - OLD.amount + NEW.amount "
                        f"WHERE id = NEW.{field}; RETURN NULL; END IF; IF TG_OP <> 'INSERT' THEN "
                        f"UPDATE {name} SET {balance} = {balance} - OLD.amount WHERE id = OLD.{field}; "
                        f"END IF; IF TG_OP <> 'DELETE' THEN UPDATE {name} SET {balance} = {balance} + NEW.amount "
                        f"WHERE id = NEW.{field}; END IF; RETURN NULL; END;")
            need(body in (simple, standard) and other["cols"].get("operation_id") == 2950
                 and "UNIQUE (operation_id)" in (other["constraints"] or [])
                 and other["cols"].get("amount") in (20,21,23) and "reason" in other["cols"],
                 "Не удалось подтвердить алгоритм пересчёта. Уточните контракт таблицы операций.")
            ledgers.append((child, field))
        need(len(ledgers) <= 1, "Какой журнал начислений является основным?")
        if ledgers:
            spec = dict(spec, ledger=ledgers[0][0], fk=ledgers[0][1],
                        operations=[str(uuid.uuid4()) for _ in ids])
        else:
            need(not any(re.search("bonus|point|ledger|transaction|reward", t) for t in meta if t != name),
                 "Есть возможная таблица истории без подтверждённой связи. Уточните способ начисления.")
    return dict(database=database, table=name, tables=sorted(meta), refs=refs, **spec)


def predicate(change):
    if change["kind"] == "credit":
        return "t.id IN (" + ",".join(str(int(i)) for i in change["ids"]) + ")"
    filters = []
    for key, value in change["equals"].items():
        need(type(value) in (int, bool, str) and re.fullmatch(r"[\w .-]{1,64}", str(value)))
        literal = str(value).lower() if type(value) is bool else str(value)
        filters.append(f"""t."{ident(key)}"::text='{literal}'""")
    need(filters)
    return " AND ".join(filters)


def digest_tables(c, expected=False):
    parts = [sha(f"({META})")]
    for name in c["tables"]:
        where, row = "", "to_jsonb(t)"
        if name == c.get("ledger"):
            keys = ",".join(f"'{uuid.UUID(k)}'" for k in c["operations"])
            where = f" WHERE operation_id NOT IN ({keys}) OR operation_id IS NULL"
        if expected and name == c["table"]:
            ids = ",".join(str(int(r["id"])) for r in c["rows"])
            if c["kind"] == "delete":
                where = f" WHERE id NOT IN ({ids})"
            else:
                col = ident(c["balance"])
                row = f"""CASE WHEN id IN ({ids}) THEN to_jsonb(t)||jsonb_build_object('{col}',t."{col}"+{int(c['amount'])}) ELSE to_jsonb(t) END"""
        parts.append(f"(SELECT coalesce(string_agg(h,'' ORDER BY h),'') FROM (SELECT {sha(row)} h FROM {table(name)} t{where}) q)")
    return sha(" || ':' || ".join(parts))


def ledger_test(c, after):
    if "ledger" not in c:
        return "true"
    terms = []
    for i, key in zip(c["ids"], c["operations"], strict=True):
        check = f"operation_id='{uuid.UUID(key)}'"
        if after:
            check += f""" AND "{ident(c['fk'])}"={int(i)} AND amount={int(c['amount'])} AND reason='approved bonus'"""
        terms.append(("" if after else "NOT ") + f"EXISTS(SELECT FROM {table(c['ledger'])} WHERE {check})")
    return " AND ".join(terms)


def selection_sql(c, cols):
    links = " OR ".join(f'EXISTS(SELECT FROM {table(n)} d WHERE d."{ident(f)}"=t.id)' for n,f in c["refs"]) or "false"
    where = predicate(c)
    if c.get("unlinked"):
        where += f" AND NOT ({links})"
    safe = [k for k,v in cols.items() if v in (16,20,21,23) and not SENSITIVE.search(k)
            and k not in {"ssn","passport","pin","key","hash","salt"}]
    projection = ",".join(f"""'{ident(k)}',t."{k}" """ for k in safe)
    return f"""SELECT jsonb_build_object('schema',{sha(f"({META})")},'before',{digest_tables(c)},'free',{ledger_test(c,False)},
    'rows',(SELECT jsonb_agg(r ORDER BY id) FROM
    (SELECT id,jsonb_build_object({projection},'_linked',({links})) r
    FROM {table(c['table'])} t WHERE {where} LIMIT 101) q))"""


def mutation(c):
    ids = ",".join(str(int(r["id"])) for r in c["rows"])
    if c["kind"] == "delete":
        return f"DELETE FROM {table(c['table'])} WHERE id IN ({ids})"
    amount = int(c["amount"])
    if "ledger" in c:
        values = ",".join(f"({int(i)},{amount},'approved bonus','{uuid.UUID(k)}')"
                          for i,k in zip(c["ids"], c["operations"], strict=True))
        return f"""INSERT INTO {table(c['ledger'])} ("{ident(c['fk'])}",amount,reason,operation_id) VALUES {values}"""
    col = ident(c["balance"])
    return f"""UPDATE {table(c['table'])} SET "{col}"="{col}"+{amount} WHERE id IN ({ids})"""


def matches(c, after):
    expected = c["after" if after else "before"]
    need(re.fullmatch("[a-f0-9]{64}", expected))
    return f"({digest_tables(c)}='{expected}' AND {ledger_test(c,after)})"


def transaction(c):
    locks = ",".join(map(table,c["tables"]))
    return f"""LOCK TABLE {locks} IN SHARE ROW EXCLUSIVE MODE;
SELECT {matches(c,False)} AS valid
\\gset
\\if :valid
{mutation(c)};
SET CONSTRAINTS ALL IMMEDIATE;
SELECT {matches(c,True)} AS valid
\\gset
\\endif
\\if :valid
COMMIT;
\\echo APPLIED
\\else
ROLLBACK;
\\echo STALE
\\endif"""

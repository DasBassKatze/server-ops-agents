"""Ограниченный компилятор изменений простых прикладных таблиц PostgreSQL."""
import re
import uuid

from agent.redact import SENSITIVE, mask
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


def namespace(value):
    need(ident(value) != "information_schema")
    return value


def table(c, name):
    return f'"{namespace(c.get("schema", "public"))}"."{ident(name)}"'


def pk(c):
    return ident(c.get("pk", "id"))


def key_literal(c, value):
    oid = c.get("key_type", 23)
    if oid in (20, 21, 23):
        need(type(value) is int and -(2**63) <= value < 2**63)
        return str(value)
    need(isinstance(value, str))
    if oid == 2950:
        need(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", value))
        return f"'{uuid.UUID(value)}'::uuid"
    need(oid in (25, 1043) and re.fullmatch(r"[A-Za-z0-9_-]{1,48}", value)
         and mask(value) == value and not SENSITIVE.search(value))
    return f"'{value}'"


def selected_keys(c):
    return ",".join(key_literal(c, row[pk(c)]) for row in c["rows"])


BALANCES = {"balance","bonus_balance","points","bonuses","bonus_points",
            "reward_points","loyalty_points","points_balance","reward_balance","loyalty_balance"}
SAFE_TYPES = {16,20,21,23,25,700,701,1042,1043,1082,1114,1184,1700,2950}
PRIVATE = {"ssn","passport","pin","key","hash","salt","name","full_name","username",
           "first_name","last_name","login","birth_date"}


def sha(expr):
    return f"encode(sha256(convert_to(({expr})::text,'UTF8')),'hex')"


# Каталоги входят в контрольный снимок вместе с функциями триггеров.
META = """SELECT jsonb_object_agg(c.relname,jsonb_build_object(
 'oid',c.oid,'ok',c.relkind='r' AND NOT c.relrowsecurity AND NOT c.relhassubclass
 AND NOT c.relispartition AND NOT c.relhasrules,
 'pk',(SELECT a.attname FROM pg_constraint k JOIN pg_attribute a
 ON a.attrelid=k.conrelid AND a.attnum=k.conkey[1]
 WHERE k.conrelid=c.oid AND k.contype='p' AND cardinality(k.conkey)=1),
 'cols',(SELECT jsonb_object_agg(attname,atttypid::int) FROM pg_attribute
 WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped),
 'constraints',(SELECT jsonb_agg(pg_get_constraintdef(oid) ORDER BY oid)
 FROM pg_constraint WHERE conrelid=c.oid),
 'refs',(SELECT jsonb_agg(jsonb_build_array((SELECT relname FROM pg_class child
 WHERE child.oid=conrelid AND child.relnamespace=c.relnamespace),
 (SELECT attname FROM pg_attribute WHERE attrelid=conrelid AND attnum=conkey[1]),
 cardinality(conkey), (SELECT attname FROM pg_attribute WHERE attrelid=confrelid AND attnum=confkey[1]))
 ORDER BY oid) FROM pg_constraint WHERE confrelid=c.oid AND contype='f'),
 'triggers',(SELECT jsonb_agg(jsonb_build_array(tgenabled,tgtype,pg_get_triggerdef(t.oid),
 p.prosrc,p.prosecdef,p.proconfig,l.lanname) ORDER BY t.oid)
 FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid JOIN pg_language l ON l.oid=p.prolang
 WHERE tgrelid=c.oid AND NOT tgisinternal)
 )) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname = '{schema}' AND c.relkind IN ('r','p','f')"""


def metadata(schema):
    return META.format(schema=namespace(schema))


def specification(database, name, spec, meta, schema="public"):
    need(ident(database) not in ("postgres", "template0", "template1"))
    namespace(schema)
    need(isinstance(meta, dict) and 1 <= len(meta) <= 24 and ident(name) in meta)
    info = meta[name]
    cols = info["cols"]
    primary = info.get("pk")
    need(primary and primary not in PRIVATE and cols.get(primary) in (20,21,23,2950,25,1043),
         "Нужен простой первичный ключ поддерживаемого типа.")
    key = dict(pk=ident(primary), key_type=cols[primary])
    # Версии строк позволяют контролировать посторонние таблицы без вызова
    # функций вывода пользовательских типов.
    physical = []
    for rel, item in meta.items():
        ident(rel)
        need(item["ok"] and item["cols"])
        if not set(item["cols"].values()) <= SAFE_TYPES:
            physical.append(rel)
    need(name not in physical)
    need(not info["triggers"], "На целевой таблице есть пользовательские триггеры. Уточните их назначение.")
    refs = []
    for child, field, size, target in info["refs"] or []:
        need(size == 1 and target == primary and child in meta and child != name and child not in physical)
        refs.append((ident(child), ident(field)))
    need(isinstance(spec, dict))
    if spec.get("kind") == "delete":
        need(set(spec) == {"kind", "unlinked"} and type(spec["unlinked"]) is bool)
    else:
        need(spec.get("kind") == "credit" and set(spec) == {"kind", "ids", "amount", "balance"})
        ids, amount, balance = spec["ids"], spec["amount"], ident(spec["balance"])
        need(isinstance(ids, list) and 1 <= len(ids) <= 100
             and all(type(i) is str or (type(i) is int and i > 0) for i in ids)
             and len(ids) == len(set(ids)))
        for value in ids:
            key_literal(key, value)
        need(balance != primary and type(amount) is int and 0 < amount < 2**31 and cols.get(balance) in (20,21,23)
             and balance in BALANCES)
        need(len(set(cols) & BALANCES) == 1,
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
            dest = name if schema == "public" else f"{schema}.{name}"
            simple = (f"BEGIN UPDATE {dest} SET {balance} = {balance} + NEW.amount "
                      f"WHERE {primary} = NEW.{field}; RETURN NEW; END;")
            standard = (f"BEGIN IF TG_OP = 'UPDATE' AND NEW.{field} = OLD.{field} THEN "
                        f"UPDATE {dest} SET {balance} = {balance} - OLD.amount + NEW.amount "
                        f"WHERE {primary} = NEW.{field}; RETURN NULL; END IF; IF TG_OP <> 'INSERT' THEN "
                        f"UPDATE {dest} SET {balance} = {balance} - OLD.amount WHERE {primary} = OLD.{field}; "
                        f"END IF; IF TG_OP <> 'DELETE' THEN UPDATE {dest} SET {balance} = {balance} + NEW.amount "
                        f"WHERE {primary} = NEW.{field}; END IF; RETURN NULL; END;")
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
    return dict(database=database, schema=schema, table=name, tables=sorted(meta), refs=refs,
                physical=physical, **key, **spec)


def predicate(change):
    if change["kind"] == "credit":
        return f't."{pk(change)}" IN (' + ",".join(key_literal(change, i) for i in change["ids"]) + ")"
    filters = []
    for key, value in change["equals"].items():
        need(type(value) in (int, bool, str) and re.fullmatch(r"[\w .-]{1,64}", str(value)))
        literal = str(value).lower() if type(value) is bool else str(value)
        filters.append(f"""t."{ident(key)}"::text='{literal}'""")
    need(filters)
    return " AND ".join(filters)


def digest_tables(c, expected=False):
    parts = [sha("(" + metadata(c.get("schema", "public")) + ")")]
    for name in c["tables"]:
        where, row = "", "to_jsonb(t)"
        if name in c.get("physical", []):
            row = "jsonb_build_array(t.tableoid,t.ctid,t.xmin::text)"
        if name == c.get("ledger"):
            keys = ",".join(f"'{uuid.UUID(k)}'" for k in c["operations"])
            where = f" WHERE operation_id NOT IN ({keys}) OR operation_id IS NULL"
        if expected and name == c["table"]:
            ids = selected_keys(c)
            if c["kind"] == "delete":
                where = f' WHERE "{pk(c)}" NOT IN ({ids})'
            else:
                col = ident(c["balance"])
                row = f"""CASE WHEN "{pk(c)}" IN ({ids}) THEN to_jsonb(t)||jsonb_build_object('{col}',t."{col}"+{int(c['amount'])}) ELSE to_jsonb(t) END"""
        parts.append(f"(SELECT coalesce(string_agg(h,'' ORDER BY h),'') FROM (SELECT {sha(row)} h FROM {table(c, name)} t{where}) q)")
    return sha(" || ':' || ".join(parts))


def ledger_test(c, after):
    if "ledger" not in c:
        return "true"
    terms = []
    for i, key in zip(c["ids"], c["operations"], strict=True):
        check = f"operation_id='{uuid.UUID(key)}'"
        if after:
            check += f""" AND "{ident(c['fk'])}"={key_literal(c, i)} AND amount={int(c['amount'])} AND reason='approved bonus'"""
        terms.append(("" if after else "NOT ") + f"EXISTS(SELECT FROM {table(c, c['ledger'])} WHERE {check})")
    return " AND ".join(terms)


def selection_sql(c, cols):
    checks = [f'EXISTS(SELECT FROM {table(c, n)} d WHERE d."{ident(f)}"=t."{pk(c)}")'
              for n, f in c["refs"]]
    where = predicate(c)
    safe = [k for k,v in cols.items() if (v in (16,20,21,23) or k == pk(c))
            and not SENSITIVE.search(k) and k not in PRIVATE]
    projection = ",".join(f"""'{ident(k)}',t."{k}" """ for k in safe)
    meta = metadata(c.get("schema", "public"))
    # Считаем родителей, а не дочерние строки. LIMIT применяется только к
    # кандидатам на изменение, никогда к статистике всей исходной выборки.
    links = "ARRAY[" + ",".join(checks) + "]::boolean[]"
    counts = ",".join(f"count(*) FILTER (WHERE links[{i+1}])" for i in range(len(checks)))
    eligible = "WHERE NOT (true=ANY(links))" if c["kind"] == "delete" else ""
    return f"""WITH candidates AS (
    SELECT t."{pk(c)}" AS sort_key,jsonb_build_object({projection}) AS fields,{links} AS links
    FROM {table(c, c['table'])} t WHERE {where})
    SELECT jsonb_build_object('schema',{sha(f"({meta})")},'before',{digest_tables(c)},'free',{ledger_test(c,False)},
    'matched',count(*),'linked',count(*) FILTER (WHERE true=ANY(links)),
    'by_fk',ARRAY[{counts}]::bigint[],
    'rows',(SELECT jsonb_agg(r ORDER BY sort_key) FROM
    (SELECT sort_key,fields || jsonb_build_object('_linked',true=ANY(links)) r
    FROM candidates {eligible} LIMIT 101) q)) FROM candidates"""


def deletion_report(c, snap, expected_count=None, expected_ids=None):
    total, linked, counts = snap["matched"], snap["linked"], snap["by_fk"]
    need(type(total) is int and type(linked) is int and 0 <= linked <= total)
    need(isinstance(counts, list) and len(counts) == len(c["refs"])
         and all(type(n) is int and 0 <= n <= linked for n in counts) and sum(counts) >= linked)
    free = total - linked
    summary = f"По фильтру найдено {total}, со ссылками по внешним ключам {linked}, без ссылок {free}."
    need(free, summary + " Уточните условия отбора.")
    need(c["unlinked"] or not linked, summary + " Есть связанные записи. Удалять только строки без зависимостей?")
    need(free <= 100, summary + " Сузьте выборку до 100 записей.")
    rows = snap["rows"]
    need(isinstance(rows, list) and len(rows) == free and all(r.get("_linked") is False for r in rows))
    ids = {key_literal(c, row[pk(c)]) for row in rows}
    need(len(ids) == free)
    if expected_count is not None:
        need(type(expected_count) is int and expected_count == free, summary + " Ожидалось другое количество. Уточните выборку.")
    if expected_ids is not None:
        need(isinstance(expected_ids, list) and len(expected_ids) == free
             and {key_literal(c, i) for i in expected_ids} == ids,
             summary + " Список ID отличается от ожидаемого. Уточните выборку.")
    return summary, dict(matched=total, linked=linked, eligible=free, by_fk=counts)


def mutation(c):
    ids = selected_keys(c)
    if c["kind"] == "delete":
        return f'DELETE FROM {table(c, c["table"])} WHERE "{pk(c)}" IN ({ids})'
    amount = int(c["amount"])
    if "ledger" in c:
        values = ",".join(f"({key_literal(c,i)},{amount},'approved bonus','{uuid.UUID(k)}')"
                          for i,k in zip(c["ids"], c["operations"], strict=True))
        return f"""INSERT INTO {table(c, c['ledger'])} ("{ident(c['fk'])}",amount,reason,operation_id) VALUES {values}"""
    col = ident(c["balance"])
    return f"""UPDATE {table(c, c['table'])} SET "{col}"="{col}"+{amount} WHERE "{pk(c)}" IN ({ids})"""


def matches(c, after):
    expected = c["after" if after else "before"]
    need(re.fullmatch("[a-f0-9]{64}", expected))
    return f"({digest_tables(c)}='{expected}' AND {ledger_test(c,after)})"


def transaction(c):
    locks = ",".join(table(c, name) for name in c["tables"])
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

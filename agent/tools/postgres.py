"""Фиксированные запросы каталогов и ограниченная выборка без входного SQL."""
import re
import shlex

from agent.redact import SENSITIVE


def identifier(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", value):
        raise ValueError("Недопустимый идентификатор PostgreSQL")
    return value


def _query(database: str, sql: str, *, audit: str | None = None) -> tuple[str, str]:
    db = identifier(database)
    prefix = ("BEGIN READ ONLY; SET LOCAL statement_timeout='4s'; SET LOCAL lock_timeout='1s'; "
              "SET LOCAL search_path=pg_catalog; SET LOCAL ROLE pg_read_all_data;\n")
    args = ["sudo", "-n", "-u", "postgres", "--", "psql", "-X", "-w", "-qAt",
            "-v", "ON_ERROR_STOP=1", "-d", db, "-f", "-"]
    script = prefix + sql + "\nROLLBACK;"
    command = "printf '%s\\n' " + shlex.quote(script) + " | " + shlex.join(args)
    return command, shlex.join(args) + "\n" + prefix + (audit or sql) + "\nROLLBACK;"


def databases(database: str = "postgres"):
    return _query(database, """SELECT datname FROM pg_database
        WHERE datallowconn AND NOT datistemplate ORDER BY datname LIMIT 200;""")


def tables(database: str):
    return _query(database, """SELECT n.nspname,c.relname,c.relkind FROM pg_class c
        JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE c.relkind IN ('r','p','v','m','f') AND n.nspname !~ '^pg_'
        AND n.nspname <> 'information_schema' ORDER BY 1,2 LIMIT 500;""")


def _relation(schema, table):
    return f"n.nspname='{identifier(schema)}' AND c.relname='{identifier(table)}'"


def columns(database: str, table: str, schema: str = "public"):
    return _query(database, f"""SELECT a.attname,format_type(a.atttypid,a.atttypmod),a.attnotnull
        FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
        JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE {_relation(schema, table)} AND a.attnum>0 AND NOT a.attisdropped ORDER BY a.attnum;""")


def constraints(database: str, table: str, schema: str = "public"):
    return _query(database, f"""SELECT k.conname,k.contype,pg_get_constraintdef(k.oid)
        FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid
        JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE {_relation(schema, table)} ORDER BY k.conname;""")


def foreign_keys(database: str, table: str, schema: str = "public"):
    return _query(database, f"""SELECT k.conrelid::regclass,k.confrelid::regclass,
        k.conname,pg_get_constraintdef(k.oid) FROM pg_constraint k
        JOIN pg_class c ON (c.oid=k.conrelid OR c.oid=k.confrelid)
        JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE {_relation(schema, table)} AND k.contype='f' ORDER BY k.conname;""")


def triggers(database: str, table: str, schema: str = "public"):
    return _query(database, f"""SELECT t.tgname,t.tgenabled,pg_get_triggerdef(t.oid)
        FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
        JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE {_relation(schema, table)} AND NOT t.tgisinternal ORDER BY t.tgname;""")


def preview(database: str, table: str, columns: list[str], schema: str = "public",
            equals: dict[str, int | bool | str] | None = None, limit: int = 5,
            with_total: bool = False):
    if type(with_total) is not bool:
        raise ValueError("Неверный тип with_total")
    relation = _relation(schema, table)
    if schema.lower().startswith("pg_") or schema.lower() == "information_schema":
        raise ValueError("Системная схема")
    if type(limit) is not int or not 1 <= limit <= 20:
        raise ValueError("Размер выборки от 1 до 20")
    if not isinstance(columns, list) or not 1 <= len(columns) <= 10:
        raise ValueError("Укажите от 1 до 10 столбцов")
    if equals is None:
        equals = {}
    if not isinstance(equals, dict) or len(equals) > 5:
        raise ValueError("Допустимо до пяти условий равенства")
    fields = {identifier(c) for c in [*columns, *equals]}
    if any(SENSITIVE.search(name) for name in (schema, table, *fields)) or any(
        name.lower() in {"name", "full_name", "username", "first_name", "last_name", "login",
                         "hash", "salt", "key", "ssn", "passport", "birth_date"} for name in fields
    ):
        raise ValueError("Закрытые поля и таблицы недоступны")
    conditions, masked = [], []
    for key, value in equals.items():
        if type(value) is bool:
            literal = "true" if value else "false"
        elif type(value) is int and -(2**63) <= value < 2**63:
            literal = str(value)
        elif isinstance(value, str) and re.fullmatch(r"[\w .-]{1,64}", value):
            literal = value
        else:
            raise ValueError("Недопустимое значение фильтра")
        conditions.append(f'"{key}"::text = \'{literal}\'')
        masked.append(f'"{key}"::text = ?')

    # Одна сессия psql. Из выборки исключены представления, внешние таблицы,
    # политики RLS и типы с пользовательскими функциями вывода.
    names = ",".join(f"'{c}'" for c in sorted(fields))
    guard = f"""SELECT count(*)={len(fields)} AS allowed FROM pg_class c
        JOIN pg_namespace n ON n.oid=c.relnamespace
        JOIN pg_attribute a ON c.oid=a.attrelid
        WHERE {relation} AND c.relkind='r' AND NOT c.relrowsecurity
          AND a.attnum>0 AND NOT a.attisdropped AND a.attname IN ({names})
          AND a.atttypid IN (16,20,21,23,25,700,701,1042,1043,1082,1114,1184,1700,2950)
        \\gset
\\if :allowed
"""
    projection = ", ".join(f'left("{c}"::text, 128) AS "{c}"' for c in columns)

    if with_total:
        if "__matched" in fields:
            raise ValueError("Зарезервированный столбец")
        projection += ", count(*) OVER () AS __matched"

    def select(filters):
        where = " AND ".join(filters) or "true"
        return (guard + f'SELECT row_to_json(r) FROM (SELECT {projection} '
                f'FROM ONLY "{schema}"."{table}" WHERE {where} LIMIT {limit}) r;'
                "\n\\else\n\\echo Выборка запрещена или столбцы недоступны\n\\endif")

    return _query(database, select(conditions), audit=select(masked))


TOOLS = {f.__name__: f for f in (databases, tables, columns, constraints, foreign_keys, triggers, preview)}

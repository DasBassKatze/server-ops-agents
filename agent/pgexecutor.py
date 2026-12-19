"""SSH, резервные копии, подготовка и исполнение плана данных."""
import hashlib
import json
import os
import shlex
import time
import uuid
from dataclasses import replace
from pathlib import Path

import paramiko

from agent import pgchange as sql, pgverify
from agent.executor import Stale
from agent.journal import record, CommandAudit
from agent.llm import OpsError
from agent.models import Conflict, Plan, State
from agent.storage import DATABASE, connection
from agent.tasks import check_replay, current_plan, task_row
from agent.tools.ssh import Result, SSHError, _Trust, _exchange, identity

BACKUPS = Path("/var/backups/agent")


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def receive_dump(file):
    def receive(channel, deadline, limit):
        size = 0
        digest = hashlib.sha256()
        while time.monotonic() < deadline:
            if channel.recv_ready():
                block = channel.recv(65536)
                size += len(block)
                if size > 256*1024**2:
                    raise OpsError("Превышен допустимый размер резервной копии.")
                digest.update(block)
                file.write(block)
            elif channel.recv_stderr_ready():
                channel.recv_stderr(8192)
            elif channel.closed or (channel.eof_received and channel.exit_status_ready()):
                return Result(channel.recv_exit_status(), digest.hexdigest(), "", False)
            else:
                time.sleep(0.01)
        raise TimeoutError
    return receive


class Postgres:
    def __init__(self, config, path=DATABASE, backups=BACKUPS):
        self.config, self.path, self.backups = config, path, backups

    def remote(self, task, target, command, audit, *, actor="ops", claim=None, receiver=None):
        if identity(self.path, self.config) != target:
            raise Stale("Изменился SSH-сервер.")
        trust = _Trust(self.path, self.config)
        event = CommandAudit(self.path, task, actor, audit)
        code = None

        def guard():
            if f"{self.config.host}:{self.config.port} {trust.fingerprint}" != target:
                raise Stale("Другой ключ SSH.")
            if claim:
                claim()
            event.start()

        try:
            result = _exchange(replace(self.config, timeout=60, max_bytes=524288), trust, command,
                               before_send=guard, receiver=receiver)
            code = result.exit_code
            return result
        finally:
            event.finish(code)

    def query(self, task, target, database, query, *, actor="ops", claim=None, audit=None):
        db = sql.ident(database)
        mode = "" if claim else " READ ONLY"
        script = (f"BEGIN{mode}; SET LOCAL lock_timeout='3s'; SET LOCAL statement_timeout='15s'; "
                  "SET LOCAL search_path=pg_catalog,public; SET LOCAL timezone='UTC';\n")
        if not claim:
            script += "SET LOCAL ROLE pg_read_all_data;\n"
        script += query + ("\n" if claim else ";\nROLLBACK;\n")
        prefix = f"sudo -n -u postgres -- psql -X -w -qAt -v ON_ERROR_STOP=1 -d {db} -f -"
        result = self.remote(task, target, "printf %s " + shlex.quote(script) + " | " + prefix,
                             prefix + "\n" + (audit or script), claim=claim, actor=actor)
        if result.exit_code or result.truncated:
            if claim and result.exit_code == 3 and not result.stdout.strip():
                # При обрыве нельзя утверждать, что COMMIT не прошёл.
                if "lock timeout" in result.stderr or "deadlock detected" in result.stderr:
                    return "STALE"
            raise OpsError("Ошибка PostgreSQL или неполный результат.")
        return result.stdout.strip()

    def prepare(self, task, plan, spec, preview, *, target=None):
        target = plan.target if plan else target
        db, name = preview["database"], preview["table"]
        schema = sql.namespace(preview.get("schema", "public"))
        sql.need(sql.ident(db) not in ("postgres","template0","template1"))

        def read(query, audit=None):
            return json.loads(self.query(task, target, db, query, audit=audit))

        meta, signature = read(f"SELECT jsonb_build_array(m,{sql.sha('m')}) FROM (SELECT ({sql.metadata(schema)}) AS m) q")
        c = sql.specification(db, name, spec, meta, schema)
        primary = c["pk"]
        sql.need(plan is None or primary in preview["columns"], "Уточните выборку с первичным ключом таблицы.")
        if c["kind"] == "delete":
            filters = preview["equals"]
            sql.need(isinstance(filters, dict) and 1 <= len(filters) <= 5)
            for key, value in filters.items():
                sql.need(sql.ident(key) in meta[name]["cols"] and key not in sql.PRIVATE)
                sql.need(type(value) is not int or -(2**63) <= value < 2**63)
            c["equals"] = filters
        snap = read(sql.selection_sql(c, meta[name]["cols"]),
                    audit=sql.selection_sql(dict(c, equals={k:"masked" for k in c.get("equals",{})}), meta[name]["cols"]))
        sql.need(signature == snap["schema"], "Структура изменилась. Повторить диагностику?")
        if c["kind"] == "delete":
            diagnosis, c["dependencies"] = sql.deletion_report(
                c, snap, preview.get("expected_count"), preview.get("expected_ids"))
        rows = snap["rows"]
        sql.need(rows and len(rows) <= 100 and snap["free"], "Уточните выборку от 1 до 100 строк.")
        for row in rows:
            sql.key_literal(c, row[primary])
        c.update(rows=rows, before=snap["before"])
        changes = []
        if c["kind"] == "delete":
            action = f"Создать дамп {db} и удалить {len(rows)} записей из {schema}.{name} по указанным ID"
            evidence = tuple(f"{schema}.{child}.{field} — записей выборки со ссылками {count}"
                             for (child, field), count in zip(c["refs"], snap["by_fk"], strict=True))
            plan = Plan(diagnosis, action, "Удаление данных. Связи без внешних ключей не обнаруживаются.",
                        target, c["before"], "Verify сверит отсутствие выбранных ID и неизменность остальных данных.",
                        rationale="Проверены все входящие внешние ключи. Строки со ссылками исключены.",
                        evidence=evidence or ("Входящих внешних ключей нет.",))
            criteria = dict(equals=c["equals"], unlinked=c["unlinked"])
        else:
            sql.need(set(c["ids"]) == {r[primary] for r in rows} and len(rows) == len(c["ids"]), "Некоторые ID отсутствуют. Уточните список.")
            action = f"Начислить по {c['amount']} в {c['balance']}"
            action += f" через {c['ledger']}" if "ledger" in c else " прямым обновлением"
            criteria = {"ids": c["ids"]}
        for row in rows:
            before = {k:v for k,v in row.items() if k != "_linked"}
            item = {"до":before, "после":"удалено"}
            if c["kind"] == "credit":
                balance = c["balance"]
                sql.need(type(row[balance]) is int)
                item["после"] = {balance:row[balance]+c["amount"]}
                if "ledger" in c:
                    item["operation_id"] = c["operations"][c["ids"].index(row[primary])]
                    item["reason"] = "approved bonus"
            changes.append(dump(item))
        expected = read(f"SELECT jsonb_build_array({sql.digest_tables(c)}, {sql.digest_tables(c,True)}, {pgverify.snapshot(c)})")
        sql.need(expected[0] == c["before"], "Данные изменились во время диагностики. Повторить выборку?")
        c["after"], c["verification"] = expected[1:]
        return replace(plan, data_change=True, change=dump(c), fingerprint=c["before"], count=len(rows),
                       selection=f"{db}.{schema}.{name} {dump(criteria)}\n" + "\n".join(changes),
                       action=action, examples=tuple(changes[:3]),
                       risk=plan.risk + " На время проверки блокируется запись в таблицы выбранной схемы.",
                       rollback="До COMMIT — ROLLBACK. После — восстановить дамп в отдельную БД, "
                                "сравнить и перенести исходные записи с отдельным согласованием.")

    def backup(self, task, plan, db):
        file = self.backups / f"{task}-{uuid.uuid4()}.sql"
        cmd = f"sudo -n -u postgres -- pg_dump -w -Fp --no-owner -d {sql.ident(db)}"
        with os.fdopen(os.open(file, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600), "wb") as stream:
            result = self.remote(task, plan.target, cmd, cmd, receiver=receive_dump(stream))
            stream.flush()
            os.fsync(stream.fileno())
        with file.open("rb") as stream:
            checksum = hashlib.file_digest(stream, "sha256").hexdigest()
            stream.seek(max(0,file.stat().st_size-1024))
            if result.exit_code or result.stdout != checksum or b"PostgreSQL database dump complete" not in stream.read():
                raise OpsError("Не подтверждена полная резервная копия.")
        directory = os.open(self.backups, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return f"{file} sha256={checksum}"

    def execute(self, task, version, plan):
        def check(db):
            row = task_row(db, task)
            if row["state"] != State.EXECUTING or row["version"] != version or not plan.change or not plan.data_change:
                raise Conflict("Нет согласованной операции данных")
            stored = current_plan(db, row, approved=True)
            if stored["body"] != plan.serialize() or db.execute(
                    "SELECT 1 FROM operations WHERE task=? AND version=?", (task,version)).fetchone():
                raise Conflict("Повтор или подмена операции")
            check_replay(db, task, plan)
            if time.time() >= stored["expires_at"]:
                raise Stale("Срок плана истёк.")

        with connection(self.path) as db:
            check(db)
        c = json.loads(plan.change)
        if not c.get("verification"):
            raise Stale("План без контрольного снимка Verify требует повторного согласования.")
        query = sql.transaction(c)
        if self.query(task,plan.target,c["database"],"SELECT "+sql.matches(c,False)) != "t":
            raise Stale("Данные или схема изменились.")
        ref = self.backup(task,plan,c["database"])
        if not ref:
            raise OpsError("Нет проверенной копии.")

        def claim():
            with connection(self.path, write=True) as db:
                check(db)
                db.execute("INSERT INTO operations(task,version,state,backup_ref) VALUES (?,?,'started',?)",
                           (task, version, ref))
                record(db,task,"system","result","Резервная копия — "+ref,version=version)

        status = self.query(task,plan.target,c["database"],query,claim=claim,
                            audit=query)
        if status == "STALE":
            return False
        if status != "APPLIED":
            raise OpsError("Исход транзакции неизвестен.")
        return True

    def reconcile(self, task, plan):
        """Единый снимок READ ONLY. Даже исходный снимок не доказывает ROLLBACK."""
        c = json.loads(plan.change)
        query = (f"SELECT CASE WHEN {sql.matches(c, True)} THEN 'expected' "
                 f"WHEN {sql.matches(c, False)} THEN 'original' ELSE 'different' END")
        try:
            result = self.query(task, plan.target, c["database"], query)
        except (Stale, OpsError, OSError, EOFError, paramiko.SSHException, SSHError):
            return "unavailable"
        return result if result in ("expected", "original", "different") else "unavailable"

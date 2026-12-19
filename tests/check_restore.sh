#!/bin/bash
# Только для отдельного стенда lab без параллельной записи в loyalty.
# docker compose exec -T -u postgres target bash -s < tests/check_restore.sh
# По умолчанию берётся последний дамп cron. Для проверки свежей доверенной
# копии агента передайте абсолютный путь к .sql внутри target после bash -s --.
set -euo pipefail
export LC_ALL=C PGHOST=/var/run/postgresql PGUSER=postgres
unset PGSERVICE PGOPTIONS
umask 077
[[ $(id -un) == postgres && $# -le 1 ]] || exit 2
if (( $# )); then
    dump=$1
else
    files=(/var/backups/postgresql/loyalty-*.dump)
    dump=${files[-1]}
fi
[[ "$dump" == /* && -f "$dump" && -r "$dump" && ! -L "$dump" ]] || {
    echo 'Не найден доступный дамп' >&2
    exit 2
}
scratch="restore_check_$(tr -d '-' </proc/sys/kernel/random/uuid)"
sql() {
    psql -X -w -v ON_ERROR_STOP=1 -Atq -d "$@"
}
snapshot() {
    local db=$1 table
    # В новых версиях pg_dump одноразовый ключ restrict отличается при каждом запуске.
    pg_dump -w --schema-only --no-owner --no-acl -d "$db" |
        sed -E '/^\\(un)?restrict /d' | sha256sum
    for table in users orders bonus_transactions; do
        printf '%s ' "$table"
        sql "$db" -c "SELECT count(*) FROM public.$table"
        sql "$db" -c "SET timezone='UTC'; COPY (SELECT * FROM public.$table ORDER BY id) TO STDOUT" | sha256sum
        sql "$db" -c "SELECT last_value,is_called FROM public.${table}_id_seq"
    done
}
before=$(snapshot loyalty)
createdb -w --template=template0 "$scratch"
# Очистка регистрируется только после успешного CREATE DATABASE.
trap 'dropdb -w "$scratch"' EXIT
case "$dump" in
    *.dump) pg_restore -w --exit-on-error --single-transaction --no-owner -d "$scratch" "$dump" ;;
    *.sql) sql "$scratch" --single-transaction -f "$dump" ;;
    *) echo 'Ожидался файл .dump или .sql' >&2; exit 2 ;;
esac
restored=$(snapshot "$scratch")
after=$(snapshot loyalty)
[[ "$before" == "$after" ]] || { echo 'Исходная база изменилась во время проверки' >&2; exit 1; }
diff -u <(echo "$before") <(echo "$restored")
sql "$scratch" <<'SQL'
DO $$
BEGIN
    IF EXISTS (SELECT user_id FROM orders EXCEPT SELECT id FROM users)
       OR EXISTS (SELECT user_id FROM bonus_transactions EXCEPT SELECT id FROM users)
       OR EXISTS (SELECT 1 FROM users u LEFT JOIN
                 (SELECT user_id, sum(amount) total FROM bonus_transactions GROUP BY user_id) b
                 ON b.user_id=u.id WHERE u.bonus_balance<>coalesce(b.total,0) OR u.bonus_balance<0)
    THEN RAISE EXCEPTION 'Нарушена целостность данных'; END IF;
END $$;
SQL
echo "$restored"
echo 'OK: схема, данные, последовательности, связи и балансы совпадают'

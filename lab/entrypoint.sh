#!/bin/bash
set -euo pipefail
identity=/var/lib/lab-identity
install -d -m 0700 "$identity"
install -d -m 0755 /run/sshd
install -d -o postgres -g postgres -m 2775 /run/postgresql
install -d -o postgres -g postgres -m 0700 "$PGDATA" /var/backups/postgresql

if [[ ! -e $identity/ssh_host_ed25519_key ]]; then
    ssh-keygen -q -t ed25519 -N '' -f "$identity/ssh_host_ed25519_key"
fi
ssh-keygen -l -f /etc/lab-public/authorized_keys >/dev/null
if [[ ! -e $identity/tls.key ]]; then
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$identity/tls.key"
fi
if [[ ! -e $identity/tls.crt ]] || ! openssl x509 -checkend 86400 -noout -in "$identity/tls.crt"; then
    openssl req -x509 -new -key "$identity/tls.key" -days 365 \
        -subj '/CN=target' -addext 'subjectAltName=DNS:target,DNS:localhost,IP:127.0.0.1' \
        -out "$identity/tls.crt.new"
    mv "$identity/tls.crt.new" "$identity/tls.crt"
fi
chmod 0600 "$identity/tls.key"
if [[ ! -e $PGDATA/PG_VERSION ]]; then
    # initdb сам откажется работать с непустым каталогом.
    runuser -u postgres -- /usr/lib/postgresql/16/bin/initdb -D "$PGDATA" \
        --locale=C.UTF-8 --auth-local=peer --auth-host=scram-sha-256
fi
/usr/sbin/sshd -t
nginx -t
# Временный процесс PostgreSQL доступен только локально до старта Supervisor.
as_postgres() {
    runuser -u postgres -- "/usr/lib/postgresql/16/bin/$@"
}
as_postgres pg_ctl -D "$PGDATA" -o "-c listen_addresses= -c hba_file=/etc/loyalty/pg_hba.conf" -w start
stop_init_db() {
    as_postgres pg_ctl -D "$PGDATA" -m fast -w stop
}
trap stop_init_db EXIT
as_postgres psql -X -v ON_ERROR_STOP=1 -d postgres -f /opt/loyalty-db/init.sql
stop_init_db
trap - EXIT

exec /usr/bin/supervisord -n -c /etc/supervisor/supervisord.conf

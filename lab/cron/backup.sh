#!/bin/bash
set -euo pipefail
umask 077
export PATH=/usr/lib/postgresql/16/bin:/usr/bin:/bin
cd /var/backups/postgresql
exec 9>.backup.lock
flock -n 9 || exit 1
tmp=$(mktemp .dump.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
pg_dump -Fc -d postgres -f "$tmp"
pg_restore --file=/dev/null "$tmp"
name="postgres-$(date -u +%Y%m%dT%H%M%S%N).dump"
mv -- "$tmp" "$name"
# Лексикографический порядок совпадает с временем создания в UTC.
export LC_ALL=C
copies=(postgres-*.dump)
if (( ${#copies[@]} > 7 )); then
    rm -- "${copies[@]:0:${#copies[@]}-7}"
fi
echo "OK $name"

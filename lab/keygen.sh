#!/bin/bash
set -euo pipefail
umask 077
key=/client/id_ed25519
if [[ ! -e $key ]]; then
    ssh-keygen -q -t ed25519 -N '' -C lab-ops -f "$key"
fi
ssh-keygen -y -f "$key" > /public/authorized_keys.new
chmod 0644 /public/authorized_keys.new
mv /public/authorized_keys.new /public/authorized_keys
# UID будущего непривилегированного клиента в лаборатории.
chown 1000:1000 "$key"
chmod 0600 "$key"

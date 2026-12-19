FROM ubuntu:24.04

# Кластер и постоянные ключи создаются только при запуске.
RUN set -eux; \
    mkdir -p /etc/postgresql-common; \
    echo 'create_main_cluster = false' > /etc/postgresql-common/createcluster.conf; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server openssh-client sudo supervisor nginx postgresql-16 \
      python3 python3-venv cron openssl ca-certificates curl procps; \
    rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* /etc/ssl/private/ssl-cert-snakeoil.key /etc/ssl/certs/ssl-cert-snakeoil.pem; \
    useradd --create-home --shell /bin/bash ops; \
    echo 'ops ALL=(ALL:ALL) NOPASSWD: ALL' > /etc/sudoers.d/ops; \
    chmod 0440 /etc/sudoers.d/ops; visudo -c; \
    python3 -m venv /opt/venv

ENV PATH="/opt/venv/bin:/usr/lib/postgresql/16/bin:${PATH}" \
    PGDATA=/var/lib/postgresql/data
RUN echo "daemon off;" >> /etc/nginx/nginx.conf
RUN useradd --system --no-create-home --shell /usr/sbin/nologin loyalty_app
COPY lab/app/requirements.txt /opt/loyalty/requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check -r /opt/loyalty/requirements.txt
COPY lab/config/nginx.conf /etc/nginx/sites-available/default
COPY lab/config/sshd_config /etc/ssh/sshd_config
COPY lab/config/supervisord.conf /etc/supervisor/supervisord.conf
COPY --chmod=0644 lab/cron/lab-backup /etc/cron.d/lab-backup
COPY --chmod=0755 lab/entrypoint.sh lab/keygen.sh lab/cron/backup.sh /usr/local/bin/
COPY --chmod=0644 lab/config/pg_hba.conf /etc/loyalty/pg_hba.conf
COPY --chmod=0644 lab/database/*.sql /opt/loyalty-db/
COPY --chmod=0644 lab/app/main.py lab/app/index.html /opt/loyalty/
RUN chmod 0755 /etc/loyalty /opt/loyalty-db /opt/loyalty
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

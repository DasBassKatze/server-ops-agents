FROM server-ops-agents-lab:local
RUN apt-get -o Acquire::Retries=1 update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nodejs node-pg
RUN useradd --system --no-create-home --shell /usr/sbin/nologin rewards_app && \
    sed -i 's/program:loyalty/program:rewards_web/;s|^command=/opt/venv/.*|command=/usr/bin/node /srv/rewards/server.js --listen=127.0.0.1:9321|;s|directory=/opt/loyalty|directory=/srv/rewards|;s/user=loyalty_app/user=rewards_app/' /etc/supervisor/supervisord.conf && \
    sed -i 's/-d loyalty/-d club/' /usr/local/bin/backup.sh
COPY --chmod=0644 server.js /srv/rewards/server.js
COPY --chmod=0644 site.conf /etc/nginx/sites-available/default
COPY --chmod=0644 init.sql /opt/loyalty-db/init.sql
RUN chmod 0755 /srv/rewards

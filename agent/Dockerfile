FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/opt/agent
WORKDIR /opt/agent
RUN groupadd -g 1000 agent && useradd --no-create-home --uid 1000 --gid agent agent \
    && install -d -m 0700 -o agent -g agent /var/lib/agent /var/log/agent /var/backups/agent

COPY agent/requirements.txt /opt/agent/requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt

FROM base AS tests
RUN pip install --no-cache-dir --disable-pip-version-check pytest==8.4.2
COPY agent/ agent/
COPY tests/ tests/
RUN chmod -R a+rX agent tests
USER 1000:1000
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]

FROM base AS runtime
COPY agent/ agent/
RUN chmod -R a+rX agent && chmod 0755 agent/cli.py && for name in ask status approve reject reply; do \
        ln -s /opt/agent/agent/cli.py "/usr/local/bin/$name"; \
    done
USER 1000:1000
CMD ["python", "-m", "agent.main"]

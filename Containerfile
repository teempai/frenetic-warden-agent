# Frenetic Warden Shield — Public Lightweight Agent Image
# Contains ONLY the auditable read-only outbound agents and app telemetry SDK.
# Zero server/backend code, zero Secrets access, runs non-root (uid 1000).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN useradd --create-home --uid 1000 --shell /usr/sbin/nologin warden

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir .

USER 1000:1000
CMD ["warden-posture-agent"]

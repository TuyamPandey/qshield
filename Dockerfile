FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/qshield
COPY pyproject.toml README.md ./
COPY schemas ./schemas
COPY src ./src

RUN pip install --no-cache-dir . \
    && rm -rf /opt/qshield

COPY entrypoint.sh /usr/local/bin/qshield-entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/qshield-entrypoint.sh \
    && chmod +x /usr/local/bin/qshield-entrypoint.sh

WORKDIR /github/workspace
ENTRYPOINT ["/usr/local/bin/qshield-entrypoint.sh"]

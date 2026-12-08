FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd -g 10001 -r qrapp \
    && useradd -u 10001 -g qrapp -r -d /nonexistent -s /usr/sbin/nologin qrapp \
    && mkdir -p /data \
    && chown 10001:10001 /data \
    && chmod 700 /data

COPY --chown=root:root app.py config.py db.py qr_gen.py security.py ./
COPY --chown=root:root templates ./templates
COPY --chown=root:root static ./static
RUN chmod -R a-w /app

USER 10001:10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)" || exit 1

CMD ["python", "app.py"]

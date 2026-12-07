FROM python:3.15-slim-trixie AS builder

COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /bin/uv

ENV UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --locked --no-dev --no-install-project --no-cache

COPY README.md ./
COPY src ./src
RUN uv sync --locked --no-dev --no-cache


FROM python:3.15-slim-trixie

# gunicorn reads WEB_CONCURRENCY as its number of worker processes; override it with docker run -e.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH" \
    WEB_CONCURRENCY=2

WORKDIR /app

COPY --from=builder /app /app

RUN useradd --system --create-home appuser \
    && mkdir instance \
    && chown appuser instance
USER appuser

# 5000 is the API; the rest are honeypot ports used when the image runs minisoc-honeypot.
EXPOSE 5000 2121 2222 2323 2525 8081
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=2)" || exit 1
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--threads", "4", "--preload", "--access-logfile", "-", "minisoc:create_app()"]

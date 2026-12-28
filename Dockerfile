FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    KOTAG_MODEL=gogamza/kotag-guard-0.8b \
    KOTAG_REVISION=v1.0.1 \
    KOTAG_DEVICE=auto \
    KOTAG_HOST=0.0.0.0 \
    KOTAG_PORT=8090 \
    KOTAG_UPSTREAM=mock \
    KOTAG_MODE=pseudonymize \
    KOTAG_CONTEXT_MODE=assistant \
    KOTAG_SECRET_POLICY=block

WORKDIR /app

COPY pyproject.toml LICENSE README.md ./
COPY src ./src

RUN pip install --no-cache-dir ".[ml]"

EXPOSE 8090

CMD ["kotag-guard", "serve"]

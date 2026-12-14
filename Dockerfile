FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

WORKDIR /app

COPY pyproject.toml README.md ./
COPY cloudcastle_sentinel ./cloudcastle_sentinel

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir ".[gcp]"

RUN useradd --create-home --shell /bin/bash sentinel
USER sentinel

EXPOSE 8080

# Launch via Google ADK API server (`adk api_server`) for Cloud Run deployment.
CMD ["sh", "-c", "adk api_server --host 0.0.0.0 --port ${PORT} cloudcastle_sentinel"]

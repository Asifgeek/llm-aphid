# ShopBot lab image. Deliberately vulnerable app: run only via docker compose (bound to 127.0.0.1).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ANONYMIZED_TELEMETRY=False

WORKDIR /srv

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Don't run as root, even in a lab.
RUN useradd --create-home --uid 10001 shopbot
USER shopbot

# Download Chroma's embedding model at build time (into the shopbot user's cache),
# so the running lab never needs internet access.
RUN python -c "from chromadb.utils.embedding_functions import DefaultEmbeddingFunction as E; E()(['warm up'])"

COPY --chown=shopbot data ./data
COPY --chown=shopbot app ./app

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

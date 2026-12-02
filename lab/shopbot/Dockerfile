# ShopBot lab image. Deliberately vulnerable app: run only via docker compose (bound to 127.0.0.1).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# Don't run as root, even in a lab.
RUN useradd --create-home --uid 10001 shopbot
USER shopbot

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

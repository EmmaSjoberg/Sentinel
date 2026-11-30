FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SENTINEL_HOST=0.0.0.0 \
    SENTINEL_PORT=8000 \
    SENTINEL_DB_PATH=/app/runtime/sentinel.db

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY dashboard.py .
COPY security_analyzer/ security_analyzer/
COPY web/ web/
COPY data/sample_logins.csv data/sample_logins.csv

RUN useradd --create-home sentinel \
    && mkdir -p /app/runtime \
    && chown -R sentinel:sentinel /app/runtime

USER sentinel

EXPOSE 8000

CMD ["python", "dashboard.py"]

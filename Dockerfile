FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GUARD_DB_PATH=/app/data/events.db

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY policies ./policies
COPY scripts ./scripts
COPY data/*.jsonl ./data/

# Train the optional ML model at build time so the "hybrid" policy works out of the box
RUN python -m scripts.train_classifier

# Run as a non-root user
RUN useradd --create-home --uid 10001 guard && chown -R guard:guard /app
USER guard

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

# Minimal KMS image - shares base with app
FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 app
USER app
WORKDIR /app

COPY --chown=app:app kms/ ./kms/
COPY --chown=app:app server/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

ENV PYTHONPATH=/app

CMD ["python", "-m", "kms.daemon"]
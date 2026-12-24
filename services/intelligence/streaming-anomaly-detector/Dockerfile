FROM python:3.11-slim

LABEL maintainer="sentinelcloud-advanced"
LABEL service="streaming-anomaly-detector"

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY services/intelligence/streaming-anomaly-detector/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY services/intelligence/streaming-anomaly-detector/app.py .
COPY shared/ ./shared/

RUN mkdir -p /data/models

EXPOSE 8080

ENV PORT=8080
ENV PYTHONUNBUFFERED=1

CMD ["python", "app.py"]

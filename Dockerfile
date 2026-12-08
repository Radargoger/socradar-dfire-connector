FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CONNECTOR_STATE_FILE=/data/socradar_dfire_state.json

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --system --uid 10001 --home-dir /app connector \
    && mkdir -p /data && chown connector /data
COPY socradar_dfire_connector.py .

USER connector
VOLUME ["/data"]
ENTRYPOINT ["python", "/app/socradar_dfire_connector.py"]

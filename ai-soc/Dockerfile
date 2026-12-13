FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    AISOC_CONFIG_DIR=/app/config

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/aisoc /app/aisoc
COPY config /app/config

RUN useradd -r -u 10001 aisoc && chown -R aisoc /app
USER aisoc

EXPOSE 8080 5514/udp
CMD ["uvicorn", "aisoc.api.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers"]

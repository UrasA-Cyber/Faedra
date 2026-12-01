# Faedra API / CLI image. Runs as a non-root user and binds to loopback by default.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --create-home --uid 10001 faedra
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN mkdir -p data/api_scans data/assets data/db data/logs data/reports && chown -R faedra:faedra /app
USER faedra

EXPOSE 8765
# To expose the API outside the container you MUST set FAEDRA_API_TOKEN:
#   docker run -e FAEDRA_API_TOKEN=... -p 127.0.0.1:8765:8765 faedra api --host 0.0.0.0
ENTRYPOINT ["python", "faedra.py"]
CMD ["api", "--host", "127.0.0.1"]

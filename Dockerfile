FROM python:3.11-slim AS builder

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

FROM python:3.11-slim

RUN apt-get update && apt-get install -y curl && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --shell /bin/bash qauser
WORKDIR /app

COPY --from=builder /root/.local /home/qauser/.local
COPY app.py .
COPY modern_dashboard.html .
RUN chown -R qauser:qauser /app

USER qauser
ENV PATH=/home/qauser/.local/bin:$PATH

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:80/health || exit 1

CMD ["gunicorn", "--bind", "0.0.0.0:80", "--workers", "1", "--threads", "4", "--timeout", "60", "--keep-alive", "2", "app:app"]

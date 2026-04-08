# Author: Jay Patel
# Dockerfile — Python deception monitor image (stdlib only, no pip)
FROM python:3.12-slim

LABEL maintainer="Jay Patel"
LABEL description="AD Honeypot Deception Technology — Monitor & Alerter"

WORKDIR /app

# Copy deception modules and sample data
COPY deception/   ./deception/
COPY sample_data/ ./sample_data/

# Create log directory
RUN mkdir -p /app/logs

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

EXPOSE 8888

CMD ["python", "deception/canary_listener.py"]

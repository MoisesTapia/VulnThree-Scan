# ============================================================
# vulnthree CLI - Multi-stage Dockerfile
# ============================================================

# Stage 1: Install dependencies
FROM python:3.11-slim AS builder

RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc python3-dev && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build

COPY requirements.txt .

RUN python -m venv /build/venv && \
    /build/venv/bin/pip install --no-cache-dir --upgrade pip && \
    /build/venv/bin/pip install --no-cache-dir -r requirements.txt

# Stage 2: Runtime image
FROM python:3.11-slim AS runtime

# Install graphviz for the -d flag (PNG diagram generation)
RUN apt-get update && \
    apt-get install -y --no-install-recommends graphviz && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -r vulnuser && \
    useradd -r -g vulnuser -d /app -s /sbin/nologin vulnuser

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/venv/bin:$PATH"

WORKDIR /app

# Copy virtualenv from builder
COPY --from=builder /build/venv /app/venv

# Copy application code
COPY --chown=vulnuser:vulnuser core/ ./core/
COPY --chown=vulnuser:vulnuser cli/ ./cli/

RUN mkdir -p /app/reports && chown vulnuser:vulnuser /app/reports

USER vulnuser

ENTRYPOINT ["python", "cli/main.py"]
CMD ["--help"]

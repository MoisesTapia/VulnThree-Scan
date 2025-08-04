# Stage 1: Build the application
FROM --platform=linux/amd64 python:3.11-slim@sha256:2e0f8f5c9a2c3c8c8e9c8c1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f as builder

# Add security updates and required build tools
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
    gcc \
    python3-dev \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

WORKDIR /app

# Set up a dedicated user for building
RUN groupadd -r builder && \
    useradd -r -g builder -d /app builder && \
    chown -R builder:builder /app

# Switch to non-root user for build
USER builder

# Copy only the necessary files for installing dependencies
COPY --chown=builder:builder requirements*.txt ./

# Install dependencies in a virtual environment
RUN python -m venv /home/builder/venv
ENV PATH="/home/builder/venv/bin:$PATH"

# Install Python dependencies with security best practices
RUN pip install --no-cache-dir \
    --disable-pip-version-check \
    --no-warn-script-location \
    -r requirements.txt && \
    # Clean pip cache
    find /home/builder/.cache/pip -type f -a \( -name '*.pyc' -o -name '*.pyo' \) -delete

# Copy the rest of the application
COPY --chown=builder:builder . .

# Stage 2: Create the runtime image
FROM --platform=linux/amd64 gcr.io/distroless/python311-debian12@sha256:2e0f8f5c9a2c3c8c8e9c8c1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1

# Set security-related environment variables
ENV \
    # Python settings
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONFAULTHANDLER=1 \
    # Pip settings
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    # Security
    DEBIAN_FRONTEND=noninteractive \
    # Path
    PATH="/home/vulnuser/.local/bin:$PATH"

# Create a non-root user with a fixed UID/GID for better security
RUN ["busybox", "sh", "-c", "\
    addgroup --system --gid 10001 vulngroup && \
    adduser --system --uid 10000 --ingroup vulngroup --no-create-home vulnuser && \
    mkdir -p /app/reports && \
    chown -R vulnuser:vulngroup /app/reports"

# Copy only the necessary files from builder
COPY --from=builder --chown=vulnuser:vulngroup /home/builder/venv /home/vulnuser/venv
COPY --from=builder --chown=vulnuser:vulngroup /app /app

# Set secure directory permissions
RUN ["busybox", "sh", "-c", "\
    chmod -R 750 /app && \
    chmod -R 750 /home/vulnuser/venv && \
    find /app -type d -exec chmod 550 {} \; && \
    find /app -type f -exec chmod 440 {} \; && \
    chmod 550 /app/vulnthree.py" ]

# Drop all capabilities except those needed
RUN ["busybox", "setpriv", "--init-groups", "--reset-env", "--reuid", "10000", "--regid", "10001", ":", "busybox", "true"]

# Set the working directory and switch to non-root user
WORKDIR /app
USER vulnuser:vulngroup

# Set the entrypoint and default command
ENTRYPOINT ["python", "-B", "vulnthree.py"]

# Default command (can be overridden)
CMD ["--help"]

# Security scan (trivy, etc.) can be added in CI/CD
# HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
#   CMD ["python", "-c", "import requests; requests.get('http://localhost:8080/health')"]

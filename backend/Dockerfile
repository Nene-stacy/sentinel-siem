
# Build the agent binaries that the server hands out to machines it monitors.
# Alpine is enough: the agent imports only the standard library and is built
# with CGO off, so the output is static and carries no system dependencies.
FROM golang:1.24-alpine AS agent-build

# install.sh downloads the binary matching the target machine's architecture,
# so dropping one here means the agent cannot install on that kind of machine.
ARG AGENT_ARCHES="amd64 arm64"

WORKDIR /src
COPY agent/ ./
RUN for arch in ${AGENT_ARCHES}; do \
         CGO_ENABLED=0 GOOS=linux GOARCH=$arch \
         go build -trimpath -ldflags="-s -w" -o /dist/seer-agent-linux-$arch . ; \
       done

FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Nmap, so SEER's network scans use it for service and version
# identification. It is optional — SEER falls back to reading banners when
# it is absent — but bundling it makes the deeper identification the
# default. (OWASP ZAP is reached over its API, not bundled: point
# SEER_ZAP_URL at a running ZAP to add active scanning through it.)
RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap \
    && rm -rf /var/lib/apt/lists/*

# Install the pinned dependencies.
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt

# The SSH client, for credentialed host scanning (reading a host's installed
# packages over SSH). Installed in its own step AFTER the Python packages so a
# change here never invalidates the cached pip layer above — a rebuild adds
# only this small layer instead of re-downloading every Python dependency.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client sshpass \
    && rm -rf /var/lib/apt/lists/*

# Copy only application files and database migrations.
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./alembic.ini
COPY create_admin.py ./create_admin.py

# The agent installer and the programs it downloads from this server.
COPY agent/install.sh ./agent/install.sh
# Windows machines have no SEER agent -- it is a Linux program -- so they
# send their software inventory with this instead.
COPY agent/windows-inventory.ps1 ./agent/windows-inventory.ps1
COPY --from=agent-build /dist ./agent/dist

# Run the application as a non-root user.
RUN addgroup --system seer \
    && adduser --system --ingroup seer seer

USER seer

EXPOSE 8000

# Keep one worker because scheduled detection is currently in-process.
# One worker by default. SEER_API_WORKERS raises it, and the rate limiter
# reads the same setting so its counter is shared when it has to be.
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers ${SEER_API_WORKERS:-1}"]

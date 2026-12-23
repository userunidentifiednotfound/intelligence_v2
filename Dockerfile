# syntax=docker/dockerfile:1

# ---------- Frontend build ----------
FROM node:20-alpine AS frontend
WORKDIR /build/frontend
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---------- Runtime ----------
FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/backend \
    DWI_ENVIRONMENT=production \
    DWI_EVIDENCE_DIR=/app/data/evidence

WORKDIR /app/backend
RUN groupadd --system dwi && useradd --system --gid dwi --home /app --shell /usr/sbin/nologin dwi

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

COPY backend/app /app/backend/app
COPY backend/docker-entrypoint.sh /app/backend/docker-entrypoint.sh
COPY --from=frontend /build/frontend/dist /app/frontend/dist

RUN chmod +x /app/backend/docker-entrypoint.sh \
    && mkdir -p /app/data/evidence \
    && chown -R dwi:dwi /app

USER dwi
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD python -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)"

ENTRYPOINT ["./docker-entrypoint.sh"]

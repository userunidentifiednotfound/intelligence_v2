#!/bin/sh
set -eu

# Give the non-superuser runtime role a password for TCP connections when the
# deployment supplies one. The owner URL is used only for this setup step and
# for the idempotent bootstrap (schema, RLS policies, grants, seed records).
if [ -n "${DWI_APP_DB_PASSWORD:-}" ] && [ -n "${DWI_DATABASE_URL:-}" ]; then
python - <<'PY'
import asyncio
import os

import asyncpg

url = os.environ["DWI_DATABASE_URL"]
if url.startswith("postgresql+asyncpg://"):
    url = "postgresql://" + url[len("postgresql+asyncpg://"):]
password = os.environ["DWI_APP_DB_PASSWORD"].replace("'", "''")


async def main() -> None:
    conn = await asyncpg.connect(url)
    try:
        exists = await conn.fetchval("SELECT 1 FROM pg_roles WHERE rolname = 'dwi_app'")
        if exists:
            await conn.execute(
                f"ALTER ROLE dwi_app WITH LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
            )
        else:
            await conn.execute(
                f"CREATE ROLE dwi_app LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
            )
    finally:
        await conn.close()


asyncio.run(main())
PY
fi

python -m app.bootstrap

exec uvicorn app.main:app \
  --host 0.0.0.0 \
  --port "${DWI_API_PORT:-8000}" \
  --proxy-headers \
  --forwarded-allow-ips="${DWI_FORWARDED_ALLOW_IPS:-*}"

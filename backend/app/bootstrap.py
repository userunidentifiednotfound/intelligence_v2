from __future__ import annotations

import asyncio
import os
import sys
from datetime import datetime, timezone

from sqlalchemy import select, text

from .config import get_settings
from .db import owner_session
from .models import (
    ApiIntegration,
    Base,
    BreachProviderStatus,
    BreachSource,
    Organization,
    ProviderStatus,
    Role,
    TenantMembership,
    User,
    UserRole,
)
from .security import hash_password
from .services.providers import PROVIDERS

ROLES = [
    ("SUPER_ADMIN", "Super Admin", "Global platform access, tenant and user administration, provider configuration and audit logs."),
    ("COMPANY_ADMIN", "Company Admin", "Own company profile, investigations, assets, intelligence, employees, alerts and integration settings."),
    ("DWI_EMPLOYEE", "DWI Employee", "Authorized intelligence operations, investigation support, threat and breach intelligence, evidence management."),
    ("COMPANY_EMPLOYEE", "Company Employee", "View authorized company intelligence, assigned investigations, alerts, reports and permitted AI functions."),
]

ORGS = [
    ("dwi-operations", "DWI Operations"),
    ("client-workspace", "Client Workspace"),
]

INITIAL_ACCOUNTS = [
    ("superadmin", "Super Admin", "SUPER_ADMIN", "dwi-operations", "superadmin@dwi.local"),
    ("dwi.employee", "DWI Employee", "DWI_EMPLOYEE", "dwi-operations", "dwi.employee@dwi.local"),
    ("companyadmin", "Company Admin", "COMPANY_ADMIN", "client-workspace", "companyadmin@client.local"),
    ("company.employee", "Company Employee", "COMPANY_EMPLOYEE", "client-workspace", "company.employee@client.local"),
]


async def ensure_local_database() -> None:
    """Start the embedded PostgreSQL server and create role/database for local development."""
    s = get_settings()
    if s.database_url or s.app_database_url:
        return
    try:
        from pgserver import get_server
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("pgserver is required for the local embedded database.") from exc
    os.makedirs(os.path.dirname(s.pg_data_dir), exist_ok=True)
    server = get_server(s.pg_data_dir, cleanup_mode=None)
    import asyncpg

    host = os.path.abspath(s.pg_data_dir)
    conn = await asyncpg.connect(user="postgres", database="postgres", host=host)
    try:
        role = await conn.fetchval("SELECT 1 FROM pg_roles WHERE rolname='dwi_app'")
        if not role:
            await conn.execute("CREATE ROLE dwi_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS")
        db = await conn.fetchval("SELECT 1 FROM pg_database WHERE datname=$1", s.database_name)
        if not db:
            await conn.execute(f'CREATE DATABASE "{s.database_name}" OWNER postgres')
    finally:
        await conn.close()
    # keep `server` referenced until here; with cleanup_mode=None the server persists
    if server.get_pid() is None:  # pragma: no cover
        raise RuntimeError("Embedded PostgreSQL did not start.")


async def create_schema() -> None:
    from .db import get_owner_engine

    engine = get_owner_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await _apply_rls_and_grants(conn)


async def _apply_rls_and_grants(conn) -> None:
    # Runtime role used by the application. On managed databases the owner may need CREATEROLE.
    await conn.exec_driver_sql(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dwi_app') THEN
                CREATE ROLE dwi_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
            END IF;
        END $$;
        """
    )
    tables = (await conn.exec_driver_sql(
        "SELECT table_name FROM information_schema.columns WHERE table_schema='public' AND column_name='tenant_id'"
    )).scalars().all()
    # Memberships are read before a tenant context exists; they are filtered by user_id in queries.
    await conn.exec_driver_sql('ALTER TABLE "tenant_memberships" DISABLE ROW LEVEL SECURITY')
    tables = [t for t in tables if t != "tenant_memberships"]
    for table in tables:
        qt = '"' + table.replace('"', '""') + '"'
        await conn.exec_driver_sql(f"ALTER TABLE {qt} ENABLE ROW LEVEL SECURITY")
        await conn.exec_driver_sql(f"ALTER TABLE {qt} FORCE ROW LEVEL SECURITY")
        await conn.exec_driver_sql(f"DROP POLICY IF EXISTS tenant_isolation ON {qt}")
        await conn.exec_driver_sql(
            f"""
            CREATE POLICY tenant_isolation ON {qt}
            USING (
                current_setting('app.privileged', true) = 'on'
                OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
            )
            WITH CHECK (
                current_setting('app.privileged', true) = 'on'
                OR tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
            )
            """
        )
    await conn.exec_driver_sql("GRANT USAGE ON SCHEMA public TO dwi_app")
    await conn.exec_driver_sql("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO dwi_app")
    await conn.exec_driver_sql("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO dwi_app")
    await conn.exec_driver_sql("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO dwi_app")
    await conn.exec_driver_sql("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO dwi_app")


async def seed_data() -> None:
    s = get_settings()
    async with owner_session() as session:
        roles: dict[str, Role] = {}
        for code, name, description in ROLES:
            role = (await session.execute(select(Role).where(Role.code == code))).scalar_one_or_none()
            if role is None:
                role = Role(code=code, name=name, description=description)
                session.add(role)
                await session.flush()
            roles[code] = role

        orgs: dict[str, Organization] = {}
        for slug, name in ORGS:
            org = (await session.execute(select(Organization).where(Organization.slug == slug))).scalar_one_or_none()
            if org is None:
                org = Organization(slug=slug, name=name)
                session.add(org)
                await session.flush()
            orgs[slug] = org

        for username, display_name, role_code, org_slug, email in INITIAL_ACCOUNTS:
            user = (await session.execute(select(User).where(User.username == username))).scalar_one_or_none()
            if user is None:
                user = User(
                    username=username,
                    display_name=display_name,
                    email=email,
                    password_hash=hash_password(s.initial_password),
                    is_active=True,
                    must_change_password=True,
                )
                session.add(user)
                await session.flush()
            role = roles[role_code]
            link = (
                await session.execute(select(UserRole).where(UserRole.user_id == user.id, UserRole.role_id == role.id))
            ).scalar_one_or_none()
            if link is None:
                session.add(UserRole(user_id=user.id, role_id=role.id))
            org = orgs[org_slug]
            membership = (
                await session.execute(
                    select(TenantMembership).where(
                        TenantMembership.user_id == user.id, TenantMembership.tenant_id == org.id
                    )
                )
            ).scalar_one_or_none()
            if membership is None:
                session.add(TenantMembership(user_id=user.id, tenant_id=org.id, is_primary=True))

        for defn in PROVIDERS:
            integration = await session.get(ApiIntegration, defn.provider)
            if integration is None:
                config: dict = {}
                if defn.provider == "gemini":
                    config["model"] = s.gemini_model
                if defn.provider in ("misp", "opencti"):
                    config["verify_tls"] = True
                if defn.provider == "searxng" and s.searxng_url:
                    config["base_url"] = s.searxng_url.strip().rstrip("/")
                integration = ApiIntegration(
                    provider=defn.provider,
                    category=defn.category,
                    display_name=defn.display_name,
                    is_enabled=True,
                    config=config,
                )
                session.add(integration)
            elif defn.provider == "searxng" and s.searxng_url and not (integration.config or {}).get("base_url"):
                integration.config = {**(integration.config or {}), "base_url": s.searxng_url.strip().rstrip("/")}
            status = await session.get(ProviderStatus, defn.provider)
            if status is None:
                initial = "not_configured" if defn.mode in ("api_key", "endpoint") else "untested"
                session.add(ProviderStatus(provider=defn.provider, status=initial))
            if defn.category == "breach_intelligence":
                existing_breach = (await session.execute(select(BreachSource).where(BreachSource.provider == defn.provider))).scalar_one_or_none()
                if existing_breach is None:
                    session.add(
                        BreachSource(
                            provider=defn.provider,
                            name=defn.display_name,
                            description=defn.description,
                            is_enabled=True,
                            status="not_configured",
                        )
                    )
                if await session.get(BreachProviderStatus, defn.provider) is None:
                    session.add(BreachProviderStatus(provider=defn.provider, status="not_configured"))
        await session.flush()


async def bootstrap() -> None:
    await ensure_local_database()
    await create_schema()
    await seed_data()


if __name__ == "__main__":
    asyncio.run(bootstrap())
    print("DWI database bootstrap complete.")

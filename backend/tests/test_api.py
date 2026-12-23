"""API, RBAC, tenant isolation and PostgreSQL RLS tests.

Uses temporary organizations/users created in the configured PostgreSQL database and removes
them afterwards. Requires `python -m app.bootstrap` to have been run once. No external network
services are called.
"""
from __future__ import annotations

import uuid

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from app.db import app_session, owner_session
from app.main import app
from app.models import (
    ApiIntegration,
    AuditLog,
    Company,
    LoginAuditLog,
    Organization,
    ProviderStatus,
    Role,
    TenantMembership,
    User,
    UserRole,
    UserSession,
)
from app.routers.auth import login_limiter
from app.security import hash_password, hash_token

TEST_PW = "Temp!Passw0rd#2026"
UA = "dwi-tests"
pytestmark = pytest.mark.asyncio(loop_scope="session")
SEEDED = {
    "superadmin": "SUPER_ADMIN",
    "companyadmin": "COMPANY_ADMIN",
    "dwi.employee": "DWI_EMPLOYEE",
    "company.employee": "COMPANY_EMPLOYEE",
}


@pytest.fixture(autouse=True)
def _reset_limiter():
    login_limiter._events.clear()
    yield
    login_limiter._events.clear()


@pytest_asyncio.fixture(scope="module")
async def fixture_data():
    suffix = uuid.uuid4().hex[:8]
    state: dict = {"suffix": suffix, "users": {}, "orgs": {}, "user_ids": [], "org_ids": []}
    async with owner_session() as s:
        ops = Organization(name=f"ZZ Test Ops {suffix}", slug=f"zz-test-ops-{suffix}")
        client_org = Organization(name=f"ZZ Test Client {suffix}", slug=f"zz-test-client-{suffix}")
        s.add_all([ops, client_org])
        await s.flush()
        state["orgs"] = {"ops": ops.id, "client": client_org.id}
        state["org_ids"] = [ops.id, client_org.id]
        roles = {r.code: r.id for r in (await s.execute(select(Role))).scalars().all()}
        specs = [
            ("zz.test.super", "SUPER_ADMIN", ops.id),
            ("zz.test.cadmin", "COMPANY_ADMIN", client_org.id),
            ("zz.test.cemp", "COMPANY_EMPLOYEE", client_org.id),
            ("zz.test.dwi", "DWI_EMPLOYEE", ops.id),
            ("zz.test.first", "COMPANY_EMPLOYEE", ops.id),
        ]
        for username, role_code, org_id in specs:
            u = User(
                username=username, display_name=f"ZZ {username.split('.')[-1].title()}", email=None,
                password_hash=hash_password(TEST_PW), is_active=True,
                must_change_password=(username == "zz.test.first"),
            )
            s.add(u)
            await s.flush()
            s.add(UserRole(user_id=u.id, role_id=roles[role_code]))
            s.add(TenantMembership(user_id=u.id, tenant_id=org_id, is_primary=True))
            state["users"][username] = u.id
            state["user_ids"].append(u.id)
        company = Company(tenant_id=ops.id, name="ZZ Test Company", primary_domain=f"zz-{suffix}.example.org")
        s.add(company)
        await s.flush()
        state["company_id"] = company.id
    try:
        yield state
    finally:
        async with owner_session() as s:
            uids, oids = state["user_ids"], state["org_ids"]
            cid = state["company_id"]
            await s.execute(delete(AuditLog).where((AuditLog.user_id.in_(uids)) | (AuditLog.tenant_id.in_(oids))))
            await s.execute(delete(LoginAuditLog).where((LoginAuditLog.user_agent == UA) | (LoginAuditLog.username.like("zz.test.%"))))
            await s.execute(delete(UserSession).where(UserSession.user_id.in_(uids)))
            await s.execute(delete(Company).where(Company.id == cid))
            await s.execute(delete(TenantMembership).where(TenantMembership.user_id.in_(uids)))
            await s.execute(delete(UserRole).where(UserRole.user_id.in_(uids)))
            await s.execute(delete(Organization).where(Organization.id.in_(oids)))
            await s.execute(delete(User).where(User.id.in_(uids)))


@pytest_asyncio.fixture
async def api():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver", headers={"User-Agent": UA}) as c:
        yield c


async def login(api: AsyncClient, username: str, password: str | None = None, expect: int = 200):
    api.cookies.clear()
    r = await api.post("/api/auth/login", json={"username": username, "password": password or (TEST_PW if username.startswith("zz.test.") else "Dwi@2026")})
    assert r.status_code == expect, r.text
    return r


async def logout(api: AsyncClient):
    r = await api.post("/api/auth/logout")
    api.cookies.clear()
    return r


# ------------------------------------------------------------------ identity
async def test_exactly_four_roles_and_initial_accounts_exist():
    async with owner_session() as s:
        role_codes = set((await s.execute(select(Role.code))).scalars().all())
        assert role_codes == {"SUPER_ADMIN", "COMPANY_ADMIN", "DWI_EMPLOYEE", "COMPANY_EMPLOYEE"}
        for username, role_code in SEEDED.items():
            user = (await s.execute(select(User).where(User.username == username))).scalar_one_or_none()
            assert user is not None, f"missing seeded account {username}"
            assert user.password_hash.startswith("$argon2") and user.password_hash != "Dwi@2026"
            roles = set((await s.execute(select(Role.code).join(UserRole, UserRole.role_id == Role.id).where(UserRole.user_id == user.id))).scalars().all())
            assert roles == {role_code}


async def test_seeded_accounts_can_authenticate_and_never_leak_password(api):
    async with owner_session() as s:
        before_flags = {u: (await s.execute(select(User).where(User.username == u))).scalar_one().must_change_password for u in SEEDED}
    for username, role_code in SEEDED.items():
        r = await login(api, username)
        assert "Dwi@2026" not in r.text and "password_hash" not in r.text
        body = r.json()["user"]
        assert body["username"] == username and body["role"] == role_code and body["roles"] == [role_code]
        assert body["must_change_password"] is before_flags[username]
        assert "set-cookie" in r.headers and "httponly" in r.headers["set-cookie"].lower()
        me = await api.get("/api/auth/me")
        assert me.status_code == 200 and me.json()["user"]["username"] == username
        assert (await logout(api)).status_code == 200
        assert (await api.get("/api/auth/me")).status_code == 401


async def test_unauthenticated_bad_origin_and_security_headers(api):
    assert (await api.get("/api/companies")).status_code == 401
    r = await api.post("/api/auth/login", json={"username": "superadmin", "password": "Dwi@2026"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and "Cross-origin" in r.json()["detail"]
    health = await api.get("/api/health")
    assert health.status_code == 200
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert health.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert "no-store" in health.headers["cache-control"]
    wrong = await login(api, "zz.test.super", "Wrong!Passw0rd#2026", expect=401)
    assert "Invalid username or password" in wrong.text


async def test_first_login_forces_password_change_then_allows_access(api, fixture_data):
    first = "zz.test.first"
    r = await login(api, first)
    assert r.json()["user"]["must_change_password"] is True
    blocked = await api.get("/api/companies")
    assert blocked.status_code == 403 and blocked.headers.get("x-password-change-required") == "1"
    assert (await api.post("/api/investigations", json={"domain": "example.com"})).status_code == 403
    weak = await api.post("/api/auth/change-password", json={"current_password": TEST_PW, "new_password": "weak"})
    assert weak.status_code in (400, 422)
    new_pw = "Changed!Passw0rd#2026"
    changed = await api.post("/api/auth/change-password", json={"current_password": TEST_PW, "new_password": new_pw})
    assert changed.status_code == 200, changed.text
    await logout(api)
    r2 = await login(api, first, new_pw)
    assert r2.json()["user"]["must_change_password"] is False
    assert (await api.get("/api/companies")).status_code == 200
    await logout(api)
    # Restore the fixture password and first-login flag for any later use.
    async with owner_session() as s:
        user = await s.get(User, fixture_data["users"][first])
        user.password_hash = hash_password(TEST_PW)
        user.must_change_password = True


# ------------------------------------------------------------------ tenant isolation / RBAC
async def test_company_admin_is_isolated_to_own_tenant(api, fixture_data):
    cid = str(fixture_data["company_id"])
    await login(api, "zz.test.cadmin")
    listing = await api.get("/api/companies")
    assert listing.status_code == 200
    assert cid not in listing.text
    assert (await api.get(f"/api/companies/{cid}")).status_code == 404
    for tab in ("overview", "domains", "dns", "vulnerabilities", "risk", "asset-graph", "breach", "darkweb", "reports"):
        assert (await api.get(f"/api/companies/{cid}/{tab}")).status_code == 404, tab
    # Admin surfaces reserved for Super Admin.
    assert (await api.get("/api/admin/organizations")).status_code == 403
    assert (await api.get("/api/admin/audit-logs")).status_code == 403
    assert (await api.get("/api/admin/login-audit")).status_code == 403
    assert (await api.put("/api/providers/gemini", json={"is_enabled": False})).status_code == 403
    assert (await api.post("/api/providers/gemini/test")).status_code == 403
    # Own-tenant user management works and cannot target another tenant.
    users = await api.get("/api/admin/users")
    assert users.status_code == 200
    assert all(m["tenant_id"] == str(fixture_data["orgs"]["client"]) for u in users.json()["users"] for m in u["memberships"])
    assert "superadmin" not in [u["username"] for u in users.json()["users"]]
    providers = await api.get("/api/providers")
    assert providers.status_code == 200 and providers.json()["can_manage"] is False
    await logout(api)


async def test_super_admin_cross_tenant_access_and_admin_surfaces(api, fixture_data):
    cid = str(fixture_data["company_id"])
    await login(api, "zz.test.super")
    company = await api.get(f"/api/companies/{cid}")
    assert company.status_code == 200 and company.json()["name"] == "ZZ Test Company"
    assert cid in (await api.get("/api/companies")).text
    assert (await api.get(f"/api/companies/{cid}/overview")).status_code == 200
    assert (await api.get("/api/admin/organizations")).status_code == 200
    logs = await api.get("/api/admin/audit-logs?limit=20")
    assert logs.status_code == 200 and "logs" in logs.json()
    assert (await api.get("/api/admin/login-audit?limit=20")).status_code == 200
    summary = await api.get("/api/admin/summary")
    assert summary.status_code == 200 and summary.json()["users"] >= 9
    await logout(api)


async def test_company_employee_cannot_create_or_administer(api):
    await login(api, "zz.test.cemp")
    assert (await api.get("/api/companies")).status_code == 200
    assert (await api.get("/api/admin/users")).status_code == 403
    assert (await api.get("/api/admin/organizations")).status_code == 403
    assert (await api.put("/api/providers/gemini", json={"is_enabled": False})).status_code == 403
    r = await api.post("/api/investigations", json={"domain": "example.org", "scope_mode": "passive", "authorization_confirmed": True})
    assert r.status_code == 403
    await logout(api)


async def test_investigation_requires_authorization_confirmation_and_valid_domain(api):
    await login(api, "zz.test.cadmin")
    no_auth = await api.post("/api/investigations", json={"domain": "example.org", "scope_mode": "active", "authorization_confirmed": False})
    assert no_auth.status_code in (400, 422), no_auth.text
    bad_domain = await api.post("/api/investigations", json={"domain": "http://127.0.0.1/", "scope_mode": "passive", "authorization_confirmed": True})
    assert bad_domain.status_code in (400, 422), bad_domain.text
    active_no_auth = await api.post("/api/investigations", json={"domain": "example.org", "scope_mode": "active", "authorization_confirmed": False, "authorization_statement": ""})
    assert active_no_auth.status_code in (400, 422)
    await logout(api)


async def test_database_rls_hides_other_tenant_rows(fixture_data):
    cid = fixture_data["company_id"]
    async with app_session(fixture_data["orgs"]["client"], privileged=False) as s:
        assert await s.get(Company, cid) is None
        visible = (await s.execute(select(Company.id))).scalars().all()
        assert cid not in visible
    async with app_session(fixture_data["orgs"]["ops"], privileged=False) as s:
        assert await s.get(Company, cid) is not None
    async with app_session(None, privileged=True) as s:
        assert await s.get(Company, cid) is not None


# ------------------------------------------------------------------ providers, AI, dark web honest states
async def test_provider_secrets_are_encrypted_and_never_returned(api, fixture_data):
    secret = "AIzaTEST-SECRET-DO-NOT-LEAK-0001"
    async with owner_session() as s:
        integ = await s.get(ApiIntegration, "gemini")
        ps = await s.get(ProviderStatus, "gemini")
        integ_snap = {"credentials_encrypted": integ.credentials_encrypted, "config": dict(integ.config or {}), "is_enabled": integ.is_enabled, "updated_by": integ.updated_by}
        ps_fields = ("status", "last_tested_at", "last_success_at", "last_error", "last_test_latency_ms", "rate_limit_remaining", "rate_limit_reset_at", "details")
        ps_snap = {f: getattr(ps, f) for f in ps_fields}
    await login(api, "zz.test.super")
    try:
        saved = await api.put("/api/providers/gemini", json={"credentials": {"api_key": secret}, "config": {"model": "gemini-2.0-flash"}, "test": False})
        assert saved.status_code == 200, saved.text
        assert secret not in saved.text
        listing = await api.get("/api/providers")
        assert listing.status_code == 200 and secret not in listing.text and len(listing.json()["providers"]) >= 20
        assert "credentials" not in {k for p in listing.json()["providers"] for k in p.keys()}
        async with owner_session() as s:
            integ = await s.get(ApiIntegration, "gemini")
            assert integ.credentials_encrypted and secret not in integ.credentials_encrypted
        unknown = await api.put("/api/providers/gemini", json={"credentials": {"not_a_field": "x"}})
        assert unknown.status_code == 422
        bad_provider = await api.put("/api/providers/does-not-exist", json={"is_enabled": True})
        assert bad_provider.status_code == 404
    finally:
        async with owner_session() as s:
            integ = await s.get(ApiIntegration, "gemini")
            for key, value in integ_snap.items():
                setattr(integ, key, value)
            ps = await s.get(ProviderStatus, "gemini")
            for key, value in ps_snap.items():
                setattr(ps, key, value)
        await logout(api)


async def test_ai_unconfigured_state_is_honest(api, fixture_data):
    await login(api, "zz.test.super")
    status = await api.get("/api/ai/status")
    assert status.status_code == 200
    data = status.json()
    assert status.headers.get("cache-control") == "no-store"
    if not data.get("configured"):
        assert data["can_chat"] is False
        chat = await api.post("/api/ai/chat", json={"message": "Investigate this domain."})
        assert chat.status_code == 503 and "not configured" in chat.text.lower()
    else:
        pytest.skip("Gemini API key is configured in this environment")
    await logout(api)


async def test_darkweb_ingestion_requires_signature_or_reports_unconfigured(api, fixture_data):
    r = await api.post("/api/ingest/darkweb", content=b'{"content":"synthetic"}', headers={"Content-Type": "application/json"})
    assert r.status_code in (401, 503), r.text
    if r.status_code == 503:
        assert "No Dark Web intelligence collector is configured" in r.json()["detail"]
    hb = await api.post("/api/ingest/darkweb/heartbeat")
    assert hb.status_code in (401, 503)
    await login(api, "zz.test.super")
    dw = await api.get(f"/api/companies/{fixture_data['company_id']}/darkweb")
    assert dw.status_code == 200
    body = dw.json()
    assert "connected" in body and "message" in body
    if not body["connected"]:
        assert body["message"] == "No Dark Web intelligence collector connected."
    await logout(api)


async def test_audit_trail_contains_login_events_and_no_passwords(api):
    await login(api, "zz.test.super")
    r = await api.get("/api/admin/login-audit?limit=50")
    assert r.status_code == 200
    assert "Dwi@2026" not in r.text and TEST_PW not in r.text
    logs = r.json()["logs"]
    assert any(l["username"] == "zz.test.super" and l["success"] is True for l in logs)
    await logout(api)

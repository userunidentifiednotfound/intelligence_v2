from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, or_, select, update

from ..deps import AuthContext, Db, CurrentAuth
from ..models import (
    AuditLog,
    Company,
    Investigation,
    LoginAuditLog,
    Organization,
    ProviderStatus,
    Role,
    TenantMembership,
    User,
    UserRole,
    UserSession,
)
from ..security import generate_token, hash_password, hash_token, validate_password_strength
from ..services.rate_limit import SlidingWindowLimiter
from .serializers import row, rows

router = APIRouter(prefix="/api/admin", tags=["admin"])

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,39}$")
reset_limiter = SlidingWindowLimiter(limit=30, window_seconds=300)


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=40)
    display_name: str = Field(min_length=1, max_length=160)
    email: str | None = Field(default=None, max_length=200)
    role_code: str
    organization_id: str | None = None
    temporary_password: str | None = Field(default=None, max_length=128)


class UserUpdate(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=160)
    email: str | None = Field(default=None, max_length=200)
    is_active: bool | None = None
    role_code: str | None = None


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    slug: str = Field(min_length=2, max_length=80, pattern=r"^[a-z0-9][a-z0-9-]{1,79}$")


def _require_superadmin(auth: CurrentAuth) -> None:
    if "SUPER_ADMIN" not in auth.roles:
        raise HTTPException(status_code=403, detail="Only a Super Admin can do this.")


def _require_user_admin(auth: CurrentAuth) -> None:
    if not ("SUPER_ADMIN" in auth.roles or "COMPANY_ADMIN" in auth.roles):
        raise HTTPException(status_code=403, detail="You do not have permission to manage users.")


async def _user_summaries(session, auth: CurrentAuth, limit: int = 300):
    memberships = (await session.execute(select(TenantMembership, Organization).join(Organization, Organization.id == TenantMembership.tenant_id))).all()
    tenant_filter = None if "SUPER_ADMIN" in auth.roles else auth.tenant_id
    allowed_user_ids: set[uuid.UUID] | None = None
    if tenant_filter is not None:
        allowed_user_ids = {m.user_id for m, o in memberships if m.tenant_id == tenant_filter}
    users = (await session.execute(select(User).order_by(User.created_at.asc()).limit(limit))).scalars().all()
    if allowed_user_ids is not None:
        users = [u for u in users if u.id in allowed_user_ids]
    user_ids = [u.id for u in users]
    role_rows = (await session.execute(select(UserRole, Role).join(Role, Role.id == UserRole.role_id).where(UserRole.user_id.in_(user_ids)))).all() if user_ids else []
    roles_by_user: dict[uuid.UUID, list[str]] = {}
    for ur, role in role_rows:
        roles_by_user.setdefault(ur.user_id, []).append(role.code)
    mem_by_user: dict[uuid.UUID, list[dict[str, Any]]] = {}
    for m, o in memberships:
        mem_by_user.setdefault(m.user_id, []).append({"tenant_id": str(m.tenant_id), "name": o.name, "slug": o.slug, "is_primary": m.is_primary})
    out = []
    for u in users:
        out.append({
            "id": str(u.id), "username": u.username, "display_name": u.display_name, "email": u.email,
            "is_active": u.is_active, "must_change_password": u.must_change_password, "mfa_enabled": u.mfa_enabled,
            "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
            "created_at": u.created_at.isoformat() if u.created_at else None,
            "roles": roles_by_user.get(u.id, []), "role": (roles_by_user.get(u.id) or ["UNKNOWN"])[0],
            "memberships": mem_by_user.get(u.id, []),
        })
    return out


async def _target_roles(session, user_id: uuid.UUID) -> list[str]:
    return list((await session.execute(select(Role.code).join(UserRole, UserRole.role_id == Role.id).where(UserRole.user_id == user_id))).scalars().all())


async def _target_tenants(session, user_id: uuid.UUID) -> set[uuid.UUID]:
    return set((await session.execute(select(TenantMembership.tenant_id).where(TenantMembership.user_id == user_id))).scalars().all())


@router.get("/users")
async def list_users(session: Db, auth: CurrentAuth):
    _require_user_admin(auth)
    return {"users": await _user_summaries(session, auth)}


@router.post("/users", status_code=201)
async def create_user(body: UserCreate, session: Db, auth: CurrentAuth):
    _require_user_admin(auth)
    username = body.username.strip().lower()
    if not USERNAME_RE.match(username):
        raise HTTPException(status_code=422, detail="Username must be 3-40 characters using lowercase letters, digits, dots, underscores or hyphens.")
    if await session.scalar(select(func.count()).select_from(User).where(User.username == username)):
        raise HTTPException(status_code=409, detail="That username already exists.")
    role = (await session.execute(select(Role).where(Role.code == body.role_code))).scalar_one_or_none()
    if role is None:
        raise HTTPException(status_code=422, detail="Role must be one of SUPER_ADMIN, COMPANY_ADMIN, DWI_EMPLOYEE, COMPANY_EMPLOYEE.")
    if "SUPER_ADMIN" in auth.roles:
        if body.organization_id:
            try:
                org_id = uuid.UUID(body.organization_id)
            except ValueError:
                raise HTTPException(status_code=422, detail="Invalid organization id.")
            org = await session.get(Organization, org_id)
        else:
            org = await session.get(Organization, auth.tenant_id)
    else:
        if body.role_code != "COMPANY_EMPLOYEE":
            raise HTTPException(status_code=403, detail="Company Admins can only create Company Employee accounts in their own workspace.")
        org = await session.get(Organization, auth.tenant_id)
    if org is None:
        raise HTTPException(status_code=404, detail="Organization not found.")
    if "SUPER_ADMIN" in auth.roles and body.organization_id:
        # A Super Admin can create an account in any organization.
        pass
    password = body.temporary_password
    generated = password is None
    if generated:
        import secrets

        password = f"Dwi!{secrets.token_urlsafe(9)}aA1"
    errors = validate_password_strength(password, username)
    if errors:
        raise HTTPException(status_code=422, detail={"message": "Password does not meet the policy.", "errors": errors})
    email = (body.email or "").strip() or None
    if email and ("@" not in email or len(email) > 200):
        raise HTTPException(status_code=422, detail="Email address is not valid.")
    user = User(
        username=username, display_name=body.display_name.strip(), email=email,
        password_hash=hash_password(password), is_active=True, must_change_password=True,
    )
    session.add(user)
    await session.flush()
    session.add(UserRole(user_id=user.id, role_id=role.id))
    session.add(TenantMembership(user_id=user.id, tenant_id=org.id, is_primary=True))
    session.add(AuditLog(tenant_id=org.id, user_id=auth.id, action="admin.user_created", resource_type="user", resource_id=str(user.id), details={"username": username, "role": role.code, "organization": org.slug, "password_generated": generated}))
    await session.flush()
    return {
        "user": {"id": str(user.id), "username": user.username, "display_name": user.display_name, "email": user.email, "role": role.code, "tenant": {"id": str(org.id), "name": org.name, "slug": org.slug}, "must_change_password": True, "is_active": True},
        "temporary_password": password,
        "note": "This temporary password is shown once. The user must change it at first login. Share it through a secure channel.",
    }


@router.patch("/users/{user_id}")
async def update_user(user_id: uuid.UUID, body: UserUpdate, session: Db, auth: CurrentAuth):
    _require_user_admin(auth)
    target = await session.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    target_roles = await _target_roles(session, target.id)
    is_super = "SUPER_ADMIN" in auth.roles
    if not is_super:
        tenants = await _target_tenants(session, target.id)
        if auth.tenant_id not in tenants or set(target_roles) - {"COMPANY_EMPLOYEE"}:
            raise HTTPException(status_code=403, detail="Company Admins can only manage Company Employee accounts in their own workspace.")
    changes: dict[str, Any] = {}
    if body.display_name is not None:
        target.display_name = body.display_name.strip()
        changes["display_name"] = target.display_name
    if body.email is not None:
        email = body.email.strip() or None
        if email and ("@" not in email or len(email) > 200):
            raise HTTPException(status_code=422, detail="Email address is not valid.")
        target.email = email
        changes["email"] = email
    if body.is_active is not None and body.is_active != target.is_active:
        if target.id == auth.id and not body.is_active:
            raise HTTPException(status_code=409, detail="You cannot deactivate your own account.")
        if not body.is_active and "SUPER_ADMIN" in target_roles:
            active_supers = int((await session.execute(select(func.count()).select_from(UserRole).join(Role, Role.id == UserRole.role_id).join(User, User.id == UserRole.user_id).where(Role.code == "SUPER_ADMIN", User.is_active.is_(True), User.id != target.id))).scalar() or 0)
            if active_supers == 0:
                raise HTTPException(status_code=409, detail="Cannot deactivate the last active Super Admin.")
        target.is_active = body.is_active
        changes["is_active"] = body.is_active
        if not body.is_active:
            await session.execute(update(UserSession).where(UserSession.user_id == target.id, UserSession.revoked_at.is_(None)).values(revoked_at=datetime.now(timezone.utc)))
    if body.role_code is not None and body.role_code not in target_roles:
        if not is_super:
            raise HTTPException(status_code=403, detail="Only a Super Admin can change roles.")
        role = (await session.execute(select(Role).where(Role.code == body.role_code))).scalar_one_or_none()
        if role is None:
            raise HTTPException(status_code=422, detail="Role must be one of SUPER_ADMIN, COMPANY_ADMIN, DWI_EMPLOYEE, COMPANY_EMPLOYEE.")
        if "SUPER_ADMIN" in target_roles and body.role_code != "SUPER_ADMIN":
            other_supers = int((await session.execute(select(func.count()).select_from(UserRole).join(Role, Role.id == UserRole.role_id).join(User, User.id == UserRole.user_id).where(Role.code == "SUPER_ADMIN", User.is_active.is_(True), User.id != target.id))).scalar() or 0)
            if other_supers == 0:
                raise HTTPException(status_code=409, detail="Cannot remove the last active Super Admin role.")
        await session.execute(delete(UserRole).where(UserRole.user_id == target.id))
        session.add(UserRole(user_id=target.id, role_id=role.id))
        changes["roles"] = {"from": target_roles, "to": [role.code]}
    session.add(AuditLog(tenant_id=None if is_super else auth.tenant_id, user_id=auth.id, action="admin.user_updated", resource_type="user", resource_id=str(target.id), details=changes))
    await session.flush()
    return {"ok": True, "changes": changes}


@router.post("/users/{user_id}/reset-password")
async def admin_reset_password(user_id: uuid.UUID, session: Db, auth: CurrentAuth):
    _require_user_admin(auth)
    allowed, _ = reset_limiter.allow(f"reset:{auth.id}")
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many reset tokens requested. Try again shortly.")
    target = await session.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    target_roles = await _target_roles(session, target.id)
    if "SUPER_ADMIN" not in auth.roles:
        tenants = await _target_tenants(session, target.id)
        if auth.tenant_id not in tenants or set(target_roles) - {"COMPANY_EMPLOYEE"}:
            raise HTTPException(status_code=403, detail="Company Admins can only reset Company Employee accounts in their own workspace.")
    from ..models import PasswordResetToken

    token = generate_token(24)
    now = datetime.now(timezone.utc)
    session.add(PasswordResetToken(user_id=target.id, token_hash=hash_token(token), expires_at=now + timedelta(hours=1), created_by=auth.id))
    session.add(AuditLog(tenant_id=None if "SUPER_ADMIN" in auth.roles else auth.tenant_id, user_id=auth.id, action="admin.password_reset_token_created", resource_type="user", resource_id=str(target.id)))
    await session.flush()
    return {
        "username": target.username, "token": token, "expires_at": (now + timedelta(hours=1)).isoformat(), "reset_path": "/reset-password",
        "note": "This one-time token is shown once and expires in 1 hour. The user enters it at /reset-password to choose a new password. Existing sessions are revoked when the reset completes.",
    }


@router.get("/organizations")
async def list_organizations(session: Db, auth: CurrentAuth):
    _require_superadmin(auth)
    orgs = (await session.execute(select(Organization).order_by(Organization.name))).scalars().all()
    out = []
    for o in orgs:
        users = int((await session.execute(select(func.count()).select_from(TenantMembership).where(TenantMembership.tenant_id == o.id))).scalar() or 0)
        companies = int((await session.execute(select(func.count()).select_from(Company).where(Company.tenant_id == o.id))).scalar() or 0)
        out.append({"id": str(o.id), "name": o.name, "slug": o.slug, "created_at": o.created_at.isoformat() if o.created_at else None, "users": users, "companies": companies})
    return {"organizations": out}


@router.post("/organizations", status_code=201)
async def create_organization(body: OrganizationCreate, session: Db, auth: CurrentAuth):
    _require_superadmin(auth)
    if await session.scalar(select(func.count()).select_from(Organization).where(Organization.slug == body.slug)):
        raise HTTPException(status_code=409, detail="An organization with that slug already exists.")
    org = Organization(name=body.name.strip(), slug=body.slug)
    session.add(org)
    await session.flush()
    session.add(AuditLog(tenant_id=org.id, user_id=auth.id, action="admin.organization_created", resource_type="organization", resource_id=str(org.id), details={"slug": org.slug}))
    return {"id": str(org.id), "name": org.name, "slug": org.slug}


@router.get("/audit-logs")
async def audit_logs(session: Db, auth: CurrentAuth, limit: int = Query(default=150, ge=1, le=500), action: str | None = Query(default=None, max_length=100), resource_type: str | None = Query(default=None, max_length=80)):
    _require_superadmin(auth)
    stmt = select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action}%"))
    if resource_type:
        stmt = stmt.where(AuditLog.resource_type == resource_type)
    logs = (await session.execute(stmt)).scalars().all()
    user_ids = {l.user_id for l in logs if l.user_id}
    users = {u.id: u.username for u in (await session.execute(select(User).where(User.id.in_(user_ids)))).scalars().all()} if user_ids else {}
    org_ids = {l.tenant_id for l in logs if l.tenant_id}
    orgs = {o.id: o.name for o in (await session.execute(select(Organization).where(Organization.id.in_(org_ids)))).scalars().all()} if org_ids else {}
    return {"logs": [{**row(l), "username": users.get(l.user_id), "tenant_name": orgs.get(l.tenant_id)} for l in logs]}


@router.get("/login-audit")
async def login_audit(session: Db, auth: CurrentAuth, limit: int = Query(default=100, ge=1, le=500)):
    _require_superadmin(auth)
    logs = (await session.execute(select(LoginAuditLog).order_by(LoginAuditLog.created_at.desc()).limit(limit))).scalars().all()
    return {"logs": rows(logs)}


@router.get("/summary")
async def admin_summary(session: Db, auth: CurrentAuth):
    _require_superadmin(auth)
    return {
        "users": int((await session.execute(select(func.count()).select_from(User))).scalar() or 0),
        "active_users": int((await session.execute(select(func.count()).select_from(User).where(User.is_active.is_(True)))).scalar() or 0),
        "organizations": int((await session.execute(select(func.count()).select_from(Organization))).scalar() or 0),
        "companies": int((await session.execute(select(func.count()).select_from(Company))).scalar() or 0),
        "investigations": int((await session.execute(select(func.count()).select_from(Investigation))).scalar() or 0),
        "providers_connected": int((await session.execute(select(func.count()).select_from(ProviderStatus).where(ProviderStatus.status == "connected"))).scalar() or 0),
        "providers_total": int((await session.execute(select(func.count()).select_from(ProviderStatus))).scalar() or 0),
        "successful_logins": int((await session.execute(select(func.count()).select_from(LoginAuditLog).where(LoginAuditLog.success.is_(True)))).scalar() or 0),
        "failed_logins": int((await session.execute(select(func.count()).select_from(LoginAuditLog).where(LoginAuditLog.success.is_(False)))).scalar() or 0),
    }

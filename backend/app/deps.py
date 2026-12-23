from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Annotated, AsyncIterator, Callable

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .config import get_settings
from .db import app_session
from .models import Organization, Role, TenantMembership, User, UserRole, UserSession
from .security import hash_token

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "SUPER_ADMIN": {"*"},
    "COMPANY_ADMIN": {
        "company.view", "company.edit", "investigation.create", "investigation.view", "investigation.manage",
        "brand.manage", "brand.verify", "report.generate", "report.view", "breach.view", "breach.sync",
        "intelligence.view", "intelligence.enrich", "darkweb.view", "codeleak.view", "codeleak.scan", "evidence.view",
        "notes.manage", "ai.use", "company.employees.view",
    },
    "DWI_EMPLOYEE": {
        "company.view", "company.edit", "company.create", "investigation.create", "investigation.view",
        "investigation.manage", "brand.manage", "brand.verify", "report.generate", "report.view",
        "breach.view", "breach.sync", "intelligence.view", "intelligence.enrich", "darkweb.view",
        "codeleak.view", "codeleak.scan", "evidence.view", "notes.manage", "ai.use",
    },
    "COMPANY_EMPLOYEE": {
        "company.view", "investigation.view", "report.view", "breach.view", "intelligence.view",
        "darkweb.view", "codeleak.view", "evidence.view", "ai.use",
    },
}

CROSS_TENANT_ROLES = {"SUPER_ADMIN", "DWI_EMPLOYEE"}


def permissions_for(roles: list[str]) -> list[str]:
    perms: set[str] = set()
    for role in roles:
        perms |= ROLE_PERMISSIONS.get(role, set())
    return sorted(perms)


@dataclass
class AuthContext:
    id: uuid.UUID
    username: str
    display_name: str
    email: str | None
    roles: list[str]
    permissions: list[str]
    tenant_id: uuid.UUID
    tenant_name: str
    tenant_slug: str
    memberships: list[dict] = field(default_factory=list)
    cross_tenant: bool = False
    must_change_password: bool = False
    mfa_enabled: bool = False
    session_id: uuid.UUID | None = None

    @property
    def primary_role(self) -> str:
        for role in ("SUPER_ADMIN", "COMPANY_ADMIN", "DWI_EMPLOYEE", "COMPANY_EMPLOYEE"):
            if role in self.roles:
                return role
        return self.roles[0] if self.roles else "COMPANY_EMPLOYEE"

    def can(self, permission: str) -> bool:
        return "*" in self.permissions or permission in self.permissions

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "username": self.username,
            "display_name": self.display_name,
            "email": self.email,
            "roles": self.roles,
            "role": self.primary_role,
            "permissions": self.permissions,
            "tenant": {"id": str(self.tenant_id), "name": self.tenant_name, "slug": self.tenant_slug},
            "tenant_id": str(self.tenant_id),
            "memberships": self.memberships,
            "cross_tenant": self.cross_tenant,
            "must_change_password": self.must_change_password,
            "mfa_enabled": self.mfa_enabled,
        }


async def load_auth_from_token(token: str | None) -> AuthContext | None:
    if not token:
        return None
    token_hash = hash_token(token)
    now = datetime.now(timezone.utc)
    async with app_session(privileged=True) as session:
        row = (
            await session.execute(
                select(UserSession, User)
                .join(User, User.id == UserSession.user_id)
                .where(UserSession.token_hash == token_hash)
            )
        ).first()
        if not row:
            return None
        user_session, user = row
        if user_session.revoked_at is not None or user_session.expires_at <= now:
            return None
        if not user.is_active:
            return None
        roles = (
            await session.execute(
                select(Role.code).join(UserRole, UserRole.role_id == Role.id).where(UserRole.user_id == user.id)
            )
        ).scalars().all()
        memberships = (
            await session.execute(
                select(TenantMembership, Organization)
                .join(Organization, Organization.id == TenantMembership.tenant_id)
                .where(TenantMembership.user_id == user.id)
                .order_by(TenantMembership.is_primary.desc(), TenantMembership.created_at.asc())
            )
        ).all()
        if not memberships:
            return None
        primary = memberships[0]
        role_list = list(roles)
        return AuthContext(
            id=user.id,
            username=user.username,
            display_name=user.display_name,
            email=user.email,
            roles=role_list,
            permissions=permissions_for(role_list),
            tenant_id=primary[0].tenant_id,
            tenant_name=primary[1].name,
            tenant_slug=primary[1].slug,
            memberships=[
                {"tenant_id": str(m.tenant_id), "name": o.name, "slug": o.slug, "is_primary": m.is_primary}
                for m, o in memberships
            ],
            cross_tenant=bool(set(role_list) & CROSS_TENANT_ROLES),
            must_change_password=user.must_change_password,
            mfa_enabled=user.mfa_enabled,
            session_id=user_session.id,
        )


def get_token_from_request(request: Request) -> str | None:
    settings = get_settings()
    token = request.cookies.get(settings.session_cookie_name)
    if token:
        return token
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return None


async def get_current_user(request: Request) -> AuthContext:
    token = get_token_from_request(request)
    auth = await load_auth_from_token(token)
    if auth is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    request.state.auth = auth
    return auth


async def get_ready_user(auth: Annotated[AuthContext, Depends(get_current_user)]) -> AuthContext:
    if auth.must_change_password:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Password change required before using the platform.",
            headers={"X-Password-Change-Required": "1"},
        )
    return auth


async def get_db(auth: Annotated[AuthContext, Depends(get_ready_user)]) -> AsyncIterator[AsyncSession]:
    async with app_session(auth.tenant_id, auth.cross_tenant) as session:
        yield session


def require_perm(permission: str) -> Callable:
    async def checker(auth: Annotated[AuthContext, Depends(get_ready_user)]) -> AuthContext:
        if not auth.can(permission):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="You do not have permission to do this.")
        return auth

    return checker


def require_roles(*roles: str) -> Callable:
    async def checker(auth: Annotated[AuthContext, Depends(get_ready_user)]) -> AuthContext:
        if not set(auth.roles) & set(roles):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="You do not have permission to do this.")
        return auth

    return checker


CurrentAuth = Annotated[AuthContext, Depends(get_ready_user)]
Db = Annotated[AsyncSession, Depends(get_db)]


def client_ip(request: Request) -> str | None:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return request.client.host[:64] if request.client else None

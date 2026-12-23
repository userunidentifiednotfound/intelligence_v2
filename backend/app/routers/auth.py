from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select, update

from ..config import get_settings
from ..db import app_session
from ..deps import AuthContext, client_ip, get_current_user
from ..models import AuditLog, LoginAuditLog, PasswordResetToken, User, UserSession
from ..security import (
    generate_token,
    hash_password,
    hash_token,
    password_needs_rehash,
    validate_password_strength,
    verify_password,
)
from ..services.rate_limit import SlidingWindowLimiter

router = APIRouter(prefix="/api/auth", tags=["auth"])
login_limiter = SlidingWindowLimiter(limit=15, window_seconds=300)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=128)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


class ResetPasswordIn(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    token: str = Field(min_length=10, max_length=300)
    new_password: str = Field(min_length=1, max_length=128)


def set_session_cookie(response: Response, token: str) -> None:
    settings = get_settings()
    max_age = settings.session_ttl_hours * 3600
    response.set_cookie(
        key=settings.session_cookie_name,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.session_same_site,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(settings.session_cookie_name, path="/", httponly=True, samesite=settings.session_same_site)


async def _audit_login(session, username: str, user_id, success: bool, reason: str, request: Request) -> None:
    session.add(
        LoginAuditLog(
            username=username[:80],
            user_id=user_id,
            success=success,
            reason=reason[:160],
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent", "")[:400],
        )
    )


@router.post("/login")
async def login(body: LoginIn, request: Request, response: Response):
    settings = get_settings()
    ip = client_ip(request) or "unknown"
    allowed, retry_after = login_limiter.allow(f"login:{ip}")
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many login attempts. Try again shortly.", headers={"Retry-After": str(retry_after)})
    username = body.username.strip().lower()
    now = datetime.now(timezone.utc)
    async with app_session(privileged=True) as session:
        user = (await session.execute(select(User).where(User.username == username))).scalar_one_or_none()
        if user is None:
            await _audit_login(session, username, None, False, "unknown_user", request)
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        if user.locked_until and user.locked_until > now:
            await _audit_login(session, username, user.id, False, "locked", request)
            raise HTTPException(status_code=423, detail="Account temporarily locked. Try again later.")
        if not user.is_active:
            await _audit_login(session, username, user.id, False, "inactive", request)
            raise HTTPException(status_code=403, detail="This account is deactivated. Contact an administrator.")
        if not verify_password(user.password_hash, body.password):
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            if user.failed_login_attempts >= 5:
                user.locked_until = now + timedelta(minutes=15)
                user.failed_login_attempts = 0
            await _audit_login(session, username, user.id, False, "bad_password", request)
            await session.flush()
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        if password_needs_rehash(user.password_hash):
            user.password_hash = hash_password(body.password)
        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login_at = now
        token = generate_token(32)
        expires_at = now + timedelta(hours=settings.session_ttl_hours)
        session.add(
            UserSession(
                user_id=user.id,
                token_hash=hash_token(token),
                expires_at=expires_at,
                ip_address=client_ip(request),
                user_agent=request.headers.get("user-agent", "")[:400],
                last_seen_at=now,
            )
        )
        await _audit_login(session, username, user.id, True, "success", request)
        await session.flush()

    set_session_cookie(response, token)
    from ..deps import load_auth_from_token

    auth = await load_auth_from_token(token)
    if auth is None:  # pragma: no cover
        raise HTTPException(status_code=500, detail="Could not create the session.")
    return {"user": auth.to_dict()}


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    auth: Annotated[AuthContext, Depends(get_current_user)],
):
    async with app_session(privileged=True) as session:
        if auth.session_id:
            await session.execute(
                update(UserSession).where(UserSession.id == auth.session_id).values(revoked_at=datetime.now(timezone.utc))
            )
        session.add(
            AuditLog(
                tenant_id=auth.tenant_id,
                user_id=auth.id,
                action="auth.logout",
                resource_type="user",
                resource_id=str(auth.id),
                ip_address=client_ip(request),
            )
        )
    clear_session_cookie(response)
    return {"ok": True}


@router.get("/me")
async def me(auth: Annotated[AuthContext, Depends(get_current_user)]):
    return {"user": auth.to_dict()}


@router.post("/change-password")
async def change_password(
    body: ChangePasswordIn,
    request: Request,
    response: Response,
    auth: Annotated[AuthContext, Depends(get_current_user)],
):
    errors = validate_password_strength(body.new_password, auth.username)
    if errors:
        raise HTTPException(status_code=422, detail={"message": "Password does not meet the policy.", "errors": errors})
    if body.current_password == body.new_password:
        raise HTTPException(status_code=422, detail="The new password must be different from the current password.")
    async with app_session(privileged=True) as session:
        user = await session.get(User, auth.id)
        if user is None or not verify_password(user.password_hash, body.current_password):
            raise HTTPException(status_code=400, detail="The current password is incorrect.")
        user.password_hash = hash_password(body.new_password)
        user.must_change_password = False
        user.password_changed_at = datetime.now(timezone.utc)
        # Revoke every other active session.
        await session.execute(
            update(UserSession)
            .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None), UserSession.id != auth.session_id)
            .values(revoked_at=datetime.now(timezone.utc))
        )
        session.add(
            AuditLog(
                tenant_id=auth.tenant_id,
                user_id=user.id,
                action="auth.password_changed",
                resource_type="user",
                resource_id=str(user.id),
                ip_address=client_ip(request),
            )
        )
    return {"ok": True}


@router.post("/reset-password")
async def reset_password(body: ResetPasswordIn, request: Request):
    username = body.username.strip().lower()
    now = datetime.now(timezone.utc)
    async with app_session(privileged=True) as session:
        user = (await session.execute(select(User).where(User.username == username))).scalar_one_or_none()
        token_row = (
            await session.execute(select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_token(body.token)))
        ).scalar_one_or_none()
        if not user or not token_row or token_row.user_id != user.id or token_row.used_at is not None or token_row.expires_at <= now:
            raise HTTPException(status_code=400, detail="The reset token is invalid or has expired.")
        errors = validate_password_strength(body.new_password, username)
        if errors:
            raise HTTPException(status_code=422, detail={"message": "Password does not meet the policy.", "errors": errors})
        user.password_hash = hash_password(body.new_password)
        user.must_change_password = False
        user.password_changed_at = now
        user.failed_login_attempts = 0
        user.locked_until = None
        token_row.used_at = now
        await session.execute(
            update(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None)).values(revoked_at=now)
        )
        await _audit_login(session, username, user.id, True, "password_reset", request)
        session.add(
            AuditLog(
                tenant_id=None,
                user_id=user.id,
                action="auth.password_reset",
                resource_type="user",
                resource_id=str(user.id),
                ip_address=client_ip(request),
            )
        )
    return {"ok": True}

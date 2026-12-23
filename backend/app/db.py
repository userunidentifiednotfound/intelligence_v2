from __future__ import annotations

import json
import uuid
from contextlib import asynccontextmanager
from typing import AsyncIterator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from .config import app_database_url, owner_database_url

_engine = None
_owner_engine = None
_session_factory: async_sessionmaker[AsyncSession] | None = None
_owner_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_engine():
    global _engine
    if _engine is None:
        _engine = create_async_engine(app_database_url(), pool_pre_ping=True, pool_size=10, max_overflow=10, json_serializer=lambda obj: json.dumps(obj, default=str))
    return _engine


def get_owner_engine():
    global _owner_engine
    if _owner_engine is None:
        _owner_engine = create_async_engine(owner_database_url(), pool_pre_ping=True, pool_size=5, max_overflow=5, json_serializer=lambda obj: json.dumps(obj, default=str))
    return _owner_engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(get_engine(), expire_on_commit=False, class_=AsyncSession)
    return _session_factory


def get_owner_session_factory() -> async_sessionmaker[AsyncSession]:
    global _owner_session_factory
    if _owner_session_factory is None:
        _owner_session_factory = async_sessionmaker(get_owner_engine(), expire_on_commit=False, class_=AsyncSession)
    return _owner_session_factory


async def set_tenant_context(session: AsyncSession, tenant_id: uuid.UUID | str | None, privileged: bool) -> None:
    """Set transaction-local RLS context. Must run inside an open transaction."""
    await session.execute(
        text("SELECT set_config('app.tenant_id', :tid, true), set_config('app.privileged', :priv, true)"),
        {"tid": str(tenant_id) if tenant_id else "", "priv": "on" if privileged else "off"},
    )


@asynccontextmanager
async def app_session(tenant_id: uuid.UUID | str | None = None, privileged: bool = False) -> AsyncIterator[AsyncSession]:
    session = get_session_factory()()
    try:
        await set_tenant_context(session, tenant_id, privileged)
        yield session
        await session.commit()
    except Exception:
        await session.rollback()
        raise
    finally:
        await session.close()


@asynccontextmanager
async def privileged_session() -> AsyncIterator[AsyncSession]:
    """Worker/system session with cross-tenant access under RLS."""
    session = get_session_factory()()
    try:
        await set_tenant_context(session, None, True)
        yield session
        await session.commit()
    except Exception:
        await session.rollback()
        raise
    finally:
        await session.close()


@asynccontextmanager
async def owner_session() -> AsyncIterator[AsyncSession]:
    session = get_owner_session_factory()()
    try:
        yield session
        await session.commit()
    except Exception:
        await session.rollback()
        raise
    finally:
        await session.close()


async def dispose_engines() -> None:
    global _engine, _owner_engine, _session_factory, _owner_session_factory
    if _engine is not None:
        await _engine.dispose()
    if _owner_engine is not None:
        await _owner_engine.dispose()
    _engine = None
    _owner_engine = None
    _session_factory = None
    _owner_session_factory = None

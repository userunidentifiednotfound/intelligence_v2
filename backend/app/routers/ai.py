from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from ..config import get_settings
from ..db import privileged_session
from ..deps import AuthContext, Db, CurrentAuth
from ..models import AiMessage, AiSession, AiToolCall, AiUsage, ApiIntegration, AuditLog, Company, Investigation, ProviderStatus
from ..services.ai_agent import AgentError, run_agent_chat
from ..services.providers import effective_credentials
from .serializers import row, rows

router = APIRouter(prefix="/api/ai", tags=["ai"])


class ChatIn(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    company_id: uuid.UUID | None = None
    investigation_id: uuid.UUID | None = None
    session_id: uuid.UUID | None = None


async def _gemini_config(session) -> dict:
    settings = get_settings()
    integration = await session.get(ApiIntegration, "gemini")
    status = await session.get(ProviderStatus, "gemini")
    creds = effective_credentials("gemini", integration)
    key = creds.get("api_key")
    model = ((integration.config or {}).get("model") if integration else None) or settings.gemini_model
    connected = bool(key) and bool(status and status.status == "connected")
    return {
        "provider": "gemini", "model": model, "configured": bool(key), "connected": connected,
        "status": status.status if status else ("not_configured" if not key else "untested"), "last_tested_at": status.last_tested_at if status else None,
        "last_error": status.last_error if status else None, "enabled": bool(integration.is_enabled) if integration else True,
        "_key": key,
    }


@router.get("/status")
async def ai_status(session: Db, auth: CurrentAuth):
    cfg = await _gemini_config(session)
    usage = (await session.execute(select(AiUsage.input_tokens, AiUsage.output_tokens, AiUsage.status).where(AiUsage.provider == "gemini"))).all()
    cfg.pop("_key", None)
    cfg.update({
        "can_chat": bool(cfg["connected"] and cfg["enabled"]) and auth.can("ai.use"),
        "usage": {"requests": len(usage), "errors": sum(1 for u in usage if u.status != "success"), "input_tokens": sum(int(u.input_tokens or 0) for u in usage), "output_tokens": sum(int(u.output_tokens or 0) for u in usage)},
        "message": "Gemini is connected and ready." if cfg["connected"] and cfg["enabled"] else ("Gemini is disabled." if cfg["configured"] and not cfg["enabled"] else ("Gemini key is saved but the connection is not verified. Run the connection test in Settings > Integrations." if cfg["configured"] else "Gemini is not configured. Add an API key in Settings > Integrations to enable the AI agent.")),
    })
    return cfg


@router.post("/chat")
async def ai_chat(body: ChatIn, session: Db, auth: CurrentAuth):
    if not auth.can("ai.use"):
        raise HTTPException(status_code=403, detail="You do not have permission to use the AI agent.")
    message = body.message.strip()
    if not message:
        raise HTTPException(status_code=422, detail="Message cannot be empty.")
    cfg = await _gemini_config(session)
    if not cfg["enabled"]:
        raise HTTPException(status_code=503, detail="Gemini is disabled. Enable it in Settings > Integrations.")
    if not cfg["configured"]:
        raise HTTPException(status_code=503, detail="Gemini is not configured. Add an API key in Settings > Integrations to enable the AI agent.")
    if not cfg["connected"]:
        raise HTTPException(status_code=503, detail="Gemini connection is not verified. Run the connection test in Settings > Integrations.")

    company_id = body.company_id
    investigation_id = body.investigation_id
    company = None
    if investigation_id:
        inv = await session.get(Investigation, investigation_id)
        if not inv:
            raise HTTPException(status_code=404, detail="Investigation not found.")
        if company_id and inv.company_id != company_id:
            raise HTTPException(status_code=422, detail="Investigation does not belong to the selected company.")
        company_id = company_id or inv.company_id
    if company_id:
        company = await session.get(Company, company_id)
        if not company:
            raise HTTPException(status_code=404, detail="Company not found.")

    ai_session = None
    if body.session_id:
        ai_session = await session.get(AiSession, body.session_id)
        if not ai_session or ai_session.user_id != auth.id:
            raise HTTPException(status_code=404, detail="AI session not found.")
        if company_id and ai_session.company_id and ai_session.company_id != company_id:
            raise HTTPException(status_code=409, detail="This AI session is bound to a different company. Start a new session to switch context.")
        if not company_id and ai_session.company_id:
            company_id = ai_session.company_id
            company = await session.get(Company, company_id)
        if company_id and ai_session.company_id is None:
            ai_session.company_id = company_id
    if ai_session is None:
        ai_session = AiSession(tenant_id=auth.tenant_id, user_id=auth.id, company_id=company_id, investigation_id=investigation_id, title=message[:120])
        session.add(ai_session)
        await session.flush()

    prev = list((await session.execute(select(AiMessage).where(AiMessage.session_id == ai_session.id).order_by(AiMessage.created_at.asc(), AiMessage.id.asc()))).scalars().all())
    history: list[dict] = []
    for m in prev[-16:]:
        if m.role in ("user", "assistant") and m.content.strip():
            history.append({"role": "user" if m.role == "user" else "model", "parts": [{"text": m.content[:6000]}]})
    # Gemini expects the first content to be from the user.
    while history and history[0]["role"] != "user":
        history.pop(0)
    user_msg = AiMessage(tenant_id=auth.tenant_id, session_id=ai_session.id, role="user", content=message, citations=[])
    session.add(user_msg)
    await session.flush()

    try:
        result = await run_agent_chat(session, auth, company_id=company_id, investigation_id=investigation_id, ai_session_id=ai_session.id, model=cfg["model"], api_key=cfg["_key"], user_message=message, history=history)
    except AgentError as exc:
        try:
            async with privileged_session() as ps:
                ps.add(AiUsage(tenant_id=auth.tenant_id, user_id=auth.id, session_id=None, provider="gemini", model=cfg["model"], input_tokens=0, output_tokens=0, latency_ms=0, status="error", error=str(exc)[:500]))
        except Exception:
            pass
        raise HTTPException(status_code=502, detail=str(exc))

    citations = [{"type": "tool", "name": tc["name"], "status": tc["status"], "summary": tc["summary"][:300]} for tc in result["tool_calls"]]
    assistant_msg = AiMessage(tenant_id=auth.tenant_id, session_id=ai_session.id, role="assistant", content=result["content"], citations=citations)
    session.add(assistant_msg)
    session.add(AiUsage(tenant_id=auth.tenant_id, user_id=auth.id, session_id=ai_session.id, provider="gemini", model=result["model"], input_tokens=result["input_tokens"], output_tokens=result["output_tokens"], latency_ms=result["latency_ms"], status="success", error=None))
    if company and (not ai_session.title or ai_session.title == message[:120]):
        ai_session.title = (f"{company.name}: {message}" if not prev else ai_session.title)[:300]
    ai_session.updated_at = datetime.now(timezone.utc)
    session.add(AuditLog(tenant_id=auth.tenant_id, user_id=auth.id, action="ai.chat", resource_type="ai_session", resource_id=str(ai_session.id), details={"company_id": str(company_id) if company_id else None, "tools": [tc["name"] for tc in result["tool_calls"]], "model": result["model"], "input_tokens": result["input_tokens"], "output_tokens": result["output_tokens"], "actions": [a.get("type") for a in result["actions"]]}))
    await session.flush()
    return {
        "session_id": str(ai_session.id), "session_title": ai_session.title,
        "message": row(assistant_msg), "tool_calls": result["tool_calls"], "actions": result["actions"],
        "usage": {"model": result["model"], "input_tokens": result["input_tokens"], "output_tokens": result["output_tokens"], "latency_ms": result["latency_ms"]},
        "context": {"company_id": str(company_id) if company_id else None, "company_name": company.name if company else None, "primary_domain": company.primary_domain if company else None, "investigation_id": str(investigation_id) if investigation_id else None},
    }


@router.get("/sessions")
async def list_sessions(session: Db, auth: CurrentAuth, company_id: uuid.UUID | None = None):
    stmt = select(AiSession).where(AiSession.user_id == auth.id)
    if company_id:
        stmt = stmt.where(AiSession.company_id == company_id)
    sessions = (await session.execute(stmt.order_by(AiSession.updated_at.desc()).limit(60))).scalars().all()
    return {"sessions": rows(sessions)}


@router.get("/sessions/{session_id}")
async def get_session(session_id: uuid.UUID, session: Db, auth: CurrentAuth):
    ai_session = await session.get(AiSession, session_id)
    if not ai_session or ai_session.user_id != auth.id:
        raise HTTPException(status_code=404, detail="AI session not found.")
    msgs = (await session.execute(select(AiMessage).where(AiMessage.session_id == session_id).order_by(AiMessage.created_at.asc(), AiMessage.id.asc()))).scalars().all()
    calls = (await session.execute(select(AiToolCall).where(AiToolCall.session_id == session_id).order_by(AiToolCall.created_at.asc()))).scalars().all()
    return {"session": row(ai_session), "messages": rows(msgs), "tool_calls": rows(calls)}


@router.delete("/sessions/{session_id}")
async def delete_session(session_id: uuid.UUID, session: Db, auth: CurrentAuth):
    ai_session = await session.get(AiSession, session_id)
    if not ai_session or ai_session.user_id != auth.id:
        raise HTTPException(status_code=404, detail="AI session not found.")
    session.add(AuditLog(tenant_id=auth.tenant_id, user_id=auth.id, action="ai.session_deleted", resource_type="ai_session", resource_id=str(session_id)))
    await session.delete(ai_session)
    await session.flush()
    return {"ok": True}

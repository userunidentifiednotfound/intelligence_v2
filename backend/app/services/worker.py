from __future__ import annotations

import asyncio
import logging
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import delete, func, select, update

from ..config import get_settings
from ..db import privileged_session
from ..models import (
    Company,
    Evidence,
    Investigation,
    InvestigationFinding,
    InvestigationJob,
    InvestigationTimeline,
)
from .collectors import COLLECTOR_MAP, TERMINAL_JOB_STATUSES, dispatch
from .collectors.base import CollectorContext, CollectorError, CollectorResult, NotConfigured

logger = logging.getLogger("dwi.worker")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class InvestigationWorker:
    def __init__(self) -> None:
        self._loop_task: asyncio.Task | None = None
        self._tasks: dict[uuid.UUID, tuple[uuid.UUID, asyncio.Task]] = {}
        self._stop = asyncio.Event()
        self._started = False
        self._lock = asyncio.Lock()

    @property
    def active_jobs(self) -> int:
        return len([t for _, t in self._tasks.values() if not t.done()])

    async def start(self) -> None:
        if self._started:
            return
        self._started = True
        self._stop.clear()
        await self._reset_stale_jobs()
        self._loop_task = asyncio.create_task(self._run_loop(), name="dwi-worker-loop")

    async def shutdown(self) -> None:
        self._started = False
        self._stop.set()
        if self._loop_task:
            self._loop_task.cancel()
            try:
                await self._loop_task
            except (asyncio.CancelledError, Exception):
                pass
            self._loop_task = None
        active = [(jid, inv, t) for jid, (inv, t) in list(self._tasks.items()) if not t.done()]
        if active:
            try:
                await asyncio.wait([t for _, _, t in active], timeout=5)
            except Exception:
                pass
        for jid, inv, t in active:
            if not t.done():
                t.cancel()
        # Requeue jobs that are still running so the next worker resumes them.
        if active:
            try:
                async with privileged_session() as session:
                    await session.execute(
                        update(InvestigationJob)
                        .where(InvestigationJob.status == "running")
                        .values(status="pending", started_at=None, completed_at=None, error="Worker stopped; job re-queued.")
                    )
            except Exception:
                pass

    async def _reset_stale_jobs(self) -> None:
        async with privileged_session() as session:
            await session.execute(
                update(InvestigationJob)
                .where(InvestigationJob.status == "running")
                .values(status="pending", started_at=None, completed_at=None, error="Worker restarted; job re-queued.")
            )

    async def _run_loop(self) -> None:
        settings = get_settings()
        while not self._stop.is_set():
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # keep the worker alive
                logger.exception("Worker tick failed: %s", exc)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=settings.worker_poll_seconds)
            except asyncio.TimeoutError:
                pass

    async def request_cancel(self, investigation_id: uuid.UUID) -> None:
        """Cancel any in-process tasks for an investigation after its cancel flag is committed."""
        for job_id, (inv_id, task) in list(self._tasks.items()):
            if inv_id == investigation_id and not task.done():
                task.cancel()

    async def tick(self) -> None:
        """Claim eligible jobs and handle cancellations. Safe to call repeatedly."""
        async with self._lock:
            settings = get_settings()
            capacity = max(0, settings.worker_concurrency - self.active_jobs)
            claimed: list[tuple[uuid.UUID, uuid.UUID, str]] = []
            cancel_tasks: list[asyncio.Task] = []

            async with privileged_session() as session:
                # Handle explicit cancellation requests first.
                cancel_invs = (
                    await session.execute(select(Investigation).where(Investigation.cancel_requested.is_(True), Investigation.status.in_(["new", "running"])))
                ).scalars().all()
                for inv in cancel_invs:
                    jobs = (
                        await session.execute(select(InvestigationJob).where(InvestigationJob.investigation_id == inv.id))
                    ).scalars().all()
                    for job in jobs:
                        if job.status in ("pending", "running"):
                            job.status = "cancelled"
                            job.completed_at = utcnow()
                            job.error = "Cancelled by user."
                    session.add(InvestigationTimeline(tenant_id=inv.tenant_id, investigation_id=inv.id, event_type="investigation_cancelled", message="Cancellation requested by user."))
                await session.flush()
                for job_id, (inv_id, task) in list(self._tasks.items()):
                    if not task.done() and any(inv.id == inv_id for inv in cancel_invs):
                        cancel_tasks.append(task)

                if capacity > 0:
                    pending = (
                        await session.execute(
                            select(InvestigationJob)
                            .where(InvestigationJob.status == "pending")
                            .order_by(InvestigationJob.created_at.asc())
                            .limit(80)
                        )
                    ).scalars().all()
                    inv_ids = {j.investigation_id for j in pending}
                    all_jobs = (
                        await session.execute(select(InvestigationJob).where(InvestigationJob.investigation_id.in_(inv_ids)))
                    ).scalars().all() if inv_ids else []
                    by_inv: dict[uuid.UUID, dict[str, InvestigationJob]] = defaultdict(dict)
                    for j in all_jobs:
                        by_inv[j.investigation_id][j.collector] = j
                    investigations = {
                        inv.id: inv
                        for inv in (await session.execute(select(Investigation).where(Investigation.id.in_(inv_ids)))).scalars().all()
                    } if inv_ids else {}

                    for job in pending:
                        if capacity <= 0:
                            break
                        if job.id in self._tasks and not self._tasks[job.id][1].done():
                            continue
                        inv = investigations.get(job.investigation_id)
                        if inv is None:
                            job.status = "cancelled"
                            job.completed_at = utcnow()
                            job.error = "Investigation no longer exists."
                            continue
                        if inv.cancel_requested:
                            job.status = "cancelled"
                            job.completed_at = utcnow()
                            job.error = "Cancelled by user."
                            continue
                        if inv.status in ("completed", "failed", "cancelled") and not any(
                            j.status in ("pending", "running") for j in by_inv[job.investigation_id].values()
                        ):
                            continue
                        defn = COLLECTOR_MAP.get(job.collector)
                        if defn is None:
                            job.status = "failed"
                            job.completed_at = utcnow()
                            job.error = "Unknown collector."
                            continue
                        deps_status = {name: j.status for name, j in by_inv[job.investigation_id].items()}
                        blocked = False
                        for dep in defn.depends_on:
                            dep_status = deps_status.get(dep)
                            if dep_status is not None and dep_status not in TERMINAL_JOB_STATUSES:
                                blocked = True
                                break
                        if blocked:
                            continue
                        job.status = "running"
                        job.attempt = (job.attempt or 0) + 1
                        job.started_at = utcnow()
                        job.completed_at = None
                        job.error = None
                        if inv.status == "new":
                            inv.status = "running"
                        if inv.started_at is None:
                            inv.started_at = utcnow()
                        session.add(InvestigationTimeline(tenant_id=inv.tenant_id, investigation_id=inv.id, event_type="collector_started", message=f"Collector '{defn.label}' started (attempt {job.attempt}).", meta={"collector": job.collector, "attempt": job.attempt}))
                        claimed.append((job.id, inv.id, job.collector))
                        capacity -= 1
                await session.flush()
                pending_summaries = [
                    inv_id
                    for inv_id in {
                        j.investigation_id
                        for j in (
                            await session.execute(select(InvestigationJob).where(InvestigationJob.status.in_(TERMINAL_JOB_STATUSES), InvestigationJob.investigation_id.in_(
                                select(Investigation.id).where(Investigation.status.in_(["new", "running"]))
                            )))
                        ).scalars().all()
                    }
                ]

            for t in cancel_tasks:
                if not t.done():
                    t.cancel()

            for job_id, inv_id, collector in claimed:
                task = asyncio.create_task(self._run_job(job_id, inv_id), name=f"dwi-job-{collector}")
                self._tasks[job_id] = (inv_id, task)
                task.add_done_callback(lambda _t, jid=job_id: self._tasks.pop(jid, None))

            # Finalize investigations whose jobs are all terminal.
            final_candidates: set[uuid.UUID] = set(pending_summaries)
            for inv in cancel_invs:
                final_candidates.add(inv.id)
            for inv_id in final_candidates:
                await self.finalize_if_done(inv_id)

    async def _run_job(self, job_id: uuid.UUID, investigation_id: uuid.UUID) -> None:
        settings = get_settings()
        collector = ""
        tenant_id: uuid.UUID | None = None
        company_id: uuid.UUID | None = None
        attempt = 0
        max_attempts = settings.job_max_attempts
        timeout_seconds = settings.job_timeout_seconds
        ctx: CollectorContext | None = None
        started = utcnow()
        try:
            async with privileged_session() as session:
                job = await session.get(InvestigationJob, job_id)
                inv = await session.get(Investigation, investigation_id)
                if job is None or inv is None:
                    return
                collector = job.collector
                tenant_id, company_id = inv.tenant_id, inv.company_id
                attempt, max_attempts = job.attempt, job.max_attempts
                timeout_seconds = job.timeout_seconds or settings.job_timeout_seconds
                company = await session.get(Company, inv.company_id)
                ctx = CollectorContext(
                    investigation_id=inv.id,
                    company_id=inv.company_id,
                    tenant_id=inv.tenant_id,
                    domain=inv.primary_domain,
                    company_name=company.name if company else inv.primary_domain,
                    scope_mode=inv.scope_mode,
                    session=session,
                )
                # Clear prior findings for this collector inside the same transaction.
                # If the collector fails or is cancelled, the rollback keeps the previous state.
                await session.execute(
                    delete(InvestigationFinding).where(
                        InvestigationFinding.investigation_id == inv.id,
                        InvestigationFinding.collector == collector,
                    )
                )
                try:
                    result: CollectorResult = await asyncio.wait_for(dispatch(collector, ctx), timeout=max(5, timeout_seconds))
                except NotConfigured:
                    raise
            # Session committed successfully.
            status = "partial" if result.partial else "completed"
            async with privileged_session() as session:
                job = await session.get(InvestigationJob, job_id)
                if job is None:
                    return
                if job.status == "cancelled":
                    return
                job.status = status
                job.records_processed = int(result.records)
                job.error = result.error
                job.completed_at = utcnow()
                job.source_meta = {**(job.source_meta or {}), **result.source_meta}
                session.add(InvestigationTimeline(tenant_id=tenant_id, investigation_id=investigation_id, event_type=f"collector_{status}", message=f"Collector '{COLLECTOR_MAP[collector].label}' {status} with {result.records} record(s)." + (f" {result.error}" if result.error else ""), meta={"collector": collector, "attempt": attempt, "records": result.records}))
            await self.finalize_if_done(investigation_id)

        except asyncio.CancelledError:
            async def _cleanup():
                async with privileged_session() as session:
                    job = await session.get(InvestigationJob, job_id)
                    if job is not None and job.status == "running":
                        job.status = "cancelled"
                        job.completed_at = utcnow()
                        job.error = "Cancelled while running."
                        session.add(InvestigationTimeline(tenant_id=tenant_id, investigation_id=investigation_id, event_type="collector_cancelled", message=f"Collector '{collector}' was cancelled.", meta={"collector": collector}))
                await self.finalize_if_done(investigation_id)

            try:
                await asyncio.shield(_cleanup())
            except Exception:
                pass
            return

        except NotConfigured as exc:
            async with privileged_session() as session:
                job = await session.get(InvestigationJob, job_id)
                if job is not None and job.status != "cancelled":
                    job.status = "not_configured"
                    job.records_processed = 0
                    job.error = str(exc)
                    job.completed_at = utcnow()
                    job.source_meta = {**(job.source_meta or {}), **(exc.meta or {}), "status": "not_configured"}
                    session.add(InvestigationTimeline(tenant_id=tenant_id, investigation_id=investigation_id, event_type="collector_not_configured", message=f"Collector '{collector}' was not run: {exc}", meta={"collector": collector, **(exc.meta or {})}))
            await self.finalize_if_done(investigation_id)

        except Exception as exc:  # CollectorError, timeout, or unexpected failure
            err_text = str(exc) if isinstance(exc, CollectorError) else (f"Collector timed out after {timeout_seconds}s." if isinstance(exc, (asyncio.TimeoutError, TimeoutError)) else f"{exc.__class__.__name__}: {exc}")
            logger.warning("Collector %s failed on %s (attempt %s/%s): %s", collector, investigation_id, attempt, max_attempts, err_text)
            retry = attempt < max_attempts
            if retry:
                await asyncio.sleep(min(4.0, 1.0 * attempt))
            async with privileged_session() as session:
                job = await session.get(InvestigationJob, job_id)
                if job is None:
                    return
                if job.status == "cancelled" or await self._is_cancel_requested(session, investigation_id):
                    job.status = "cancelled"
                    job.completed_at = utcnow()
                    job.error = "Cancelled by user."
                    return
                if retry:
                    job.status = "pending"
                    job.started_at = None
                    job.completed_at = None
                    job.error = err_text[:2000]
                    session.add(InvestigationTimeline(tenant_id=tenant_id, investigation_id=investigation_id, event_type="collector_retry", message=f"Collector '{collector}' failed on attempt {attempt}; queued for retry. {err_text[:300]}", meta={"collector": collector, "attempt": attempt}))
                    return
                job.status = "failed"
                job.records_processed = 0
                job.error = err_text[:2000]
                job.completed_at = utcnow()
                session.add(InvestigationTimeline(tenant_id=tenant_id, investigation_id=investigation_id, event_type="collector_failed", message=f"Collector '{collector}' failed after {attempt} attempt(s): {err_text[:400]}", meta={"collector": collector, "attempt": attempt}))
            await self.finalize_if_done(investigation_id)

    async def _is_cancel_requested(self, session, investigation_id: uuid.UUID) -> bool:
        inv = await session.get(Investigation, investigation_id)
        return bool(inv and inv.cancel_requested)

    async def finalize_if_done(self, investigation_id: uuid.UUID) -> None:
        async with privileged_session() as session:
            inv = await session.get(Investigation, investigation_id)
            if inv is None:
                return
            jobs = (
                await session.execute(select(InvestigationJob).where(InvestigationJob.investigation_id == investigation_id))
            ).scalars().all()
            if not jobs:
                return
            statuses = [j.status for j in jobs]
            if any(s in ("pending", "running") for s in statuses):
                return
            if inv.cancel_requested or inv.status == "cancelled":
                final_status = "cancelled"
            else:
                failed = statuses.count("failed")
                not_configured = statuses.count("not_configured")
                partial = statuses.count("partial")
                completed = statuses.count("completed")
                any_records = any((j.records_processed or 0) > 0 for j in jobs)
                if failed == len(jobs):
                    final_status = "failed"
                elif failed == 0 and partial == 0 and not_configured == 0:
                    final_status = "completed"
                elif (completed + partial) == 0 and not any_records and failed > 0:
                    final_status = "failed"
                else:
                    final_status = "partial"
            inv.status = final_status
            if inv.completed_at is None or final_status == "cancelled":
                inv.completed_at = utcnow()
            findings_count = int((await session.execute(select(func.count()).select_from(InvestigationFinding).where(InvestigationFinding.investigation_id == investigation_id))).scalar() or 0)
            evidence_count = int((await session.execute(select(func.count()).select_from(Evidence).where(Evidence.investigation_id == investigation_id))).scalar() or 0)
            summary = dict(inv.summary or {})
            summary.update({
                "jobs_total": len(jobs),
                "jobs_completed": statuses.count("completed"),
                "jobs_partial": statuses.count("partial"),
                "jobs_failed": statuses.count("failed"),
                "jobs_not_configured": statuses.count("not_configured"),
                "jobs_cancelled": statuses.count("cancelled"),
                "findings_count": findings_count,
                "evidence_count": evidence_count,
                "final_status": final_status,
            })
            inv.summary = summary
            already = (
                await session.execute(
                    select(InvestigationTimeline).where(InvestigationTimeline.investigation_id == investigation_id, InvestigationTimeline.event_type == "investigation_finalized")
                )
            ).scalars().first()
            if already is None or (already.meta or {}).get("status") != final_status:
                session.add(InvestigationTimeline(tenant_id=inv.tenant_id, investigation_id=investigation_id, event_type="investigation_finalized", message=f"Investigation finished with status '{final_status}'. {statuses.count('completed')} completed, {statuses.count('partial')} partial, {statuses.count('failed')} failed, {statuses.count('not_configured')} not run, {statuses.count('cancelled')} cancelled.", meta={"status": final_status}))


worker = InvestigationWorker()

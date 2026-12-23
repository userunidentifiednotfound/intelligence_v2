import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { AlertTriangle, ArrowLeft, ArrowRight, Ban, Building2, CheckCircle2, ChevronDown, ChevronRight, Clock, FileText, Info, RefreshCw, RotateCcw, ShieldAlert, Sparkles, XCircle } from 'lucide-react'
import { api, post, errorText } from '../lib/api'
import { useToast } from '../context/ToastContext'
import { useCompanies } from '../context/CompanyContext'
import { Loading, Note, ProgressBar, RiskRing, SectionHeader, Spinner, StatusChip, Time } from '../components/ui'
import { fmtDate, num, SEVERITY_ORDER, severityColor, statusColor } from '../lib/format'

const ACTIVE_INV = ['new', 'running']
const ACTIVE_JOB = ['pending', 'running']

function jobIcon(status: string) {
  if (status === 'running') return <Spinner size={14} className="text-sky-300" />
  if (status === 'completed') return <CheckCircle2 size={15} className="text-emerald-400" />
  if (status === 'partial') return <AlertTriangle size={15} className="text-amber-300" />
  if (status === 'failed') return <XCircle size={15} className="text-brand-red" />
  if (status === 'cancelled') return <Ban size={15} className="text-muted" />
  if (status === 'not_configured') return <Info size={15} className="text-muted" />
  return <Clock size={15} className="text-muted" />
}

export default function InvestigationProgress() {
  const { id } = useParams()
  const navigate = useNavigate()
  const { toast } = useToast()
  const { refresh: refreshCompanies } = useCompanies()
  const [data, setData] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [openJobs, setOpenJobs] = useState<Record<string, boolean>>({})
  const [activeScopePrompt, setActiveScopePrompt] = useState(false)
  const [authConfirm, setAuthConfirm] = useState(false)
  const [statement, setStatement] = useState('')
  const [noteText, setNoteText] = useState('')
  const [showAllJobs, setShowAllJobs] = useState(false)
  const timer = useRef<number | null>(null)

  const load = useCallback(async (silent = false) => {
    if (!id) return
    if (!silent) setLoading(true)
    try {
      const res = await api<any>(`/api/investigations/${id}`)
      setData(res)
      setError(null)
    } catch (e) {
      if (!silent) setError(errorText(e))
    } finally { setLoading(false) }
  }, [id])

  useEffect(() => { load() }, [load])

  const active = data && (ACTIVE_INV.includes(data.investigation.status) || (data.jobs || []).some((j: any) => ACTIVE_JOB.includes(j.status)))
  useEffect(() => {
    if (!active) return
    timer.current = window.setInterval(() => { load(true) }, 1800)
    return () => { if (timer.current) window.clearInterval(timer.current) }
  }, [active, load])

  // When an investigation finishes, refresh the company list summary.
  const prevActive = useRef<boolean | null>(null)
  useEffect(() => {
    if (prevActive.current === true && active === false) refreshCompanies()
    prevActive.current = !!active
  }, [active, refreshCompanies])

  const inv = data?.investigation
  const jobs: any[] = data?.jobs || []
  const counts = data?.jobs_summary || {}
  const terminal = inv && !active
  const stepsDone = (counts.completed || 0) + (counts.partial || 0) + (counts.failed || 0) + (counts.not_configured || 0) + (counts.cancelled || 0)
  const stepsTotal = jobs.length || 1
  const progressPct = inv?.status === 'cancelled' ? 100 : Math.round((stepsDone / stepsTotal) * 100)

  const retry = async (body: any, label: string) => {
    setBusy(label)
    try {
      const res = await post<any>(`/api/investigations/${id}/retry`, body)
      toast(`Queued: ${(res.queued || []).join(', ') || 'collectors'}`, 'success')
      setActiveScopePrompt(false); setAuthConfirm(false)
      await load(true)
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const cancel = async () => {
    if (!confirm('Cancel this investigation? Pending collectors will be stopped and running ones will finish their current request.')) return
    setBusy('cancel')
    try { await post(`/api/investigations/${id}/cancel`); toast('Cancellation requested.', 'info'); await load(true) }
    catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const retryFailed = () => {
    if (inv.scope_mode === 'active') retry({}, 'retry')
    else setActiveScopePrompt(true)
  }

  const addNote = async () => {
    if (!noteText.trim()) return
    setBusy('note')
    try { await post(`/api/investigations/${id}/notes`, { note: noteText.trim() }); setNoteText(''); await load(true); toast('Note added.', 'success') }
    catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  if (loading && !data) return <Loading label="Loading investigation…" />
  if (error && !data) return <div className="card p-6"><Note tone="danger">{error}</Note></div>
  if (!data || !inv) return null

  const failedCount = jobs.filter((j) => j.status === 'failed').length
  const notRunActive = jobs.filter((j) => j.status === 'not_configured' && j.active_probe)
  const runningJobs = jobs.filter((j) => j.status === 'running').length
  const pendingJobs = jobs.filter((j) => j.status === 'pending').length
  const risk = data.risk
  const sev = data.severity_counts || {}

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <button onClick={() => navigate('/companies')} className="mb-2 inline-flex items-center gap-1.5 text-[12px] text-muted hover:text-white"><ArrowLeft size={13} /> Companies</button>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="font-display text-[24px] font-extrabold tracking-tight sm:text-[28px]">{data.company?.name || inv.primary_domain}</h1>
            <StatusChip status={inv.status} />
            <span className="chip border-ink-line bg-ink-800/60 text-muted">{inv.scope_mode === 'active' ? 'Active scope (authorized)' : 'Passive scope'}</span>
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[12px] text-muted">
            <span>{inv.primary_domain}</span><span className="text-[#3f3f46]">·</span><span>ID {inv.id.slice(0, 8)}</span><span className="text-[#3f3f46]">·</span><span>Started {fmtDate(inv.created_at)}</span>
            {inv.completed_at && <><span className="text-[#3f3f46]">·</span><span>Finished {fmtDate(inv.completed_at)}</span></>}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button className="btn-ghost text-xs" onClick={() => load()}><RefreshCw size={13} /> Refresh</button>
          {active && inv.status !== 'cancelling' && data.can_manage && <button className="btn-ghost text-xs text-[#ff8f95]" onClick={cancel} disabled={busy === 'cancel'}><Ban size={13} /> Cancel</button>}
          {terminal && data.company?.id && (
            <button className="btn-primary text-xs" onClick={() => navigate(`/companies/${data.company.id}`)}><Building2 size={14} /> Open company workspace <ArrowRight size={13} /></button>
          )}
        </div>
      </div>

      {/* Progress card */}
      <div className="card p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="font-display text-[15px] font-semibold text-white">
              {active ? (inv.status === 'cancelling' ? 'Cancelling investigation…' : pendingJobs + runningJobs > 0 ? `Running collectors — ${runningJobs} active, ${pendingJobs} queued` : 'Starting collectors…') : inv.status === 'completed' ? 'Investigation complete' : inv.status === 'partial' ? 'Investigation finished with partial coverage' : inv.status === 'cancelled' ? 'Investigation cancelled' : 'Investigation finished with failures'}
            </div>
            <div className="mt-1 text-[12px] text-muted">
              {stepsDone} of {jobs.length} collectors reached a final state. Status updates come directly from persisted job records.
            </div>
          </div>
          <div className="flex items-center gap-2 text-[13px] font-semibold">
            {Object.entries(counts).filter(([, v]) => Number(v) > 0).map(([k, v]) => <span key={k} className={`chip ${statusColor(k)}`}>{String(k).replace('_', ' ')} {String(v)}</span>)}
          </div>
        </div>
        <div className="mt-4"><ProgressBar value={progressPct} tone={inv.status === 'failed' ? '#E31B23' : inv.status === 'completed' ? '#34d399' : '#FF6A00'} /></div>
        {(failedCount > 0 || notRunActive.length > 0) && terminal && data.can_manage && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/20 bg-amber-500/5 px-4 py-3">
            <div className="flex items-start gap-2 text-[12px] leading-relaxed text-amber-100/85">
              <AlertTriangle size={15} className="mt-0.5 shrink-0 text-amber-300" />
              <span>
                {failedCount > 0 && <><span className="font-semibold">{failedCount} collector{failedCount > 1 ? 's' : ''} failed.</span> </>}
                {notRunActive.length > 0 && <>{notRunActive.length} active-probe collector{notRunActive.length > 1 ? 's were' : ' was'} not run because this was a passive investigation. </>}
                You can retry failed collectors{inv.scope_mode === 'passive' ? ' or authorize an active retry with your confirmation' : ''}.
              </span>
            </div>
            <button className="btn-primary text-xs" onClick={retryFailed} disabled={busy === 'retry'}>{busy === 'retry' ? <Spinner size={13} /> : <RotateCcw size={13} />} Retry collectors</button>
          </div>
        )}
        {activeScopePrompt && (
          <div className="mt-4 rounded-xl border border-brand-red/30 bg-ink-900/80 p-4">
            <div className="text-[13px] font-semibold text-white">Authorize active collectors or retry failed only</div>
            <p className="mt-1 text-[12px] leading-relaxed text-muted">Failed collectors can be retried without changing scope. To run active-probe collectors (HTTP/TLS probes, bounded ports, technology fingerprinting, crawling), confirm you are authorized to probe <span className="font-mono text-[#d4d4d8]">{inv.primary_domain}</span>.</p>
            <label className="mt-3 flex items-start gap-2.5 text-[12px] text-[#d4d4d8]">
              <input type="checkbox" className="mt-0.5 h-4 w-4 accent-[#FF6A00]" checked={authConfirm} onChange={(e) => setAuthConfirm(e.target.checked)} />
              <span>I confirm I am authorized to perform active, non-intrusive probes against this domain and its in-scope assets. DWI will not exploit vulnerabilities, bypass authentication or use discovered credentials.</span>
            </label>
            <input className="input mt-3" placeholder="Authorization statement (optional)" value={statement} onChange={(e) => setStatement(e.target.value)} maxLength={1000} />
            <div className="mt-3 flex flex-wrap gap-2">
              {failedCount > 0 && <button className="btn-ghost text-xs" disabled={!!busy} onClick={() => retry({}, 'retry-failed')}>Retry failed only ({failedCount})</button>}
              {notRunActive.length > 0 && <button className="btn-primary text-xs" disabled={!authConfirm || !!busy} onClick={() => retry({ scope_mode: 'active', authorization_confirmed: true, authorization_statement: statement.trim() || undefined }, 'retry-active')}>{busy === 'retry-active' ? <Spinner size={13} /> : <ShieldAlert size={13} />} Authorize active collectors and retry</button>}
              <button className="btn-subtle text-xs" onClick={() => setActiveScopePrompt(false)}>Close</button>
            </div>
          </div>
        )}
      </div>

      {/* Summary strip */}
      <div className="grid gap-4 lg:grid-cols-4">
        <div className="card flex items-center gap-4 p-4 lg:col-span-1">
          <RiskRing score={risk?.score} grade={risk?.grade} size={86} />
          <div>
            <div className="text-[11px] font-semibold uppercase tracking-wider text-muted">Risk assessment</div>
            <div className="mt-1 text-[13px] text-[#e4e4e7]">{risk ? (risk.explanation ? 'Rule-based score from stored evidence' : 'Computed') : 'Not computed yet'}</div>
            {risk && <Link to={`/companies/${data.company.id}?tab=risk`} className="mt-1.5 inline-flex items-center gap-1 text-[11.5px] text-brand-orange hover:underline">View risk breakdown <ChevronRight size={12} /></Link>}
          </div>
        </div>
        <div className="card p-4 lg:col-span-2">
          <div className="flex items-center justify-between"><div className="text-[11px] font-semibold uppercase tracking-wider text-muted">Findings by severity</div><span className="text-[12px] text-muted">{num(data.findings_count)} total</span></div>
          <div className="mt-3 grid grid-cols-5 gap-2">
            {SEVERITY_ORDER.map((s) => (
              <div key={s} className={`rounded-lg border px-2.5 py-2 ${severityColor(s)}`}>
                <div className="text-[17px] font-display font-bold leading-none">{num(sev[s] || 0)}</div>
                <div className="mt-1 text-[9.5px] font-semibold uppercase tracking-wider opacity-80">{s}</div>
              </div>
            ))}
          </div>
        </div>
        <div className="card p-4">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-muted">Authorization record</div>
          <div className="mt-2 text-[12px] text-[#d4d4d8]">{data.analyst ? <>Started by <span className="font-semibold text-white">{data.analyst.display_name}</span></> : 'System'}</div>
          <div className="mt-1 text-[11px] leading-relaxed text-muted">{inv.authorization_statement || 'No statement recorded.'}</div>
          <div className="mt-1.5 text-[10.5px] text-muted">Authorized {fmtDate(inv.authorized_at)}</div>
        </div>
      </div>

      {terminal && inv.status === 'completed' && (data.findings_count || 0) === 0 && (
        <Note tone="info">All collectors completed but no findings were generated. Informational findings (for example DNS observations) are still viewable in the workspace; an empty findings list does not prove the company has no exposure.</Note>
      )}

      <div className="grid gap-5 xl:grid-cols-3">
        {/* Collectors */}
        <section className="xl:col-span-2">
          <SectionHeader title="Collector status" subtitle="Each collector runs independently. Start time, completion time, record count, source and error come from the job record." />
          <div className="space-y-2">
            {(showAllJobs ? jobs : jobs).map((j) => {
              const open = !!openJobs[j.id]
              return (
                <div key={j.id} className={`card overflow-hidden transition ${j.status === 'running' ? 'border-sky-500/30' : j.status === 'failed' ? 'border-brand-red/25' : ''}`}>
                  <button className="flex w-full items-start gap-3 px-4 py-3 text-left" onClick={() => setOpenJobs((p) => ({ ...p, [j.id]: !p[j.id] }))}>
                    <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-ink-line bg-ink-900">{jobIcon(j.status)}</div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[13px] font-semibold text-white">{j.label || j.collector}</span>
                        <StatusChip status={j.status} />
                        {j.active_probe && <span className="chip border-ink-line bg-ink-800/50 text-muted">active probe</span>}
                        <span className="ml-auto text-[11.5px] text-muted">{num(j.records_processed)} record{j.records_processed === 1 ? '' : 's'}</span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-muted">
                        {j.started_at && <span>Started {fmtDate(j.started_at)}</span>}
                        {j.completed_at && <span>Completed {fmtDate(j.completed_at)}</span>}
                        {!j.started_at && j.status === 'pending' && <span>Waiting for worker slot</span>}
                        {j.attempt > 0 && <span>Attempt {j.attempt}{j.max_attempts ? ` / ${j.max_attempts}` : ''}</span>}
                      </div>
                      {j.error && <div className={`mt-1.5 text-[11.5px] leading-relaxed ${j.status === 'failed' ? 'text-[#ff9a9e]' : 'text-muted'}`}>{j.error}</div>}
                    </div>
                    {open ? <ChevronDown size={15} className="mt-1 shrink-0 text-muted" /> : <ChevronRight size={15} className="mt-1 shrink-0 text-muted" />}
                  </button>
                  {open && (
                    <div className="border-t border-ink-line/60 bg-ink-900/50 px-4 py-3 text-[12px]">
                      <p className="text-muted">{j.description}</p>
                      <div className="mt-2 grid gap-2 sm:grid-cols-2">
                        <div><span className="text-muted">Job ID:</span> <span className="font-mono text-[11px] text-[#d4d4d8]">{j.id}</span></div>
                        <div><span className="text-muted">Timeout:</span> <span className="text-[#d4d4d8]">{j.timeout_seconds || '—'}s</span></div>
                        <div><span className="text-muted">Source metadata:</span> <span className="break-all text-[11px] text-[#d4d4d8]">{j.source_meta && Object.keys(j.source_meta).length ? JSON.stringify(j.source_meta).slice(0, 300) : '—'}</span></div>
                        <div><span className="text-muted">Updated:</span> <span className="text-[#d4d4d8]">{fmtDate(j.updated_at)}</span></div>
                      </div>
                      {(j.status === 'failed' || j.status === 'not_configured') && data.can_manage && j.status === 'failed' && (
                        <button className="btn-ghost mt-3 text-xs" disabled={busy === `job-${j.collector}`} onClick={() => retry({ job_ids: [j.id] }, `job-${j.collector}`)}><RotateCcw size={12} /> Retry this collector</button>
                      )}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        </section>

        {/* Right column: timeline + notes */}
        <div className="space-y-5">
          {terminal && data.company?.id && (
            <div className="card border-brand-orange/25 bg-gradient-to-br from-ink-850 to-ink-900 p-4">
              <div className="flex items-center gap-2 text-[12px] font-semibold text-white"><Sparkles size={14} className="text-brand-orange" /> Next step</div>
              <p className="mt-1.5 text-[12px] leading-relaxed text-muted">Your correlated company profile is ready. Review assets, exposures, brand indicators, risk and evidence in the workspace, or open the AI panel for a guided summary.</p>
              <button className="btn-primary mt-3 w-full text-xs" onClick={() => navigate(`/companies/${data.company.id}`)}>Open company workspace <ArrowRight size={13} /></button>
            </div>
          )}
          <section className="card p-4">
            <div className="mb-3 flex items-center justify-between"><h2 className="font-display text-[14px] font-bold">Timeline</h2><span className="text-[10.5px] text-muted">{(data.timeline || []).length} events</span></div>
            <div className="max-h-[320px] space-y-3 overflow-y-auto pr-1">
              {(data.timeline || []).length === 0 && <div className="text-[12px] text-muted">No timeline events yet.</div>}
              {(data.timeline || []).map((t: any) => (
                <div key={t.id} className="flex gap-2.5">
                  <div className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-brand-orange/80" />
                  <div className="min-w-0">
                    <div className="text-[12px] leading-snug text-[#e4e4e7]">{t.message}</div>
                    <div className="mt-0.5 text-[10.5px] text-muted"><Time v={t.created_at} /> · {t.event_type.replace(/_/g, ' ')}</div>
                  </div>
                </div>
              ))}
            </div>
          </section>
          <section className="card p-4">
            <h2 className="mb-3 font-display text-[14px] font-bold">Analyst notes</h2>
            <div className="max-h-[220px] space-y-2.5 overflow-y-auto">
              {(data.notes || []).length === 0 && <div className="text-[12px] text-muted">No notes on this investigation yet.</div>}
              {(data.notes || []).map((n: any) => (
                <div key={n.id} className="rounded-lg border border-ink-line/70 bg-ink-900/60 p-2.5">
                  <div className="text-[12px] leading-relaxed text-[#e4e4e7] whitespace-pre-wrap">{n.note}</div>
                  <div className="mt-1 text-[10.5px] text-muted">{n.author_name} · {fmtDate(n.created_at)}</div>
                </div>
              ))}
            </div>
            {data.can_manage ? (
              <div className="mt-3">
                <textarea className="input resize-none text-[12.5px]" rows={2} value={noteText} onChange={(e) => setNoteText(e.target.value)} placeholder="Add an analyst note…" maxLength={5000} />
                <button className="btn-ghost mt-2 w-full text-xs" onClick={addNote} disabled={!noteText.trim() || busy === 'note'}>{busy === 'note' ? <Spinner size={13} /> : <FileText size={13} />} Add note</button>
              </div>
            ) : <div className="mt-3 text-[11.5px] text-muted">Your role can read notes but cannot add them.</div>}
          </section>
          <div className="flex items-start gap-2 text-[11px] leading-relaxed text-muted px-1"><Info size={13} className="mt-0.5 shrink-0" /><span>Collectors run server-side with bounded concurrency and timeouts. Partial results persist as each collector finishes.</span></div>
        </div>
      </div>
      {showAllJobs && false && <button onClick={() => setShowAllJobs(false)} />}
    </div>
  )
}

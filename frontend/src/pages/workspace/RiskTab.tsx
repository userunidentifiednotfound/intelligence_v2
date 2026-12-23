import { useMemo, useState } from 'react'
import { AlertTriangle, ChevronDown, ChevronRight, Database, Filter, ShieldAlert, ShieldCheck } from 'lucide-react'
import { errorText, patch } from '../../lib/api'
import { Chip, EmptyState, Note, RiskRing, SectionHeader, Spinner, StatCard, StatusChip, TableWrap } from '../../components/ui'
import { fmtDate, num, pct, SEVERITY_ORDER, severityColor } from '../../lib/format'
import { useAuth } from '../../context/AuthContext'
import { useToast } from '../../context/ToastContext'

const STATES = ['Candidate', 'Observed', 'Corroborated', 'Verified', 'Rejected']

export function RiskTab({ companyId, data, onRefresh, onEvidence }: { companyId: string; data: any; onRefresh: () => Promise<void> | void; onEvidence: (id: string) => void }) {
  const { can } = useAuth()
  const { toast } = useToast()
  const risk = data.risk
  const findings: any[] = data.findings || []
  const evidence: any[] = data.evidence || []
  const [sev, setSev] = useState<string>('all')
  const [q, setQ] = useState('')
  const [openId, setOpenId] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const canVerify = can('notes.manage')

  const sevCounts = risk?.severity_counts || {}
  const filtered = useMemo(() => {
    const term = q.trim().toLowerCase()
    return findings.filter((f) => (sev === 'all' || f.severity === sev) && (!term || `${f.title} ${f.asset || ''} ${f.category || ''} ${f.collector || ''}`.toLowerCase().includes(term)))
  }, [findings, sev, q])

  const setState = async (id: string, state: string) => {
    setBusy(id)
    try { await patch(`/api/findings/${id}`, { verification_state: state }); await onRefresh(); toast(`Finding marked ${state}.`, 'success') }
    catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  return (
    <div className="space-y-5">
      {!risk && <Note tone="warn">No risk assessment has been computed for this company yet. Run an investigation and let the correlation collector finish.</Note>}
      {risk && (
        <>
          <div className="grid gap-4 lg:grid-cols-12">
            <div className="card flex flex-col items-center gap-3 p-5 text-center sm:flex-row sm:text-left lg:col-span-4">
              <RiskRing score={risk.score} grade={risk.grade} size={124} />
              <div className="min-w-0">
                <div className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">Risk assessment</div>
                <div className="mt-1 font-display text-[22px] font-extrabold leading-tight">{risk.score}/100 · Grade {risk.grade}</div>
                <div className="mt-1 text-[11px] text-muted">Method {risk.method_version} · Computed {fmtDate(risk.created_at)}</div>
                <p className="mt-2 text-[12px] leading-relaxed text-[#d4d4d8]">{risk.explanation}</p>
              </div>
            </div>
            <div className="card p-5 lg:col-span-4">
              <div className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">Factor breakdown</div>
              <div className="mt-3 space-y-3">
                {(risk.breakdown || []).map((b: any, i: number) => {
                  const p = b.max ? Math.min(100, (Number(b.score) / Number(b.max)) * 100) : 0
                  return (
                    <div key={i}>
                      <div className="flex items-center justify-between gap-2 text-[12px]"><span className="text-[#e4e4d8]">{b.label}</span><span className="font-mono text-[11.5px] text-muted">{b.score ?? '—'} / {b.max ?? '—'}</span></div>
                      <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-ink-line/70"><div className="h-full rounded-full bg-gradient-to-r from-brand-orange to-brand-red" style={{ width: `${p}%` }} /></div>
                      {b.note && <div className="mt-0.5 text-[10.5px] text-muted">{b.note}</div>}
                    </div>
                  )
                })}
                {(risk.breakdown || []).length === 0 && <div className="text-[12px] text-muted">No breakdown recorded.</div>}
              </div>
            </div>
            <div className="card p-5 lg:col-span-4">
              <div className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">Findings by severity</div>
              <div className="mt-3 grid grid-cols-5 gap-1.5">
                {SEVERITY_ORDER.map((s) => <div key={s} className={`rounded-lg border px-1.5 py-2 text-center ${severityColor(s)}`}><div className="font-display text-[18px] font-bold leading-none">{num(sevCounts[s] || 0)}</div><div className="mt-1 text-[9px] font-semibold uppercase tracking-wider opacity-80">{s}</div></div>)}
              </div>
              <div className="mt-4 text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">Verification states</div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {Object.entries(data.verification_counts || {}).length === 0 ? <span className="text-[11.5px] text-muted">No findings.</span> : Object.entries(data.verification_counts || {}).map(([k, v]: any) => <span key={k} className="chip border-ink-line bg-ink-850 text-[#d4d4d8]">{k} <span className="font-mono">{v}</span></span>)}
              </div>
              <div className="mt-3 text-[11px] leading-relaxed text-muted">Severity, confidence, verification and risk score are separate. Risk is deterministic and rule-based, not an AI judgment.</div>
            </div>
          </div>
          <Note tone="info">{data.note}</Note>
        </>
      )}

      {/* Findings */}
      <div>
        <SectionHeader title="Findings & verification" subtitle="Every finding carries source, discovery method, asset, severity, confidence, risk score and verification state. Analysts can change verification state; the audit log records every change." actions={
          <div className="flex flex-wrap items-center gap-2">
            <select className="input w-auto py-2 text-[12px]" value={sev} onChange={(e) => setSev(e.target.value)} aria-label="Filter severity">
              <option value="all">All severities</option>
              {SEVERITY_ORDER.map((s) => <option key={s} value={s}>{s} ({sevCounts[s] || 0})</option>)}
            </select>
            <input className="input w-56 py-2 text-[12px]" placeholder="Search findings or assets…" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
        } />
        {findings.length === 0 ? <div className="card"><EmptyState icon={<ShieldCheck size={20} />} title="No findings stored" description="Findings are created by collectors from observed exposures, missing hardening, version-correlated CVEs, brand candidates, breaches, Dark Web findings and code leaks." /></div> : (
          <div className="space-y-2">
            {filtered.length === 0 && <div className="card p-6 text-center text-[12.5px] text-muted">No findings match the current filter.</div>}
            {filtered.map((f) => {
              const open = openId === f.id
              return (
                <div key={f.id} className={`card overflow-hidden ${f.severity === 'critical' ? 'border-brand-red/30' : f.severity === 'high' ? 'border-brand-orange/25' : ''}`}>
                  <div className="flex flex-col gap-3 px-4 py-3.5 lg:flex-row lg:items-start">
                    <button className="flex min-w-0 flex-1 items-start gap-3 text-left" onClick={() => setOpenId(open ? null : f.id)}>
                      <span className={`mt-0.5 shrink-0 rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${severityColor(f.severity)}`}>{f.severity}</span>
                      <span className="min-w-0">
                        <span className="block text-[13px] font-semibold text-white">{f.title}</span>
                        <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted">
                          <span>Asset <span className="font-mono text-[#c9c9d1]">{f.asset || '—'}</span></span>
                          <span>Collector <span className="text-[#c9c9d1]">{f.collector}</span></span>
                          <span>Source <span className="text-[#c9c9d1]">{f.source || '—'}</span></span>
                          <span>Found {fmtDate(f.created_at, false)}</span>
                        </span>
                      </span>
                    </button>
                    <div className="flex shrink-0 flex-wrap items-center gap-2 lg:justify-end">
                      <div className="text-right"><div className="text-[10px] uppercase tracking-wider text-muted">Confidence</div><div className="text-[12px] font-semibold">{pct(f.confidence)}</div></div>
                      <div className="text-right"><div className="text-[10px] uppercase tracking-wider text-muted">Risk</div><div className="font-mono text-[12.5px] font-semibold text-white">{f.risk_score ?? '—'}</div></div>
                      {canVerify ? (
                        <select className="rounded-md border border-ink-line bg-ink-800 px-2 py-1.5 text-[11.5px] text-white" value={f.verification_state} disabled={busy === f.id} onChange={(e) => setState(f.id, e.target.value)} aria-label="Verification state">
                          {STATES.map((s) => <option key={s} value={s}>{s}</option>)}
                        </select>
                      ) : <StatusChip status={f.verification_state} />}
                      <button className="rounded-md p-1.5 text-muted hover:bg-ink-800 hover:text-white" onClick={() => setOpenId(open ? null : f.id)}>{open ? <ChevronDown size={15} /> : <ChevronRight size={15} />}</button>
                    </div>
                  </div>
                  {open && (
                    <div className="grid gap-4 border-t border-ink-line/60 bg-ink-900/50 px-4 py-4 text-[12px] lg:grid-cols-3">
                      <div className="lg:col-span-2">
                        <div className="text-[10px] font-semibold uppercase tracking-wider text-muted">Description</div>
                        <p className="mt-1.5 whitespace-pre-wrap leading-relaxed text-[#d4d4d8]">{f.description || '—'}</p>
                        {f.details?.remediation && <div className="mt-3 rounded-lg border border-ink-line bg-ink-850 p-3"><div className="text-[10px] font-semibold uppercase tracking-wider text-muted">Remediation guidance</div><div className="mt-1 leading-relaxed text-[#d4d4d8]">{typeof f.details.remediation === 'string' ? f.details.remediation : JSON.stringify(f.details.remediation)}</div></div>}
                        {f.details && Object.keys(f.details).length > 0 && (
                          <details className="mt-3">
                            <summary className="cursor-pointer text-[11.5px] font-semibold text-muted hover:text-white">Structured details</summary>
                            <pre className="mt-2 max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-ink-line bg-ink-950 p-3 font-mono text-[10.5px] text-[#c9c9d1]">{JSON.stringify(f.details, null, 2)}</pre>
                          </details>
                        )}
                      </div>
                      <div className="space-y-2 rounded-lg border border-ink-line bg-ink-850/60 p-3 text-[11.5px]">
                        <div><div className="text-[10px] uppercase tracking-wider text-muted">Finding ID</div><div className="mt-0.5 break-all font-mono text-[10.5px]">{f.id}</div></div>
                        <div><div className="text-[10px] uppercase tracking-wider text-muted">Discovery method</div><div className="mt-0.5">{f.discovery_method || '—'}</div></div>
                        {f.evidence_id && <button className="btn-ghost w-full text-[11.5px]" onClick={() => onEvidence(f.evidence_id)}><Database size={12} /> View evidence artifact</button>}
                      </div>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </div>

      {/* Evidence */}
      <div>
        <SectionHeader title="Evidence management" subtitle="Encrypted, content-addressed originals with SHA-256 hashes, original preservation and access logging. Viewing or exporting an artifact is audited." actions={<Chip>{num(evidence.length)} artifact{evidence.length === 1 ? '' : 's'}</Chip>} />
        {evidence.length === 0 ? <div className="card"><EmptyState icon={<Database size={20} />} title="No evidence artifacts" description="Evidence is stored automatically by collectors for probe responses, DNS/RDAP responses, certificate data, page captures, brand candidates and ingestion payloads." /></div> : (
          <TableWrap>
            <thead><tr><th>Kind</th><th>Source</th><th>Asset</th><th>Discovery method</th><th>SHA-256</th><th>Collected</th><th></th></tr></thead>
            <tbody>
              {evidence.slice(0, 200).map((ev: any) => (
                <tr key={ev.id}>
                  <td><Chip tone="orange">{ev.kind}</Chip></td>
                  <td className="max-w-[220px] truncate text-[11.5px] text-muted" title={ev.source}>{ev.source || '—'}</td>
                  <td className="max-w-[160px] truncate font-mono text-[11px]">{ev.asset || '—'}</td>
                  <td className="max-w-[200px] text-[11px] text-muted">{ev.discovery_method || '—'}</td>
                  <td className="font-mono text-[10.5px] text-muted" title={ev.sha256}>{ev.sha256 ? ev.sha256.slice(0, 18) + '…' : '—'}</td>
                  <td className="whitespace-nowrap text-[11px] text-muted">{fmtDate(ev.created_at)}</td>
                  <td><button className="btn-ghost px-2 py-1 text-[11px]" onClick={() => onEvidence(ev.id)}>Inspect</button></td>
                </tr>
              ))}
            </tbody>
          </TableWrap>
        )}
      </div>
    </div>
  )
}

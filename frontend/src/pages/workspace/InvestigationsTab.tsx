import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Activity, ArrowLeftRight, Clock, Download, ExternalLink, FileText, GitCompareArrows, Info, MessageSquarePlus, RefreshCw, RotateCcw, ShieldAlert } from 'lucide-react'
import { api, errorText, post } from '../../lib/api'
import { Chip, EmptyState, Note, SectionHeader, Spinner, StatusChip, TableWrap } from '../../components/ui'
import { fmtDate, num, timeAgo } from '../../lib/format'
import { useAuth } from '../../context/AuthContext'
import { useToast } from '../../context/ToastContext'

export function InvestigationsTab({ companyId, data, onRefresh, onOpenReports }: { companyId: string; data: any; onRefresh: () => Promise<void> | void; onOpenReports: () => void }) {
  const navigate = useNavigate()
  const { can } = useAuth()
  const { toast } = useToast()
  const invs: any[] = data.investigations || []
  const [selectedId, setSelectedId] = useState<string>(invs[0]?.id || '')
  const [detail, setDetail] = useState<any>(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState<string | null>(null)
  const [baseId, setBaseId] = useState<string>(invs[1]?.id || invs[0]?.id || '')
  const [otherId, setOtherId] = useState<string>(invs[0]?.id || '')
  const [compare, setCompare] = useState<any>(null)
  const [showCompare, setShowCompare] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (invs.length > 0 && !invs.some((i) => i.id === selectedId)) setSelectedId(invs[0].id)
    if (invs.length > 1) { setBaseId(invs[1].id); setOtherId(invs[0].id) } else if (invs.length === 1) { setBaseId(invs[0].id); setOtherId(invs[0].id) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [invs.length, companyId])

  const loadDetail = async (id: string) => {
    if (!id) { setDetail(null); return }
    setDetailLoading(true)
    try { setDetail(await api(`/api/investigations/${id}`)) } catch (e) { setError(errorText(e)) } finally { setDetailLoading(false) }
  }
  useEffect(() => { loadDetail(selectedId) }, [selectedId])

  const addNote = async () => {
    if (!note.trim() || !selectedId) return
    setBusy('note')
    try { await post(`/api/investigations/${selectedId}/notes`, { note: note.trim() }); setNote(''); toast('Note added.', 'success'); await loadDetail(selectedId) }
    catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const runCompare = async () => {
    if (!baseId || !otherId || baseId === otherId) { toast('Choose two different investigations to compare.', 'info'); return }
    setBusy('compare'); setError(null)
    try {
      const res = await api(`/api/investigations/${baseId}/compare/${otherId}`)
      setCompare(res); setShowCompare(true)
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  return (
    <div className="space-y-5">
      <SectionHeader title="Investigations & reports" subtitle="Every run for this company with real collector outcomes, risk, analyst notes, timeline and exports. Reopen the investigation workspace to retry failed collectors or authorize active scope." actions={
        <div className="flex flex-wrap gap-2">
          <button className="btn-ghost text-xs" onClick={() => onRefresh()}><RefreshCw size={13} /> Refresh</button>
          {can('report.generate') && <button className="btn-primary text-xs" onClick={onOpenReports}><FileText size={13} /> Reports & export</button>}
        </div>
      } />
      {invs.length === 0 ? <div className="card"><EmptyState icon={<Activity size={20} />} title="No investigations yet" description="Start from Investigate. Each investigation stores collector jobs, findings, risk assessment, evidence references, notes and a timeline." /></div> : (
        <>
          <TableWrap>
            <thead><tr><th>Investigation</th><th>Status</th><th>Scope</th><th>Started / finished</th><th>Collector outcomes</th><th>Risk</th><th>Findings</th><th>Actions</th></tr></thead>
            <tbody>
              {invs.map((inv: any) => {
                const js = inv.jobs_summary || {}
                const isSel = inv.id === selectedId
                return (
                  <tr key={inv.id} className={isSel ? 'bg-ink-800/50' : ''}>
                    <td>
                      <button className="text-left" onClick={() => setSelectedId(inv.id)}>
                        <div className="font-mono text-[11.5px] text-white">{inv.id.slice(0, 8)}</div>
                        <div className="mt-0.5 text-[10.5px] text-muted">{timeAgo(inv.created_at)} · {fmtDate(inv.created_at, false)}</div>
                      </button>
                    </td>
                    <td><StatusChip status={inv.status} /></td>
                    <td><Chip tone={inv.scope_mode === 'active' ? 'orange' : 'muted'}>{inv.scope_mode}</Chip></td>
                    <td className="whitespace-nowrap text-[11px] text-muted">{fmtDate(inv.started_at)}<div>→ {inv.completed_at ? fmtDate(inv.completed_at) : 'in progress'}</div></td>
                    <td>
                      <div className="flex max-w-[220px] flex-wrap gap-1">
                        {js.completed > 0 && <span className="chip border-emerald-500/25 bg-emerald-500/5 text-emerald-300/90">completed {js.completed}</span>}
                        {js.partial > 0 && <span className="chip border-amber-500/25 bg-amber-500/5 text-amber-200/90">partial {js.partial}</span>}
                        {js.failed > 0 && <span className="chip border-brand-red/25 bg-brand-red/5 text-[#ff9a9e]">failed {js.failed}</span>}
                        {js.not_configured > 0 && <span className="chip border-ink-line bg-ink-900 text-muted">not run {js.not_configured}</span>}
                        {js.running > 0 && <span className="chip border-sky-500/25 bg-sky-500/5 text-sky-200/90">running {js.running}</span>}
                        {js.pending > 0 && <span className="chip border-sky-500/25 bg-sky-500/5 text-sky-200/90">pending {js.pending}</span>}
                        {js.cancelled > 0 && <span className="chip border-ink-line bg-ink-900 text-muted">cancelled {js.cancelled}</span>}
                      </div>
                    </td>
                    <td className="font-mono text-[12px]">{inv.risk_score != null ? `${inv.risk_score}${inv.risk_grade ? ' · ' + inv.risk_grade : ''}` : '—'}</td>
                    <td className="text-[11.5px]">{summaryFindings(inv)}</td>
                    <td>
                      <div className="flex flex-wrap gap-1.5">
                        <button className="btn-ghost px-2 py-1 text-[11px]" onClick={() => navigate(`/investigations/${inv.id}`)} title="Open investigation workspace"><ExternalLink size={12} /> Open</button>
                        <a className="btn-ghost px-2 py-1 text-[11px]" href={`/api/investigations/${inv.id}/export`} target="_blank" rel="noopener noreferrer" title="Export findings JSON"><Download size={12} /></a>
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </TableWrap>
          <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted"><Info size={12} /> Select a row to view its timeline and analyst notes below. Full collector details and retry controls open in the investigation workspace.</div>
        </>
      )}

      {/* Compare */}
      {invs.length > 1 && (
        <section className="card p-4">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div>
              <h2 className="font-display text-[15px] font-bold">Compare investigations</h2>
              <div className="mt-0.5 text-[12px] text-muted">Review how risk, findings, asset counts and collector outcomes changed between two runs.</div>
            </div>
            <div className="flex flex-wrap items-end gap-2">
              <div><label className="label">Older baseline</label><select className="input py-2 text-[12px]" value={baseId} onChange={(e) => setBaseId(e.target.value)}>{invs.map((i: any) => <option key={i.id} value={i.id}>{i.id.slice(0, 8)} · {fmtDate(i.created_at, false)} · {i.status}</option>)}</select></div>
              <div><label className="label">Newer comparison</label><select className="input py-2 text-[12px]" value={otherId} onChange={(e) => setOtherId(e.target.value)}>{invs.map((i: any) => <option key={i.id} value={i.id}>{i.id.slice(0, 8)} · {fmtDate(i.created_at, false)} · {i.status}</option>)}</select></div>
              <button className="btn-ghost text-xs" onClick={runCompare} disabled={busy === 'compare' || baseId === otherId}>{busy === 'compare' ? <Spinner size={13} /> : <GitCompareArrows size={13} />} Compare</button>
            </div>
          </div>
          {error && <div className="mt-3"><Note tone="danger">{error}</Note></div>}
          {showCompare && compare && (
            <div className="mt-4 space-y-4 border-t border-ink-line/60 pt-4">
              <div className="grid gap-3 md:grid-cols-2">
                {[['Baseline', compare.base], ['Comparison', compare.compare]].map(([label, s]: any) => (
                  <div key={label} className="rounded-xl border border-ink-line bg-ink-900/60 p-3.5">
                    <div className="flex items-center justify-between"><span className="text-[10.5px] font-semibold uppercase tracking-wider text-muted">{label}</span><StatusChip status={s.status} /></div>
                    <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[12px]">
                      <span>Risk <span className="font-mono font-semibold text-white">{s.risk_score ?? '—'}{s.risk_grade ? ` (${s.risk_grade})` : ''}</span></span>
                      <span>Findings <span className="font-semibold text-white">{s.findings_count}</span></span>
                      <span>Scope <span className="capitalize">{s.scope_mode}</span></span>
                    </div>
                    <div className="mt-1.5 text-[11px] text-muted">{fmtDate(s.created_at)} → {s.completed_at ? fmtDate(s.completed_at) : 'in progress'}</div>
                    <div className="mt-2 flex flex-wrap gap-1.5">{['critical', 'high', 'medium', 'low'].map((k) => <span key={k} className="chip border-ink-line bg-ink-850 text-muted">{k} {s.severity_counts?.[k] || 0}</span>)}</div>
                  </div>
                ))}
              </div>
              <div className="grid gap-3 lg:grid-cols-2">
                <div className="rounded-xl border border-ink-line bg-ink-900/60 p-3.5">
                  <div className="mb-2 text-[12px] font-semibold text-white">Change (comparison − baseline)</div>
                  <div className="grid grid-cols-2 gap-1.5 text-[11.5px] sm:grid-cols-3">
                    <Delta label="Risk score" value={compare.deltas?.risk_score} />
                    <Delta label="Findings" value={compare.deltas?.findings_count} />
                    {['critical', 'high', 'medium', 'low'].map((k) => <Delta key={k} label={`${k} findings`} value={compare.deltas?.[`${k}_findings`]} />)}
                  </div>
                </div>
                <div className="rounded-xl border border-ink-line bg-ink-900/60 p-3.5">
                  <div className="mb-2 text-[12px] font-semibold text-white">Changed collectors</div>
                  {(compare.changed_collectors || []).length === 0 ? <div className="text-[12px] text-muted">Collector outcomes did not change.</div> : (
                    <div className="space-y-1.5">
                      {compare.changed_collectors.map((c: any) => (
                        <div key={c.collector} className="flex flex-wrap items-center gap-2 text-[11.5px]"><span className="font-mono text-[#ffb27a]">{c.collector}</span><span className="text-muted">{c.older ? `${c.older.status} (${c.older.records})` : 'not run'} → {c.newer ? `${c.newer.status} (${c.newer.records})` : 'not run'}</span></div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
              {(compare.deltas?.counts && Object.values(compare.deltas.counts).some((v: any) => v !== 0)) && (
                <div className="flex flex-wrap gap-1.5">{Object.entries(compare.deltas.counts).filter(([, v]) => v !== 0).map(([k, v]: any) => <span key={k} className={`chip ${v > 0 ? 'border-brand-orange/30 bg-brand-orange/8 text-[#ffbd7a]' : 'border-ink-line bg-ink-850 text-muted'}`}>{k.replace(/_/g, ' ')} {v > 0 ? '+' : ''}{v}</span>)}</div>
              )}
            </div>
          )}
        </section>
      )}

      {/* Detail */}
      {selectedId && (
        <div className="grid gap-4 xl:grid-cols-2">
          <section className="card p-4">
            <div className="mb-3 flex items-center justify-between gap-2">
              <div><h2 className="font-display text-[15px] font-bold">Investigation detail</h2><div className="mt-0.5 font-mono text-[11px] text-muted">{selectedId}</div></div>
              <div className="flex flex-wrap gap-1.5">
                <button className="btn-ghost px-2 py-1 text-[11px]" onClick={() => navigate(`/investigations/${selectedId}`)}><RotateCcw size={12} /> Retry / reopen</button>
                <button className="btn-subtle px-2 py-1 text-[11px]" onClick={() => loadDetail(selectedId)}><RefreshCw size={12} /></button>
              </div>
            </div>
            {detailLoading && !detail ? <div className="py-6 text-center"><Spinner /></div> : !detail ? <div className="text-[12px] text-muted">Select an investigation.</div> : (
              <div className="space-y-4">
                <div className="rounded-xl border border-ink-line bg-ink-900/60 p-3.5 text-[12px]">
                  <div className="flex flex-wrap items-center gap-2"><StatusChip status={detail.investigation.status} /><Chip>{detail.investigation.scope_mode} scope</Chip>{detail.risk && <Chip tone="orange">risk {detail.risk.score} · grade {detail.risk.grade}</Chip>}</div>
                  <div className="mt-2 grid gap-1.5 text-[11.5px] text-muted sm:grid-cols-2">
                    <div>Started: <span className="text-[#d4d4d8]">{fmtDate(detail.investigation.started_at)}</span></div>
                    <div>Finished: <span className="text-[#d4d4d8]">{detail.investigation.completed_at ? fmtDate(detail.investigation.completed_at) : '—'}</span></div>
                    <div>Analyst: <span className="text-[#d4d4d8]">{detail.analyst?.display_name || '—'}</span></div>
                    <div>Findings: <span className="text-[#d4d4d8]">{num(detail.findings_count)}</span></div>
                    <div className="sm:col-span-2">Authorization: <span className="text-[#d4d4d8]">{detail.investigation.authorization_statement || '—'}</span></div>
                    <div>Evidence references: <span className="text-[#d4d4d8]">{num(detail.investigation.summary?.evidence_count ?? 0)}</span></div>
                    <div>Notes: <span className="text-[#d4d4d8]">{num((detail.notes || []).length)}</span></div>
                  </div>
                </div>
                <div>
                  <div className="mb-2 flex items-center gap-2 text-[12px] font-semibold text-white"><ShieldAlert size={14} className="text-brand-orange" /> Collector outcomes</div>
                  <div className="grid gap-1.5 sm:grid-cols-2">
                    {(detail.jobs || []).map((j: any) => (
                      <div key={j.id} className="flex items-center gap-2 rounded-lg border border-ink-line/70 bg-ink-900/50 px-2.5 py-2 text-[11.5px]">
                        <StatusChip status={j.status} />
                        <span className="truncate font-medium text-[#e4e4e7]">{j.label || j.collector}</span>
                        <span className="ml-auto shrink-0 text-muted">{num(j.records_processed)} rec</span>
                      </div>
                    ))}
                  </div>
                </div>
                {(detail.notes || []).length > 0 && (
                  <div>
                    <div className="mb-2 text-[12px] font-semibold text-white">Analyst notes</div>
                    <div className="space-y-2">{(detail.notes || []).map((n: any) => <div key={n.id} className="rounded-lg border border-ink-line/70 bg-ink-900/50 p-2.5 text-[12px]"><div className="whitespace-pre-wrap text-[#e4e4e7]">{n.note}</div><div className="mt-1 text-[10.5px] text-muted">{n.author_name} · {fmtDate(n.created_at)}</div></div>)}</div>
                  </div>
                )}
                {can('notes.manage') ? (
                  <div className="flex items-start gap-2">
                    <textarea className="input min-h-[42px] resize-none text-[12.5px]" rows={2} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add an analyst note to this investigation…" maxLength={5000} />
                    <button className="btn-primary shrink-0 text-xs" onClick={addNote} disabled={!note.trim() || busy === 'note'}>{busy === 'note' ? <Spinner size={13} /> : <MessageSquarePlus size={14} />} Add</button>
                  </div>
                ) : <div className="text-[11px] text-muted">Your role can read notes but cannot add them.</div>}
              </div>
            )}
          </section>

          <section className="card p-4">
            <h2 className="mb-3 font-display text-[15px] font-bold">Timeline</h2>
            {detailLoading && !detail ? <div className="py-6 text-center"><Spinner /></div> : (
              <div className="max-h-[520px] space-y-3 overflow-y-auto pr-1">
                {(detail?.timeline || []).length === 0 && <div className="text-[12px] text-muted">No timeline events.</div>}
                {(detail?.timeline || []).map((t: any) => (
                  <div key={t.id} className="flex gap-2.5">
                    <div className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-brand-orange/80" />
                    <div className="min-w-0"><div className="text-[12px] leading-snug text-[#e4e4e7]">{t.message}</div><div className="mt-0.5 flex items-center gap-1 text-[10.5px] text-muted"><Clock size={10} /> {fmtDate(t.created_at)} · {t.event_type.replace(/_/g, ' ')}</div></div>
                  </div>
                ))}
              </div>
            )}
            <div className="mt-3 border-t border-ink-line/60 pt-3">
              <button className="btn-ghost w-full text-xs" onClick={onOpenReports}><FileText size={13} /> Generate or download an evidence-backed report</button>
            </div>
          </section>
        </div>
      )}
    </div>
  )
}

function summaryFindings(inv: any) {
  const s = inv.summary || {}
  const total = s.findings_count ?? 0
  const crit = (s.severity_counts?.critical) || 0
  const high = (s.severity_counts?.high) || 0
  return <span>{num(total)} total{(crit + high) > 0 && <span className="ml-1 text-[#ff8f95]">({crit + high} critical/high)</span>}</span>
}

function Delta({ label, value }: { label: string; value: any }) {
  if (value === undefined || value === null) return <div className="rounded-lg border border-ink-line bg-ink-850 px-2.5 py-2"><div className="text-[10px] uppercase tracking-wider text-muted">{label}</div><div className="mt-0.5 font-mono text-[13px] text-muted">—</div></div>
  const up = value > 0
  return <div className="rounded-lg border border-ink-line bg-ink-850 px-2.5 py-2"><div className="text-[10px] uppercase tracking-wider text-muted">{label}</div><div className={`mt-0.5 font-mono text-[13px] font-semibold ${up ? 'text-[#ff8f95]' : value < 0 ? 'text-emerald-300' : 'text-muted'}`}>{up ? '+' : ''}{value}</div></div>
}

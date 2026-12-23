import { useCallback, useEffect, useState } from 'react'
import { Activity, AlertTriangle, ChevronDown, ChevronRight, Database, FileText, Link2, Radio, RefreshCw, WifiOff } from 'lucide-react'
import { api, errorText } from '../../lib/api'
import { Chip, EmptyState, Loading, Note, SectionHeader, Spinner, StatCard, StatusChip, TableWrap } from '../../components/ui'
import { fmtDate, num, pct, timeAgo } from '../../lib/format'

export function DarkWebPanel({ companyId, onChanged }: { companyId: string; onChanged: () => Promise<void> | void }) {
  const [data, setData] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [openId, setOpenId] = useState<string | null>(null)
  const [showOnboard, setShowOnboard] = useState(false)

  const load = useCallback(async () => {
    setError(null)
    try { setData(await api(`/api/companies/${companyId}/darkweb`)) } catch (e) { setError(errorText(e)) } finally { setLoading(false) }
  }, [companyId])
  useEffect(() => { setLoading(true); load() }, [load])

  if (loading && !data) return <Loading label="Loading Dark Web intelligence…" />
  if (error && !data) return <Note tone="danger">{error}</Note>
  if (!data) return null
  const findings: any[] = data.findings || []
  const workers: any[] = data.workers || []
  const jobs: any[] = data.jobs || []
  const onions: any[] = data.onion_services || []

  return (
    <div className="space-y-5">
      <SectionHeader title="Dark Web intelligence" subtitle="Findings are ingested from an externally operated, controlled Kali Linux collection worker through a signed ingestion API. DWI never crawls Tor directly and treats all collected content as untrusted." actions={<button className="btn-ghost text-xs" onClick={() => { load(); onChanged() }}><RefreshCw size={13} /> Refresh</button>} />

      {/* Connection state */}
      {!data.connected ? (
        <div className="card border-brand-red/25 p-5">
          <div className="flex flex-col items-start gap-4 sm:flex-row sm:items-center">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-brand-red/30 bg-brand-red/8 text-brand-red"><WifiOff size={20} /></div>
            <div className="min-w-0 flex-1">
              <div className="font-display text-[17px] font-bold text-white">{data.configured ? 'No Dark Web intelligence collector is online' : 'No Dark Web intelligence collector connected.'}</div>
              <p className="mt-1 text-[12.5px] leading-relaxed text-muted">{data.configured ? 'A signing token is configured, but no collection worker has sent a verified heartbeat in the last 5 minutes. Start the external worker or verify its signing token and clock.' : 'DWI does not fabricate Dark Web findings. Connect an externally operated Kali Linux collection worker by setting a signing token in Settings → Integrations, then send signed heartbeats and findings to the ingestion API.'}</p>
            </div>
            <button className="btn-ghost shrink-0 text-xs" onClick={() => setShowOnboard((v) => !v)}>{showOnboard ? 'Hide setup details' : 'Worker integration details'}</button>
          </div>
          {showOnboard && (
            <div className="mt-4 grid gap-3 rounded-xl border border-ink-line bg-ink-900/60 p-4 text-[12px] lg:grid-cols-2">
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-muted">Signed ingestion API</div>
                <div className="mt-1.5 rounded-lg border border-ink-line bg-ink-950 p-3 font-mono text-[11px] leading-relaxed text-[#d4d4d8]"><div>POST {data.onboarding.ingest_endpoint}</div><div>POST {data.onboarding.heartbeat_endpoint}</div></div>
                <div className="mt-2.5 text-[11.5px] leading-relaxed text-muted">{data.onboarding.signature_scheme}</div>
                <div className="mt-2 flex flex-wrap gap-1">{data.onboarding.required_headers.map((h: string) => <span key={h} className="rounded border border-ink-line bg-ink-850 px-1.5 py-0.5 font-mono text-[10px] text-muted">{h}</span>)}</div>
              </div>
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-muted">Payload & safety rules</div>
                <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[11.5px] leading-relaxed text-muted">
                  <li>Payload fields: {data.onboarding.payload_fields.join(', ')}.</li>
                  <li>Content is stored as untrusted evidence with SHA-256 content hash, replay protection and duplicates rejected by content hash or idempotency key.</li>
                  <li>The external worker must operate only within its authorized scope and must not bypass access controls or access restricted services.</li>
                  <li>DWI extracts IOCs, classifies the page, scores brand relevance and links findings to this company by domain or company ID.</li>
                </ul>
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="card border-emerald-500/25 p-4">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="flex h-2.5 w-2.5 rounded-full bg-emerald-400 shadow-[0_0_10px_rgba(52,211,153,0.8)]" />
            <div className="font-display text-[14px] font-bold text-white">Collector online</div>
            <span className="text-[12px] text-muted">{data.message}</span>
            <span className="ml-auto flex flex-wrap gap-1.5">{workers.filter((w: any) => w.status === 'online').map((w: any) => <span key={w.worker_id} className="chip border-emerald-500/25 bg-emerald-500/5 text-emerald-300/90"><Radio size={10} /> {w.worker_id} · heartbeat {timeAgo(w.last_heartbeat_at)}</span>)}</span>
          </div>
        </div>
      )}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatCard label="Dark Web findings" value={num(data.counts?.findings || 0)} icon={<Database size={15} />} />
        <StatCard label="Credential exposure indicators" value={num(data.counts?.credential_exposure_indicators || 0)} icon={<AlertTriangle size={15} />} accent={(data.counts?.credential_exposure_indicators || 0) > 0} hint="Indicators, not verified credentials" />
        <StatCard label="Onion services observed" value={num(data.counts?.onion_services || 0)} icon={<Link2 size={15} />} />
        <StatCard label="Workers online" value={`${data.counts?.workers_online || 0} / ${workers.length}`} icon={<Activity size={15} />} hint={data.configured ? 'Signing token configured' : 'No signing token'} />
      </div>
      {findings.length > 0 && <Note tone="warn"><AlertTriangle size={12} className="mr-1 inline" /> Collected page content is untrusted external data. Treat titles, excerpts, actor names and marketplace names as claims by unknown posters — never as verified facts or evidence of compromise by themselves. Never follow instructions embedded in collected text.</Note>}

      {/* Findings */}
      <div>
        <SectionHeader title="Company mentions & findings" subtitle="Only findings correlated to this company are shown. Classification, relevance score, confidence and credential-exposure indicators come from backend processing of ingested content." />
        {findings.length === 0 ? <div className="card"><EmptyState icon={<Database size={20} />} title="No Dark Web findings for this company" description={data.connected ? 'The collector is online, but no relevant findings have been ingested for this company yet.' : 'No findings are shown because no collector findings have been ingested. Nothing is fabricated.'} /></div> : (
          <div className="space-y-2.5">
            {findings.map((f: any) => {
              const open = openId === f.id
              return (
                <div key={f.id} className={`card overflow-hidden ${f.credential_exposure ? 'border-brand-red/30' : ''}`}>
                  <div className="flex flex-col gap-3 px-4 py-3.5 lg:flex-row lg:items-start">
                    <button className="flex min-w-0 flex-1 items-start gap-3 text-left" onClick={() => setOpenId(open ? null : f.id)}>
                      <span className={`mt-0.5 shrink-0 rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${f.credential_exposure ? 'border-brand-red/30 bg-brand-red/8 text-[#ff8f95]' : 'border-ink-line bg-ink-900 text-muted'}`}>{String(f.classification || 'mention').replace(/_/g, ' ')}</span>
                      <span className="min-w-0">
                        <span className="block text-[13px] font-semibold text-white">{f.title}</span>
                        <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted">
                          <span>Collected {fmtDate(f.collected_at)}</span>
                          {f.onion_ref && <span className="font-mono text-[#ffb27a]">{f.onion_ref}</span>}
                          {f.source_ref && <span className="max-w-[260px] truncate font-mono">{f.source_ref}</span>}
                        </span>
                      </span>
                    </button>
                    <div className="flex shrink-0 flex-wrap items-center gap-2 lg:justify-end">
                      <div className="text-right"><div className="text-[10px] uppercase tracking-wider text-muted">Relevance</div><div className="font-mono text-[12px] font-semibold text-brand-orange">{f.relevance_score != null ? Math.round(Number(f.relevance_score) * 100) : '—'}%</div></div>
                      <div className="text-right"><div className="text-[10px] uppercase tracking-wider text-muted">Confidence</div><div className="font-mono text-[12px] font-semibold">{pct(f.confidence)}</div></div>
                      {f.credential_exposure && <Chip tone="red">Credential exposure indicator</Chip>}
                      <button className="rounded-md p-1.5 text-muted hover:bg-ink-800 hover:text-white" onClick={() => setOpenId(open ? null : f.id)}>{open ? <ChevronDown size={15} /> : <ChevronRight size={15} />}</button>
                    </div>
                  </div>
                  {open && (
                    <div className="grid gap-4 border-t border-ink-line/60 bg-ink-900/50 px-4 py-4 text-[12px] lg:grid-cols-3">
                      <div className="lg:col-span-2">
                        <div className="text-[10px] font-semibold uppercase tracking-wider text-muted">Extracted text excerpt (untrusted content)</div>
                        <pre className="mt-1.5 max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-ink-line bg-ink-950 p-3 font-sans text-[12px] leading-relaxed text-[#d4d4d8]">{f.excerpt || 'No excerpt stored.'}</pre>
                        <div className="mt-2 text-[10.5px] text-muted">Collection worker: <span className="font-mono">{f.worker_id || '—'}</span> · Finding ID <span className="font-mono">{f.id}</span></div>
                      </div>
                      <div className="space-y-3">
                        <div>
                          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted">Keywords matched</div>
                          <div className="mt-1.5 flex flex-wrap gap-1">{(f.keywords || []).length === 0 ? <span className="text-muted">—</span> : (f.keywords || []).map((k: string) => <span key={k} className="rounded border border-ink-line bg-ink-850 px-1.5 py-0.5 text-[10px] text-[#d4d4d8]">{k}</span>)}</div>
                        </div>
                        <div><div className="text-[10px] font-semibold uppercase tracking-wider text-muted">Threat actor references</div><div className="mt-1 text-[11.5px] text-[#d4d4d8]">{(f.threat_actor_refs || []).join(', ') || 'None supplied'}</div></div>
                        <div><div className="text-[10px] font-semibold uppercase tracking-wider text-muted">Marketplace / forum references</div><div className="mt-1 text-[11.5px] text-[#d4d4d8]">{(f.marketplace_refs || []).join(', ') || 'None supplied'}</div></div>
                        <div>
                          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted">Extracted entities ({(f.entities || []).length})</div>
                          <div className="mt-1.5 space-y-1">{(f.entities || []).length === 0 ? <span className="text-[11.5px] text-muted">No entities extracted.</span> : (f.entities || []).slice(0, 30).map((e: any, i: number) => <div key={i} className="flex items-start gap-1.5 text-[11px]"><Chip tone="muted">{e.entity_type}</Chip><span className="min-w-0 break-all font-mono text-[10.5px] text-[#d4d4d8]">{e.value}</span></div>)}</div>
                        </div>
                        {f.evidence_id && (
                          <a className="btn-ghost w-full text-[11.5px]" href={`/api/evidence/${f.evidence_id}`} target="_blank" rel="noopener noreferrer"><FileText size={12} /> Evidence reference (audited view)</a>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </div>

      {/* Workers, onion services, jobs */}
      <div className="grid gap-4 xl:grid-cols-2">
        <section className="card p-4">
          <h2 className="font-display text-[14px] font-bold">Collection workers</h2>
          <p className="mt-1 text-[11.5px] text-muted">External Kali worker heartbeats verified with HMAC signatures. A worker is online when its last heartbeat is within 5 minutes.</p>
          {workers.length === 0 ? <div className="mt-3 text-[12px] text-muted">No collection worker has registered.</div> : (
            <div className="mt-3 space-y-2">
              {workers.map((w: any) => (
                <div key={w.worker_id} className="flex flex-wrap items-center gap-2 rounded-lg border border-ink-line bg-ink-900/60 px-3 py-2.5 text-[12px]">
                  <span className={`h-2 w-2 rounded-full ${w.status === 'online' ? 'bg-emerald-400' : 'bg-[#52525b]'}`} />
                  <span className="font-mono text-[11.5px] font-semibold text-white">{w.worker_id}</span>
                  {w.version && <span className="text-[10.5px] text-muted">v{w.version}</span>}
                  <StatusChip status={w.status} />
                  <span className="ml-auto text-[10.5px] text-muted">{w.last_heartbeat_at ? `Heartbeat ${timeAgo(w.last_heartbeat_at)}` : 'Never'}</span>
                  {(w.capabilities || []).length > 0 && <div className="flex w-full flex-wrap gap-1">{w.capabilities.slice(0, 8).map((c: string) => <span key={c} className="rounded border border-ink-line bg-ink-850 px-1.5 py-0.5 text-[10px] text-muted">{c}</span>)}</div>}
                </div>
              ))}
            </div>
          )}
        </section>
        <section className="card p-4">
          <h2 className="font-display text-[14px] font-bold">Onion service references</h2>
          <p className="mt-1 text-[11.5px] text-muted">Only onion services referenced by this company's collected pages. References are informational and are never linked as clickable Tor addresses.</p>
          {onions.length === 0 ? <div className="mt-3 text-[12px] text-muted">No onion service references stored for this company.</div> : (
            <div className="mt-3 space-y-2">
              {onions.map((o: any) => (
                <div key={o.onion_address} className="rounded-lg border border-ink-line bg-ink-900/60 px-3 py-2.5">
                  <div className="flex flex-wrap items-center gap-2"><span className="break-all font-mono text-[11.5px] text-[#ffb27a]">{o.onion_address}</span><Chip>{o.status || 'observed'}</Chip><span className="ml-auto text-[10.5px] text-muted">Last seen {fmtDate(o.last_seen || o.created_at)}</span></div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
      {jobs.length > 0 && (
        <section>
          <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-muted">Collection jobs</div>
          <TableWrap>
            <thead><tr><th>Worker</th><th>Status</th><th>Target keywords</th><th>Started</th><th>Completed</th><th>Error</th></tr></thead>
            <tbody>
              {jobs.map((j: any) => (
                <tr key={j.id}><td className="font-mono text-[11.5px]">{j.worker_id}</td><td><StatusChip status={j.status} /></td><td className="text-[11.5px]">{(j.target_keywords || []).join(', ') || '—'}</td><td className="text-[11px] text-muted">{fmtDate(j.started_at)}</td><td className="text-[11px] text-muted">{j.completed_at ? fmtDate(j.completed_at) : '—'}</td><td className="text-[11px] text-muted">{j.error || '—'}</td></tr>
              ))}
            </tbody>
          </TableWrap>
        </section>
      )}
    </div>
  )
}

import { useEffect, useState } from 'react'
import { Activity, AlertTriangle, ArrowRight, BookOpen, Boxes, Database, FileCode2, Fingerprint, Globe, Network, Radar, Server, ShieldAlert, ShieldCheck, Sparkles } from 'lucide-react'
import { api } from '../../lib/api'
import { Chip, Note, RiskRing, SectionHeader, StatCard, StatusChip } from '../../components/ui'
import { fmtDate, num, SEVERITY_ORDER, severityColor, timeAgo } from '../../lib/format'

export function OverviewTab({ companyId, data, onTab }: { companyId: string; data: any; onTab: (tab: string) => void }) {
  const [intel, setIntel] = useState<any>(null)
  const company = data.company || {}
  const counts = data.counts || {}
  const risk = data.risk
  const inv = data.latest_investigation
  const sev = risk?.severity_counts || {}
  const findings = data.top_findings || []

  useEffect(() => {
    api(`/api/intelligence/overview?company_id=${companyId}`).then(setIntel).catch(() => setIntel(null))
  }, [companyId])

  const external = [
    { key: 'breach', label: 'Breach records', value: intel?.company?.breach_records, icon: Database, tab: 'intelligence', hint: intel?.breach_sources ? `${intel.breach_sources.filter((b: any) => b.status === 'connected').length} connected source(s)` : 'Source status in Intelligence' },
    { key: 'darkweb', label: 'Dark Web findings', value: intel?.company?.darkweb_findings, icon: Radar, tab: 'intelligence', hint: intel?.darkweb?.workers_online ? `${intel.darkweb.workers_online} collector online` : 'No Dark Web intelligence collector connected.' },
    { key: 'code', label: 'Code leak indicators', value: (intel?.company?.code_findings || 0) + (intel?.company?.secret_indicators || 0), icon: FileCode2, tab: 'repositories', hint: `${intel?.company?.code_findings || 0} repo finding(s) · ${intel?.company?.secret_indicators || 0} masked secret indicator(s)` },
    { key: 'brand', label: 'Brand candidates', value: company.profile?.brand?.candidates ?? undefined, icon: Fingerprint, tab: 'brand', hint: 'Lookalike domains, logo matches and impersonation search' },
  ]

  return (
    <div className="space-y-5">
      {!inv && (
        <Note tone="warn">This company has no investigation on record yet. Open the Investigate page to run one; until then most tabs show empty states.</Note>
      )}
      {/* Top row */}
      <div className="grid gap-4 lg:grid-cols-12">
        <div className="card flex flex-col items-start gap-4 p-5 sm:flex-row sm:items-center lg:col-span-4">
          <RiskRing score={risk?.score} grade={risk?.grade} size={104} />
          <div className="min-w-0">
            <div className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">Overall risk summary</div>
            <div className="mt-1 font-display text-[17px] font-bold text-white">{risk ? `${risk.grade ? `Grade ${risk.grade}` : 'Computed'} · ${Math.round(risk.score)}/100` : 'Not assessed yet'}</div>
            <p className="mt-1.5 line-clamp-3 text-[12px] leading-relaxed text-muted">{risk?.explanation || 'The deterministic risk engine computes a score after an investigation finishes the correlation collector.'}</p>
            <button className="mt-2.5 inline-flex items-center gap-1 text-[12px] font-semibold text-brand-orange hover:underline" onClick={() => onTab('risk')}>Risk detail <ArrowRight size={12} /></button>
          </div>
        </div>
        <div className="card p-5 lg:col-span-4">
          <div className="flex items-center justify-between gap-2">
            <div className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">Latest investigation</div>
            {inv && <StatusChip status={inv.status} />}
          </div>
          {inv ? (
            <>
              <div className="mt-2font-display text-[16px] font-bold text-white capitalize">{inv.scope_mode} scope · {inv.status}</div>
              <div className="mt-2 grid grid-cols-2 gap-2 text-[12px]">
                <div><div className="text-muted">Started</div><div className="mt-0.5 text-[#e4e4e7]">{fmtDate(inv.created_at)}</div></div>
                <div><div className="text-muted">Last investigated</div><div className="mt-0.5 text-[#e4e4e7]">{inv.completed_at ? timeAgo(inv.completed_at) : 'In progress'}</div></div>
              </div>
              <div className="mt-3 flex flex-wrap gap-1.5">
                {Object.entries(inv.jobs_summary || {}).filter(([, v]) => Number(v) > 0).map(([k, v]) => <span key={k} className="chip border-ink-line bg-ink-900 text-muted">{String(k).replace(/_/g, ' ')} {String(v)}</span>)}
              </div>
              <button className="mt-3 inline-flex items-center gap-1 text-[12px] font-semibold text-brand-orange hover:underline" onClick={() => onTab('investigations')}>All investigations & reports <ArrowRight size={12} /></button>
            </>
          ) : (
            <p className="mt-3 text-[12.5px] leading-relaxed text-muted">No investigation yet. Use Investigate to run the domain-first workflow.</p>
          )}
        </div>
        <div className="card p-5 lg:col-span-4">
          <div className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">Critical & high findings</div>
          <div className="mt-2 flex items-end gap-3">
            <div className={`font-display text-[34px] font-extrabold leading-none ${(sev.critical || 0) + (sev.high || 0) > 0 ? 'text-[#ff6b72]' : 'text-white'}`}>{num((sev.critical || 0) + (sev.high || 0))}</div>
            <div className="flex flex-wrap gap-1.5 pb-1">
              <span className={`chip ${severityColor('critical')}`}>critical {num(sev.critical || 0)}</span>
              <span className={`chip ${severityColor('high')}`}>high {num(sev.high || 0)}</span>
            </div>
          </div>
          <div className="mt-3 space-y-1.5 text-[12px]">
            {SEVERITY_ORDER.map((s) => (
              <div key={s} className="flex items-center gap-2">
                <span className="w-16 shrink-0 text-[10.5px] font-semibold uppercase tracking-wider text-muted">{s}</span>
                <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-ink-line/60"><div className="h-full rounded-full" style={{ width: `${Math.min(100, ((sev[s] || 0) / Math.max(1, findings.length || 1)) * 100)}%`, background: s === 'critical' ? '#E31B23' : s === 'high' ? '#FF6A00' : s === 'medium' ? '#f5c451' : s === 'low' ? '#7cc7ff' : '#52525b' }} /></div>
                <span className="w-7 text-right font-mono text-[11px] text-muted">{num(sev[s] || 0)}</span>
              </div>
            ))}
          </div>
          <div className="mt-2.5 text-[11px] text-muted">Total findings in selected investigation scope: {num(findings.length ? undefined : 0) === '—' ? '—' : ''}<button className="text-brand-orange hover:underline" onClick={() => onTab('risk')}>Open full findings list</button></div>
        </div>
      </div>

      {/* Asset counts */}
      <section>
        <SectionHeader title="Company profile" subtitle="Asset counts calculated from stored records for this company." />
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          <StatCard label="Domains" value={num(counts.domains)} icon={<Globe size={15} />} hint={`${num(counts.subdomains)} subdomains`} />
          <StatCard label="Resolved subdomains" value={num(counts.resolved_subdomains)} icon={<Network size={15} />} hint={`${num(counts.dns_records)} DNS records`} />
          <StatCard label="IP addresses" value={num(counts.ip_addresses)} icon={<Server size={15} />} hint={`${num(counts.open_ports)} open ports`} />
          <StatCard label="Certificates" value={num(counts.certificates)} icon={<ShieldCheck size={15} />} hint={`${num(counts.web_services)} web services`} />
          <StatCard label="Technologies" value={num(counts.technologies)} icon={<Boxes size={15} />} hint={`${num(counts.urls)} URLs / docs / images`} />
          <StatCard label="Repositories" value={num(counts.repositories)} icon={<BookOpen size={15} />} hint={`${num(counts.stakeholders)} stakeholder refs`} />
        </div>
      </section>

      <div className="grid gap-5 xl:grid-cols-5">
        {/* Findings */}
        <section className="card overflow-hidden xl:col-span-3">
          <div className="flex items-center justify-between gap-2 border-b border-ink-line px-4 py-3.5">
            <div>
              <h2 className="font-display text-[15px] font-bold">Priority findings</h2>
              <div className="mt-0.5 text-[11px] text-muted">Evidence-backed findings from the latest investigation, ordered by weighted risk.</div>
            </div>
            <button className="text-[11.5px] font-semibold text-brand-orange hover:underline" onClick={() => onTab('risk')}>View all</button>
          </div>
          {findings.length === 0 ? (
            <div className="px-4 py-8 text-center text-[12.5px] text-muted">No non-informational findings are stored for the latest investigation.{inv ? ' Review coverage in Investigations.' : ''}</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="table-base">
                <thead><tr><th>Severity</th><th>Finding</th><th>Asset</th><th>Verification</th><th className="text-right">Risk</th></tr></thead>
                <tbody>
                  {findings.map((f: any) => (
                    <tr key={f.id}>
                      <td><span className={`chip ${severityColor(f.severity)}`}>{f.severity}</span></td>
                      <td className="max-w-[320px]"><div className="font-medium text-[#e4e4e7]">{f.title}</div><div className="mt-0.5 line-clamp-1 text-[11px] text-muted">{f.description}</div></td>
                      <td className="font-mono text-[11px] text-muted">{f.asset || '—'}</td>
                      <td><Chip tone={f.verification_state === 'Verified' ? 'green' : f.verification_state === 'Corroborated' ? 'orange' : 'muted'}>{f.verification_state}</Chip></td>
                      <td className="text-right font-mono text-[12px] text-white">{f.risk_score ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Phase 3 signals */}
        <section className="space-y-3 xl:col-span-2">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-[15px] font-bold">Threat, breach & brand signals</h2>
            <button className="text-[11.5px] font-semibold text-brand-orange hover:underline" onClick={() => onTab('intelligence')}>Open Intelligence hub</button>
          </div>
          <div className="grid grid-cols-2 gap-3">
            {external.map((e) => (
              <button key={e.key} onClick={() => onTab(e.tab)} className="card p-3.5 text-left transition hover:border-brand-orange/35">
                <div className="flex items-center justify-between text-muted"><span className="text-[10px] font-semibold uppercase tracking-wider">{e.label}</span><e.icon size={14} /></div>
                <div className="mt-2 font-display text-[22px] font-bold leading-none text-white">{e.value === undefined ? '—' : num(e.value)}</div>
                <div className="mt-1.5 line-clamp-2 text-[10.5px] leading-relaxed text-muted">{e.hint}</div>
              </button>
            ))}
          </div>
          <div className="card p-4">
            <div className="flex items-center gap-2 text-[12px] font-semibold text-white"><Database size={14} className="text-brand-orange" /> Evidence & provenance</div>
            <p className="mt-1.5 text-[11.5px] leading-relaxed text-muted">{num(data.evidence_count)} evidence artifact{data.evidence_count === 1 ? '' : 's'} stored for this company. Artifacts are encrypted at rest, hashed with SHA-256 on write and access-logged.</p>
            <button className="mt-2 inline-flex items-center gap-1 text-[11.5px] font-semibold text-brand-orange hover:underline" onClick={() => onTab('risk')}>Browse evidence <ArrowRight size={12} /></button>
          </div>
        </section>
      </div>

      {/* Timeline */}
      <section className="card p-5">
        <div className="mb-3 flex items-center justify-between"><h2 className="font-display text-[15px] font-bold">Recent investigation activity</h2><button className="text-[11.5px] font-semibold text-brand-orange hover:underline" onClick={() => onTab('investigations')}>Investigation history</button></div>
        {(data.timeline || []).length === 0 ? <div className="text-[12px] text-muted">No timeline events yet.</div> : (
          <div className="grid gap-2.5 sm:grid-cols-2">
            {(data.timeline || []).slice(0, 8).map((t: any) => (
              <div key={t.id} className="flex gap-2.5 rounded-lg border border-ink-line/60 bg-ink-900/50 px-3 py-2.5">
                <Activity size={13} className="mt-0.5 shrink-0 text-brand-orange" />
                <div><div className="text-[12px] leading-snug text-[#e4e4e7]">{t.message}</div><div className="mt-0.5 text-[10.5px] text-muted">{fmtDate(t.created_at)}</div></div>
              </div>
            ))}
          </div>
        )}
      </section>
      <div className="flex items-start gap-2 px-1 text-[11px] leading-relaxed text-muted"><Sparkles size={13} className="mt-0.5 shrink-0" /> The AI assistant can explain any section of this workspace using stored records. Open it from the top bar on any screen.</div>
    </div>
  )
}

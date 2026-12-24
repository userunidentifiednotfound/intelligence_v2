import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { AlertTriangle, ArrowRight, Building2, Crosshair, Download, Globe, RefreshCw, Search, ShieldAlert } from 'lucide-react'
import { useCompanies } from '../context/CompanyContext'
import { EmptyState, Loading, RiskRing, SectionHeader, StatusChip } from '../components/ui'
import { timeAgo, num } from '../lib/format'

export default function Companies() {
  const { companies, loading, refresh } = useCompanies()
  const [q, setQ] = useState('')
  const [menuFor, setMenuFor] = useState<string | null>(null)
  useEffect(() => { refresh() }, [refresh])
  useEffect(() => {
    const close = () => setMenuFor(null)
    window.addEventListener('click', close)
    return () => window.removeEventListener('click', close)
  }, [])
  const navigate = useNavigate()

  const filtered = useMemo(() => {
    const term = q.trim().toLowerCase()
    if (!term) return companies
    return companies.filter((c) => c.name.toLowerCase().includes(term) || c.primary_domain.toLowerCase().includes(term) || (c.tenant_name || '').toLowerCase().includes(term))
  }, [companies, q])

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Companies"
        subtitle="Every company workspace your role can access. Each profile is built from stored, evidence-backed investigations."
        actions={
          <>
            <button className="btn-ghost text-xs" onClick={() => refresh()}><RefreshCw size={13} /> Refresh</button>
            <Link to="/" className="btn-primary text-xs"><Crosshair size={14} /> Investigate a domain</Link>
          </>
        }
      />
      <div className="relative max-w-md">
        <Search size={15} className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-muted" />
        <input className="input pl-10" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search by company name, domain or workspace…" />
      </div>

      {loading ? <Loading label="Loading company workspaces…" /> : filtered.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={<Building2 size={20} />}
            title={companies.length === 0 ? 'No company workspaces yet' : 'No companies match your search'}
            description={companies.length === 0 ? 'Enter a primary domain in Investigate. DWI validates it, runs the collectors and creates a company workspace automatically.' : 'Try a different name or domain.'}
            action={companies.length === 0 ? <Link to="/" className="btn-primary text-xs"><Crosshair size={14} /> Start an investigation</Link> : undefined}
          />
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {filtered.map((c) => {
            const inv = c.latest_investigation
            const counts = c.counts || {}
            const assetSum = (counts.domains || 0) + (counts.subdomains || 0) + (counts.ip_addresses || 0) + (counts.certificates || 0) + (counts.technologies || 0) + (counts.repositories || 0)
            return (
              <div
                key={c.id}
                role="button"
                tabIndex={0}
                onClick={() => navigate(`/companies/${c.id}`)}
                onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') navigate(`/companies/${c.id}`) }}
                className="card group relative cursor-pointer p-5 text-left transition hover:border-brand-orange/35 hover:bg-ink-850"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-3">
                    {c.logo?.image_url ? (
                      <div className="flex h-11 w-11 shrink-0 items-center justify-center overflow-hidden rounded-xl border border-ink-line bg-white p-1.5 shadow-inner">
                        <img src={c.logo.image_url} alt={`${c.name} logo`} className="max-h-full max-w-full object-contain" />
                      </div>
                    ) : (
                      <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-ink-line bg-ink-900 font-display text-[15px] font-bold text-brand-orange">{c.name.slice(0, 2).toUpperCase()}</div>
                    )}
                    <div className="min-w-0">
                      <div className="truncate font-display text-[16px] font-bold text-white group-hover:text-brand-orange">{c.name}</div>
                      <div className="mt-0.5 flex items-center gap-1.5 truncate font-mono text-[11.5px] text-muted"><Globe size={11} className="shrink-0" />{c.primary_domain}</div>
                    </div>
                  </div>
                  <RiskRing score={inv?.risk_score} grade={inv?.risk_grade} size={62} label={false} />
                </div>
                {c.tenant_name && <div className="mt-2.5 inline-flex items-center gap-1 rounded-md border border-ink-line bg-ink-900/70 px-2 py-0.5 text-[10.5px] text-muted"><Building2 size={10} /> {c.tenant_name}</div>}
                <div className="mt-4 grid grid-cols-3 gap-2">
                  <div className="rounded-lg border border-ink-line/60 bg-ink-900/50 px-2.5 py-2"><div className="font-display text-[16px] font-bold leading-none">{num(assetSum)}</div><div className="mt-1 text-[9.5px] font-semibold uppercase tracking-wider text-muted">Assets tracked</div></div>
                  <div className="rounded-lg border border-ink-line/60 bg-ink-900/50 px-2.5 py-2"><div className="font-display text-[16px] font-bold leading-none">{num(inv?.findings_count || 0)}</div><div className="mt-1 text-[9.5px] font-semibold uppercase tracking-wider text-muted">Findings</div></div>
                  <div className={`rounded-lg border px-2.5 py-2 ${(inv?.critical_high_findings || 0) > 0 ? 'border-brand-red/30 bg-brand-red/8' : 'border-ink-line/60 bg-ink-900/50'}`}><div className={`font-display text-[16px] font-bold leading-none ${(inv?.critical_high_findings || 0) > 0 ? 'text-[#ff6b72]' : ''}`}>{num(inv?.critical_high_findings || 0)}</div><div className="mt-1 text-[9.5px] font-semibold uppercase tracking-wider text-muted">Critical / high</div></div>
                </div>
                <div className="mt-4 flex items-center justify-between gap-2 border-t border-ink-line/60 pt-3">
                  <div className="flex items-center gap-2">
                    {inv ? <><StatusChip status={inv.status} /><span className="text-[11px] text-muted">{timeAgo(inv.created_at)}</span></> : <span className="text-[11.5px] text-muted">No investigation yet</span>}
                  </div>
                  <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
                    <div className="relative">
                      <button
                        type="button"
                        className="btn-ghost px-2 py-1 text-[11px]"
                        title={`Download ${c.name} report`}
                        onClick={() => setMenuFor(menuFor === c.id ? null : c.id)}
                      >
                        <Download size={12} /> Download
                      </button>
                      {menuFor === c.id && (
                        <div className="absolute bottom-full right-0 z-30 mb-1 w-44 rounded-lg border border-ink-line bg-ink-850 p-1 shadow-xl">
                          <a className="flex items-center justify-between rounded-md px-2.5 py-1.5 text-[11.5px] text-white/85 hover:bg-ink-800" href={`/api/companies/${c.id}/export?format=pdf`}>PDF <span className="text-[10px] text-muted">.pdf</span></a>
                          <a className="flex items-center justify-between rounded-md px-2.5 py-1.5 text-[11.5px] text-white/85 hover:bg-ink-800" href={`/api/companies/${c.id}/export?format=html`}>HTML <span className="text-[10px] text-muted">.html</span></a>
                          <a className="flex items-center justify-between rounded-md px-2.5 py-1.5 text-[11.5px] text-white/85 hover:bg-ink-800" href={`/api/companies/${c.id}/export?format=docx`}>Word <span className="text-[10px] text-muted">.docx</span></a>
                        </div>
                      )}
                    </div>
                    <span className="inline-flex items-center gap-1 text-[11.5px] font-semibold text-brand-orange">Open workspace <ArrowRight size={13} /></span>
                  </div>
                </div>
                {(inv?.critical_high_findings || 0) > 0 && <AlertTriangle size={13} className="absolute right-4 top-4 hidden" />}
              </div>
            )
          })}
        </div>
      )}
      <div className="flex items-center gap-2 text-[11px] text-muted"><ShieldAlert size={13} /> Tenant isolation is enforced by role-scoped API queries and PostgreSQL row-level security. Cross-tenant visibility is limited to authorized DWI roles.</div>
    </div>
  )
}

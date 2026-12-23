import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { AlertTriangle, ArrowRight, Database, FileCode2, Fingerprint, Globe, Radar, RefreshCw, Radar as RadarIcon, Search, ShieldAlert, ShieldCheck, Wifi, WifiOff } from 'lucide-react'
import { api, errorText } from '../lib/api'
import { useCompanies } from '../context/CompanyContext'
import { Chip, Loading, Note, SectionHeader, StatCard, StatusChip } from '../components/ui'
import { num, timeAgo } from '../lib/format'
import { SourcesPanel } from './intelligence/SourcesPanel'
import { IocPanel } from './intelligence/IocPanel'
import { BreachPanel } from './intelligence/BreachPanel'
import { DarkWebPanel } from './intelligence/DarkWebPanel'
import { CodeLeakPanel } from './intelligence/CodeLeakPanel'

const TABS = [
  { key: 'sources', label: 'Open Sources & Feeds', icon: Radar },
  { key: 'ioc', label: 'IOC Enrichment', icon: Search },
  { key: 'breach', label: 'Breach Intelligence', icon: Database },
  { key: 'darkweb', label: 'Dark Web Intelligence', icon: RadarIcon },
  { key: 'code', label: 'Code Leak Intelligence', icon: FileCode2 },
  { key: 'domain', label: 'Domain Intelligence', icon: Globe },
]

export default function Intelligence() {
  const [params, setParams] = useSearchParams()
  const navigate = useNavigate()
  const { companies, activeCompanyId, setActiveCompanyId, activeCompany } = useCompanies()
  const tabParam = params.get('tab') || 'sources'
  const [tab, setTab] = useState(TABS.some((t) => t.key === tabParam) ? tabParam : 'sources')
  const [overview, setOverview] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadOverview = useCallback(async () => {
    setError(null)
    try {
      const q = activeCompanyId ? `?company_id=${activeCompanyId}` : ''
      const res = await api(`/api/intelligence/overview${q}`)
      setOverview(res)
    } catch (e) { setError(errorText(e)) } finally { setLoading(false) }
  }, [activeCompanyId])

  useEffect(() => { loadOverview() }, [loadOverview])
  useEffect(() => {
    const qTab = params.get('tab')
    if (qTab && TABS.some((t) => t.key === qTab)) setTab(qTab)
    const qCompany = params.get('company_id')
    if (qCompany) { setActiveCompanyId(qCompany); const next = new URLSearchParams(params); next.delete('company_id'); setParams(next, { replace: true }) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params])

  const selectTab = (k: string) => {
    setTab(k)
    const next = new URLSearchParams(params); next.set('tab', k); setParams(next, { replace: true })
  }

  const summary = overview?.summary
  const dw = overview?.darkweb

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Intelligence"
        subtitle="One Threat Intelligence Hub for open sources, IOC enrichment, breach exposure, Dark Web findings and code leaks. Every status is a real backend connection state."
        actions={
          <>
            {companies.length > 0 && (
              <select className="input w-auto max-w-[280px] py-2 text-[12.5px]" value={activeCompanyId || ''} onChange={(e) => setActiveCompanyId(e.target.value || null)} aria-label="Company context">
                <option value="">No company context</option>
                {companies.map((c) => <option key={c.id} value={c.id}>{c.name} — {c.primary_domain}</option>)}
              </select>
            )}
            <button className="btn-ghost text-xs" onClick={() => { setLoading(true); loadOverview() }}><RefreshCw size={13} /> Refresh status</button>
          </>
        }
      />

      {/* Status strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Connected sources" value={summary ? num(summary.connected) : '—'} icon={<Wifi size={15} />} hint={summary ? `of ${summary.total} providers` : ''} />
        <StatCard label="Needs API keys" value={summary ? num(summary.not_configured) : '—'} icon={<AlertTriangle size={15} />} hint="Configure in Settings" />
        <StatCard label="Untested / waiting" value={summary ? num(summary.untested) : '—'} icon={<RefreshCw size={15} />} />
        <StatCard label="Provider errors" value={summary ? num(summary.error) : '—'} icon={<ShieldAlert size={15} />} accent={(summary?.error || 0) > 0} />
        <button onClick={() => selectTab('darkweb')} className="card p-4 text-left transition hover:border-brand-orange/35">
          <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-[0.12em] text-muted"><span>Dark Web collector</span>{dw?.workers_online ? <Wifi size={14} className="text-emerald-400" /> : <WifiOff size={14} />}</div>
          <div className={`mt-2 font-display text-[16px] font-bold ${dw?.workers_online && dw?.configured ? 'text-emerald-300' : 'text-white'}`}>{dw?.workers_online && dw?.configured ? 'Online' : 'Not connected'}</div>
          <div className="mt-1 text-[10.5px] text-muted">{dw?.workers_online || 0} worker(s) online</div>
        </button>
        <button onClick={() => selectTab('breach')} className="card p-4 text-left transition hover:border-brand-orange/35">
          <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-[0.12em] text-muted"><span>Company exposure</span><Fingerprint size={14} /></div>
          <div className="mt-2 font-display text-[16px] font-bold text-white">{overview?.company ? `${num(overview.company.breach_records)} breach · ${num(overview.company.darkweb_findings)} dark web` : 'No company'}</div>
          <div className="mt-1 text-[10.5px] text-muted">{overview?.company ? `${activeCompany?.name || overview.company.name} · ${num(overview.company.code_findings)} code findings` : 'Select a company for scoped counts'}</div>
        </button>
      </div>
      {error && <Note tone="danger">{error}</Note>}

      {/* Category tabs */}
      <div className="sticky top-[58px] z-10 rounded-xl border border-ink-line/70 bg-ink-900/90 px-1.5 py-1.5 backdrop-blur-xl">
        <div className="flex gap-0.5 overflow-x-auto">
          {TABS.map((t) => (
            <button key={t.key} onClick={() => selectTab(t.key)} className={`tab ${tab === t.key ? 'tab-active' : ''}`}><t.icon size={14} /> {t.label}</button>
          ))}
        </div>
      </div>

      {loading && !overview ? <Loading label="Loading intelligence hub…" /> : (
        <>
          {tab === 'sources' && <SourcesPanel overview={overview} loading={loading} />}
          {tab === 'ioc' && <IocPanel companyId={activeCompanyId} canEnrich={true} companyName={activeCompany?.name || null} />}
          {tab === 'breach' && (activeCompanyId ? <BreachPanel companyId={activeCompanyId} companyName={activeCompany?.name || ''} sources={overview?.breach_sources || []} onChanged={loadOverview} /> : <NoCompany onGoSources={() => selectTab('sources')} />)}
          {tab === 'darkweb' && (activeCompanyId ? <DarkWebPanel companyId={activeCompanyId} onChanged={loadOverview} /> : <NoCompany onGoSources={() => selectTab('sources')} />)}
          {tab === 'code' && (activeCompanyId ? <CodeLeakPanel companyId={activeCompanyId} onChanged={loadOverview} /> : <NoCompany onGoSources={() => selectTab('sources')} />)}
          {tab === 'domain' && <DomainPanel companyId={activeCompanyId} companyName={activeCompany?.name || null} onOpen={(t) => activeCompanyId && navigate(`/companies/${activeCompanyId}?tab=${t}`)} onGoSources={() => selectTab('sources')} />}
        </>
      )}
      <div className="flex items-start gap-2 px-1 text-[11px] leading-relaxed text-muted"><ShieldCheck size={13} className="mt-0.5 shrink-0" /> Provider results are stored separately with timestamps and sources. Conflicting provider signals are never merged into a conclusion. Empty states are honest — DWI does not fill gaps with fabricated intelligence.</div>
    </div>
  )
}

function NoCompany({ onGoSources }: { onGoSources: () => void }) {
  return (
    <div className="card p-8 text-center">
      <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-ink-line bg-ink-900 text-muted"><Database size={21} /></div>
      <h2 className="mt-4 font-display text-[17px] font-bold">Select a company context</h2>
      <p className="mx-auto mt-2 max-w-md text-[12.5px] leading-relaxed text-muted">Breach records, Dark Web findings and code leak results are organization-scoped. Choose a company in the selector above, or open a company workspace first. Open-source provider status is always available.</p>
      <div className="mt-4 flex flex-wrap justify-center gap-2"><button className="btn-ghost text-xs" onClick={onGoSources}>View source connectivity</button><Link to="/" className="btn-primary text-xs">Investigate a domain</Link></div>
    </div>
  )
}

function DomainPanel({ companyId, companyName, onOpen, onGoSources }: { companyId: string | null; companyName: string | null; onOpen: (tab: string) => void; onGoSources: () => void }) {
  if (!companyId) return <NoCompany onGoSources={onGoSources} />
  const cards = [
    { tab: 'domains', label: 'Domains & subdomains', text: 'Primary registration data, DNS resolution status, discovered subdomains, IP addresses and verification states.', icon: Globe },
    { tab: 'infrastructure', label: 'Infrastructure & web status', text: 'ASN, hosting, reverse DNS, geolocation, HTTP/HTTPS probes, TLS and security-header gaps.', icon: Wifi },
    { tab: 'dns', label: 'DNS records', text: 'A, AAAA, CNAME, MX, NS, TXT, SOA, CAA and PTR records with TTL and resolver provenance.', icon: Radar },
    { tab: 'certificates', label: 'Certificates', text: 'Certificate Transparency records, SAN domains, issuer, validity and expiry windows.', icon: ShieldCheck },
    { tab: 'vulnerabilities', label: 'Vulnerabilities', text: 'Version-aware CVE matches with CVSS, CISA KEV, CWE, confidence and validation state.', icon: ShieldAlert },
    { tab: 'cve-tree', label: 'CVE Tree', text: 'Trace asset → technology → product/version → CPE → CVE → CVSS/KEV → evidence → risk.', icon: Fingerprint },
  ]
  return (
    <div className="space-y-4">
      <SectionHeader title="Domain intelligence" subtitle={`Domain-first attack surface data for ${companyName || 'the selected company'} lives in its company workspace. Jump directly to the relevant tab.`} />
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {cards.map((c) => (
          <button key={c.tab} onClick={() => onOpen(c.tab)} className="card group p-4 text-left transition hover:border-brand-orange/35 hover:bg-ink-850">
            <div className="flex items-center justify-between"><div className="flex h-9 w-9 items-center justify-center rounded-lg border border-ink-line bg-ink-900 text-brand-orange"><c.icon size={16} /></div><ArrowRight size={15} className="text-muted transition group-hover:translate-x-0.5 group-hover:text-brand-orange" /></div>
            <div className="mt-3 font-display text-[14px] font-bold text-white">{c.label}</div>
            <p className="mt-1 text-[12px] leading-relaxed text-muted">{c.text}</p>
          </button>
        ))}
      </div>
      <Note tone="info">Domain intelligence is collected only by investigations for the company. Open the company workspace to run or retry collectors.</Note>
    </div>
  )
}

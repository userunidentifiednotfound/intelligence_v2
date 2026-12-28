import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { AlertTriangle, ArrowLeft, Building2, Crosshair, FileText, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react'
import { api, errorText } from '../lib/api'
import { useCompanies } from '../context/CompanyContext'
import { useAuth } from '../context/AuthContext'
import { ErrorState, Loading, Note, RiskRing, StatusChip } from '../components/ui'
import { fmtDate, num, timeAgo } from '../lib/format'
import { ReportsDrawer } from '../components/ReportsDrawer'
import { EvidenceDrawer } from '../components/EvidenceDrawer'
import { OverviewTab } from './workspace/OverviewTab'
import { CertificatesTab, DnsTab, DomainsTab, InfrastructureTab, RepositoriesTab, StakeholdersTab, TechIntelTab, TechnologyTab, UrlsTab, VulnerabilitiesTab } from './workspace/AssetTabs'
import { CveTreeTab } from './workspace/CveTreeTab'
import { BrandTab } from './workspace/BrandTab'
import { ExposureTab } from './workspace/ExposureTab'
import { LogoProtectionTab } from './workspace/LogoProtectionTab'
import { AssetGraphTab, ThreatMapTab } from './workspace/GraphTabs'
import { InvestigationsTab } from './workspace/InvestigationsTab'
import { RiskTab } from './workspace/RiskTab'

const TABS = [
  { key: 'overview', label: 'Overview' },
  { key: 'domains', label: 'Domains', countKey: 'subdomains' },
  { key: 'infrastructure', label: 'Infrastructure', countKey: 'ip_addresses' },
  { key: 'dns', label: 'DNS', countKey: 'dns_records' },
  { key: 'certificates', label: 'Certificates', countKey: 'certificates' },
  { key: 'technology', label: 'Technology', countKey: 'technologies' },
  { key: 'tech-intel', label: 'Tech Intel' },
  { key: 'repositories', label: 'Repositories', countKey: 'repositories' },
  { key: 'vulnerabilities', label: 'Vulnerabilities' },
  { key: 'cve-tree', label: 'CVE Tree' },
  { key: 'urls', label: 'URLs & Sitemap', countKey: 'urls' },
  { key: 'exposure', label: 'Public Exposure', countKey: 'exposure' },
  { key: 'logos', label: 'Logo Protection', countKey: 'logo_matches' },
  { key: 'stakeholders', label: 'Stakeholders', countKey: 'stakeholders' },
  { key: 'brand', label: 'Brand Intelligence' },
  { key: 'assets', label: 'Assets' },
  { key: 'threat-map', label: 'Threat Map' },
  { key: 'investigations', label: 'Investigations' },
  { key: 'risk', label: 'Risk' },
] as const

const ENDPOINTS: Record<string, string> = {
  overview: 'overview', domains: 'domains', infrastructure: 'infrastructure', dns: 'dns', certificates: 'certificates',
  technology: 'technology', 'tech-intel': 'tech-intel', repositories: 'repositories', vulnerabilities: 'vulnerabilities',
  'cve-tree': 'cve-tree', urls: 'urls', exposure: 'exposure', logos: 'logo-protection', stakeholders: 'stakeholders', brand: 'brand', assets: 'asset-graph',
  'threat-map': 'threat-map', investigations: 'investigations', risk: 'risk',
}

export default function CompanyWorkspace() {
  const { id } = useParams()
  const [params, setParams] = useSearchParams()
  const navigate = useNavigate()
  const { setActiveCompanyId, refresh: refreshCompanies } = useCompanies()
  const { can } = useAuth()
  const initialTab = (params.get('tab') || 'overview') as string
  const [tab, setTab] = useState<string>(TABS.some((t) => t.key === initialTab) ? initialTab : 'overview')
  const [company, setCompany] = useState<any>(null)
  const [data, setData] = useState<any>(null)
  const [dataTab, setDataTab] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [tabLoading, setTabLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [tabError, setTabError] = useState<string | null>(null)
  const [reportsOpen, setReportsOpen] = useState(params.get('reports') === '1')
  const [evidenceId, setEvidenceId] = useState<string | null>(null)
  const reqSeq = useRef(0)

  useEffect(() => {
    if (id) setActiveCompanyId(id)
  }, [id, setActiveCompanyId])

  useEffect(() => {
    const qTab = params.get('tab')
    if (qTab && TABS.some((t) => t.key === qTab) && qTab !== tab) setTab(qTab)
    if (params.get('reports') === '1') { setReportsOpen(true); const next = new URLSearchParams(params); next.delete('reports'); setParams(next, { replace: true }) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params])

  const loadCompany = useCallback(async () => {
    if (!id) return
    try { setCompany(await api(`/api/companies/${id}`)) } catch (e) { if (!company) setError(errorText(e)) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id])

  useEffect(() => {
    setCompany(null); setData(null); setDataTab(null); setLoading(true); setError(null)
    if (!id) return
    let cancel = false
    ;(async () => {
      try {
        const c = await api(`/api/companies/${id}`)
        if (!cancel) setCompany(c)
      } catch (e) { if (!cancel) setError(errorText(e)) } finally { if (!cancel) setLoading(false) }
    })()
    return () => { cancel = true }
  }, [id])

  const loadTab = useCallback(async (tabKey: string, silent = false) => {
    if (!id) return
    const seq = ++reqSeq.current
    if (!silent) { setTabLoading(true); setData(null); setDataTab(null) }
    setTabError(null)
    try {
      const ep = ENDPOINTS[tabKey] || 'overview'
      const res = await api(`/api/companies/${id}/${ep}`)
      if (seq === reqSeq.current) { setData(res); setDataTab(tabKey) }
    } catch (e) {
      if (seq === reqSeq.current) setTabError(errorText(e))
    } finally {
      if (seq === reqSeq.current) setTabLoading(false)
    }
  }, [id])

  useEffect(() => { loadTab(tab) }, [tab, loadTab])

  const selectTab = (key: string) => {
    if (key === 'intelligence') { navigate(`/intelligence?company_id=${id}`); return }
    if (!TABS.some((t) => t.key === key)) return
    setTab(key)
    const next = new URLSearchParams(params); next.set('tab', key); next.delete('reports'); setParams(next, { replace: true })
  }

  const reloadActive = useCallback(async () => {
    await Promise.all([loadTab(tab, true), loadCompany(), refreshCompanies()])
  }, [loadTab, tab, loadCompany, refreshCompanies])

  const refreshAll = () => { setLoading(true); Promise.all([loadCompany(), loadTab(tab, true), refreshCompanies()]).finally(() => setLoading(false)) }

  if (loading && !company) return <Loading label="Loading company workspace…" />
  if (error && !company) return <div className="space-y-4"><Link to="/companies" className="inline-flex items-center gap-1.5 text-[12px] text-muted hover:text-white"><ArrowLeft size={13} /> Companies</Link><ErrorState message={error} onRetry={() => { setError(null); setLoading(true); loadCompany(); loadTab(tab) }} /></div>
  if (!company) return null
  const inv = company.latest_investigation
  const counts = company.counts || {}
  const assetSum = (counts.domains || 0) + (counts.subdomains || 0) + (counts.ip_addresses || 0) + (counts.certificates || 0) + (counts.technologies || 0) + (counts.repositories || 0)
  const critHigh = inv?.critical_high_findings || 0
  const riskScore = inv?.risk_score ?? null
  const riskGrade = inv?.risk_grade ?? null

  return (
    <div className="space-y-5">
      {/* Header */}
      <div>
        <div className="mb-2 flex items-center gap-2 text-[12px] text-muted">
          <Link to="/companies" className="inline-flex items-center gap-1 hover:text-white"><ArrowLeft size={13} /> Companies</Link>
          <span className="text-[#3f3f46]">/</span>
          <span className="truncate text-[#d4d4d8]">{company.name}</span>
        </div>
        <div className="card relative overflow-hidden p-5">
          <div className="pointer-events-none absolute -right-16 -top-24 h-56 w-56 rounded-full bg-brand-red/8 blur-3xl" />
          <div className="relative flex flex-col gap-4 xl:flex-row xl:items-center xl:justify-between">
            <div className="flex min-w-0 items-start gap-4">
              {company.logo?.image_url ? (
                <div className="flex h-14 w-14 shrink-0 items-center justify-center overflow-hidden rounded-2xl border border-ink-line bg-white p-1.5 shadow-inner">
                  <img src={company.logo.image_url} alt={`${company.name} logo`} className="max-h-full max-w-full object-contain" />
                </div>
              ) : (
                <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-2xl border border-ink-line bg-gradient-to-br from-ink-800 to-ink-900 font-display text-[19px] font-extrabold text-brand-orange shadow-inner">{company.name.slice(0, 2).toUpperCase()}</div>
              )}
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2.5">
                  <h1 className="font-display text-[24px] font-extrabold leading-tight tracking-tight sm:text-[28px]">{company.name}</h1>
                  {inv ? <StatusChip status={inv.status} /> : <span className="chip border-ink-line bg-ink-800/60 text-muted">No investigation</span>}
                  {company.tenant_name && <span className="chip border-ink-line bg-ink-800/60 text-muted"><Building2 size={11} /> {company.tenant_name}</span>}
                </div>
                <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-muted">
                  <span className="font-mono text-[#d4d4d8]">{company.primary_domain}</span>
                  <span className="text-[#3f3f46]">·</span>
                  <span>{inv ? <>Investigated {timeAgo(inv.completed_at || inv.created_at)} ({fmtDate(inv.completed_at || inv.created_at, false)})</> : 'Not investigated yet'}</span>
                  {company.industry && <><span className="text-[#3f3f46]">·</span><span>{company.industry}</span></>}
                </div>
                <div className="mt-3 flex flex-wrap items-center gap-2 text-[11.5px]">
                  <span className="inline-flex items-center gap-1.5 rounded-lg border border-ink-line bg-ink-900/70 px-2.5 py-1.5 text-muted"><ShieldCheck size={12} className="text-brand-orange" /> <span className="font-semibold text-white">{num(assetSum)}</span> assets tracked</span>
                  <span className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 ${critHigh > 0 ? 'border-brand-red/30 bg-brand-red/8 text-[#ff8f95]' : 'border-ink-line bg-ink-900/70 text-muted'}`}><AlertTriangle size={12} /> <span className="font-semibold">{num(critHigh)}</span> critical / high findings</span>
                  {inv && <span className="inline-flex items-center gap-1.5 rounded-lg border border-ink-line bg-ink-900/70 px-2.5 py-1.5 text-muted"><ShieldAlert size={12} /> {num(inv.findings_count || 0)} findings · {inv.scope_mode} scope</span>}
                </div>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2 xl:justify-end">
              {can('investigation.create') && <Link to={`/?domain=${encodeURIComponent(company.primary_domain)}`} className="btn-ghost text-xs"><Crosshair size={14} /> New investigation</Link>}
              <button className="btn-ghost text-xs" onClick={refreshAll}><RefreshCw size={13} /> Refresh</button>
              {inv && <Link to={`/investigations/${inv.id}`} className="btn-ghost text-xs">Progress</Link>}
              <button className="btn-primary text-xs" onClick={() => setReportsOpen(true)}><FileText size={14} /> Reports</button>
              <div className="ml-1 hidden sm:block"><RiskRing score={riskScore} grade={riskGrade} size={72} /></div>
            </div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="sticky top-[58px] z-10 -mx-1 rounded-xl border border-ink-line/70 bg-ink-900/90 px-1.5 py-1.5 backdrop-blur-xl">
        <div className="flex gap-0.5 overflow-x-auto">
          {TABS.map((t) => {
            const countKey = (t as any).countKey as string | undefined
            const count = countKey ? counts[countKey] : undefined
            return (
              <button key={t.key} onClick={() => selectTab(t.key)} className={`tab ${tab === t.key ? 'tab-active' : ''}`}>
                {t.label}
                {count !== undefined && count > 0 && <span className="rounded bg-ink-900/80 px-1 font-mono text-[10px] text-muted">{count}</span>}
                {t.key === 'risk' && critHigh > 0 && <span className="h-1.5 w-1.5 rounded-full bg-brand-red" />}
              </button>
            )
          })}
        </div>
      </div>

      {/* Tab content */}
      {tabError ? <ErrorState message={tabError} onRetry={() => loadTab(tab)} /> : tabLoading || dataTab !== tab || !data ? <Loading label={`Loading ${TABS.find((t) => t.key === tab)?.label || tab}…`} /> : (
        <>
          {tab === 'overview' && <OverviewTab companyId={id!} data={data} onTab={selectTab} />}
          {tab === 'domains' && <DomainsTab data={data} />}
          {tab === 'infrastructure' && <InfrastructureTab data={data} onEvidence={setEvidenceId} />}
          {tab === 'dns' && <DnsTab data={data} />}
          {tab === 'certificates' && <CertificatesTab data={data} />}
          {tab === 'technology' && <TechnologyTab data={data} />}
          {tab === 'tech-intel' && <TechIntelTab data={data} onTree={() => selectTab('cve-tree')} />}
          {tab === 'repositories' && <RepositoriesTab data={data} companyId={id!} />}
          {tab === 'vulnerabilities' && <VulnerabilitiesTab data={data} />}
          {tab === 'cve-tree' && <CveTreeTab data={data} />}
          {tab === 'urls' && <UrlsTab data={data} />}
          {tab === 'exposure' && <ExposureTab data={data} />}
          {tab === 'logos' && <LogoProtectionTab companyId={id!} data={data} onRefresh={reloadActive} />}
          {tab === 'stakeholders' && <StakeholdersTab data={data} />}
          {tab === 'brand' && <BrandTab companyId={id!} data={data} onRefresh={reloadActive} />}
          {tab === 'assets' && <AssetGraphTab data={data} />}
          {tab === 'threat-map' && <ThreatMapTab data={data} />}
          {tab === 'investigations' && <InvestigationsTab companyId={id!} data={data} onRefresh={reloadActive} onOpenReports={() => setReportsOpen(true)} />}
          {tab === 'risk' && <RiskTab companyId={id!} data={data} onRefresh={reloadActive} onEvidence={setEvidenceId} />}
          {tab === 'overview' && !inv && (
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-brand-orange/25 bg-ink-850 p-4">
              <div className="text-[12.5px] text-muted">This workspace has no investigation yet. Run the domain-first workflow to populate every tab with real evidence.</div>
              {can('investigation.create') && <Link to={`/?domain=${encodeURIComponent(company.primary_domain)}`} className="btn-primary text-xs"><Crosshair size={14} /> Investigate {company.primary_domain}</Link>}
            </div>
          )}
        </>
      )}

      <ReportsDrawer companyId={id!} open={reportsOpen} onClose={() => setReportsOpen(false)} canGenerate={can('report.generate')} />
      <EvidenceDrawer evidenceId={evidenceId} onClose={() => setEvidenceId(null)} />
    </div>
  )
}

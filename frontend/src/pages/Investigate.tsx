import { FormEvent, useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { ArrowRight, Building2, CheckCircle2, ChevronRight, Crosshair, Globe, Info, Radar, ScanSearch, ShieldAlert, ShieldCheck, Sparkles, Zap } from 'lucide-react'
import { api, post, errorText } from '../lib/api'
import { useAuth } from '../context/AuthContext'
import { useCompanies } from '../context/CompanyContext'
import { useToast } from '../context/ToastContext'
import { Note, Spinner, StatusChip } from '../components/ui'
import { timeAgo } from '../lib/format'

function guessDomain(raw: string): string {
  let v = raw.trim().toLowerCase()
  if (!v) return ''
  v = v.replace(/^[a-z][a-z0-9+.-]*:\/\//, '')
  v = v.split('/')[0].split('?')[0].split('#')[0]
  v = v.replace(/:\d+$/, '').replace(/^www\./, '').replace(/\.$/, '')
  return v
}

export default function Investigate() {
  const [params] = useSearchParams()
  const navigate = useNavigate()
  const { user, can } = useAuth()
  const { companies, refresh } = useCompanies()
  const { toast } = useToast()
  const [domain, setDomain] = useState(params.get('domain') || '')
  const [scope, setScope] = useState<'passive' | 'active'>(params.get('scope') === 'active' ? 'active' : 'passive')
  const [authorized, setAuthorized] = useState(false)
  const [statement, setStatement] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [providers, setProviders] = useState<any[] | null>(null)

  useEffect(() => {
    api<{ providers: any[] }>('/api/providers').then((r) => setProviders(r.providers)).catch(() => setProviders([]))
  }, [])

  useEffect(() => {
    const d = params.get('domain')
    if (d) { setDomain(d); if (params.get('scope') === 'active') setScope('active') }
  }, [params])

  const normalized = guessDomain(domain)
  const existing = useMemo(() => companies.find((c) => c.primary_domain === normalized), [companies, normalized])
  const canCreate = can('investigation.create')
  const connected = (providers || []).filter((p) => p.status === 'connected')
  const configured = (providers || []).filter((p) => p.status === 'connected' || p.status === 'waiting_for_worker')

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!authorized) { setError('Confirm that you are authorized to investigate this domain.'); return }
    setBusy(true); setError(null)
    try {
      const res = await post<any>('/api/investigations', {
        domain,
        scope_mode: scope,
        authorization_confirmed: authorized,
        authorization_statement: statement.trim() || undefined,
      })
      await refresh()
      if (res.reused) toast(res.message || 'An investigation is already running. Showing the existing investigation.', 'info')
      else toast('Investigation created. Collectors are starting.', 'success')
      navigate(`/investigations/${res.investigation_id}`)
    } catch (err) {
      setError(errorText(err))
    } finally { setBusy(false) }
  }

  return (
    <div className="space-y-7">
      {/* Hero */}
      <section className="relative overflow-hidden rounded-2xl border border-ink-line/70 bg-gradient-to-b from-ink-850/90 via-ink-900/80 to-ink-950/60 px-5 py-8 sm:px-9 sm:py-11">
        <div className="pointer-events-none absolute inset-0 grid-bg opacity-80" />
        <div className="pointer-events-none absolute -right-24 -top-28 h-80 w-80 rounded-full bg-brand-red/10 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-28 left-1/3 h-64 w-64 rounded-full bg-brand-orange/5 blur-3xl" />
        <div className="relative">
          <div className="inline-flex items-center gap-2 rounded-full border border-brand-red/25 bg-brand-red/5 px-3 py-1 text-[10.5px] font-semibold uppercase tracking-[0.14em] text-[#ff9a9e]">
            <span className="h-1.5 w-1.5 rounded-full bg-brand-red animate-pulse-soft" /> Domain-first intelligence
          </div>
          <h1 className="mt-4 max-w-3xl font-display text-[30px] font-extrabold leading-[1.08] tracking-tight sm:text-[42px] lg:text-[48px]">
            Understand everything exposed about your company.
          </h1>
          <p className="mt-4 max-w-2xl text-[14px] leading-relaxed text-muted sm:text-[15px]">
            Enter your primary domain to discover your digital footprint, identify security exposures and connect threat intelligence.
          </p>

          {!canCreate ? (
            <div className="mt-7 max-w-2xl"><Note tone="warn">Your role can view company intelligence but cannot start new investigations. Ask a Company Admin or DWI analyst to run a domain, or open an existing company workspace.</Note></div>
          ) : (
            <form onSubmit={submit} className="mt-7 max-w-3xl space-y-4">
              <div>
                <label htmlFor="primary-domain" className="mb-2 block text-[12px] font-semibold text-[#e4e4e7]">Enter your primary domain</label>
                <div className="flex flex-col gap-2.5 sm:flex-row">
                  <div className="relative flex-1">
                    <Globe size={18} className="pointer-events-none absolute left-4 top-1/2 -translate-y-1/2 text-muted" />
                    <input
                      id="primary-domain"
                      value={domain}
                      onChange={(e) => { setDomain(e.target.value); setError(null) }}
                      placeholder="company.com"
                      autoComplete="off"
                      spellCheck={false}
                      className="h-[52px] w-full rounded-xl border border-ink-line bg-ink-950/80 pl-11 pr-4 text-[16px] font-medium text-white placeholder:text-[#5b5b63] shadow-inner focus:border-brand-orange/70 focus:outline-none focus:ring-2 focus:ring-brand-orange/15 transition"
                    />
                  </div>
                  <button type="submit" disabled={busy || !domain.trim() || !authorized} className="btn-primary h-[52px] px-5 text-[14px]">
                    {busy ? <Spinner size={17} /> : <ScanSearch size={17} />} Start Intelligence Investigation <ArrowRight size={15} />
                  </button>
                </div>
                {normalized && normalized.includes('.') && (
                  <div className="mt-2 flex flex-wrap items-center gap-2 text-[11.5px] text-muted">
                    <span>Target: <span className="font-mono text-[#d4d4d8]">{normalized}</span></span>
                    {existing && <><span className="text-[#3f3f46]">·</span><span>Already in your workspace:</span><Link to={`/companies/${existing.id}`} className="link inline-flex items-center gap-0.5">{existing.name}<ChevronRight size={12} /></Link><span className="text-muted">— starting again creates a new investigation for this company.</span></>}
                  </div>
                )}
              </div>

              <div className="grid gap-2.5 sm:grid-cols-2">
                <button type="button" onClick={() => setScope('passive')} className={`rounded-xl border p-3.5 text-left transition ${scope === 'passive' ? 'border-brand-orange/60 bg-brand-orange/8' : 'border-ink-line bg-ink-900/60 hover:border-[#3a3a3a]'}`}>
                  <div className="flex items-center justify-between"><span className="flex items-center gap-2 text-[13px] font-semibold text-white"><Radar size={15} className="text-brand-orange" /> Passive scope</span>{scope === 'passive' && <CheckCircle2 size={15} className="text-brand-orange" />}</div>
                  <p className="mt-1.5 text-[11.5px] leading-relaxed text-muted">Public sources only: DNS, RDAP, certificate transparency, public repositories, search-engine-style brand discovery. No packets are sent to company hosts.</p>
                </button>
                <button type="button" onClick={() => setScope('active')} className={`rounded-xl border p-3.5 text-left transition ${scope === 'active' ? 'border-brand-red/60 bg-brand-red/8' : 'border-ink-line bg-ink-900/60 hover:border-[#3a3a3a]'}`}>
                  <div className="flex items-center justify-between"><span className="flex items-center gap-2 text-[13px] font-semibold text-white"><Zap size={15} className="text-brand-red" /> Active scope</span>{scope === 'active' && <CheckCircle2 size={15} className="text-brand-red" />}</div>
                  <p className="mt-1.5 text-[11.5px] leading-relaxed text-muted">Adds controlled HTTP/TLS probes, security-header checks, technology fingerprinting, bounded port checks and public page crawling. Requires explicit authorization.</p>
                </button>
              </div>

              {scope === 'active' && (
                <div>
                  <label className="label">Authorization statement (optional)</label>
                  <input className="input" value={statement} onChange={(e) => setStatement(e.target.value)} placeholder={`e.g. Authorized by security team to assess ${normalized || 'company.com'}`} maxLength={1000} />
                </div>
              )}

              <div className="rounded-xl border border-ink-line/80 bg-ink-900/70 p-3.5">
                <label className="flex cursor-pointer items-start gap-3">
                  <input type="checkbox" checked={authorized} onChange={(e) => { setAuthorized(e.target.checked); setError(null) }} className="mt-0.5 h-4 w-4 shrink-0 accent-[#FF6A00]" />
                  <span className="text-[12px] leading-relaxed text-[#d4d4d8]">
                    <span className="font-semibold text-white">I confirm I am authorized to investigate this domain{scope === 'active' ? ' and its in-scope assets' : ''}.</span>{' '}
                    Active scanning only runs after this confirmation. DWI never exploits vulnerabilities, bypasses authentication or uses discovered credentials. Port checks are limited to a small configured set with safe rate limits. The confirmation and your account are recorded in the audit log.
                  </span>
                </label>
              </div>

              {error && <div className="rounded-lg border border-brand-red/40 bg-brand-red/8 px-3.5 py-2.5 text-[12.5px] text-[#ffd1d3]">{error}</div>}
              {!error && authorized && !domain.trim() && <div className="text-[11.5px] text-muted">Enter a domain to continue.</div>}
            </form>
          )}
        </div>
      </section>

      <div className="grid gap-5 xl:grid-cols-5">
        {/* What happens next */}
        <section className="card p-5 xl:col-span-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-display text-[16px] font-bold">What one investigation does</h2>
            <span className="text-[10.5px] font-semibold uppercase tracking-wider text-muted">Enter → Discover → Correlate → Respond</span>
          </div>
          <div className="mt-4 grid gap-2.5 sm:grid-cols-2">
            {[
              { icon: Globe, title: 'Domain & infrastructure', text: 'DNS records, RDAP registration, subdomains, IPs, ASN, hosting, reverse DNS and certificates.' },
              { icon: ShieldAlert, title: 'Exposure & technology', text: 'Web availability, TLS, security headers, bounded ports, fingerprinting and version-aware CVE correlation with CISA KEV.' },
              { icon: Building2, title: 'Company context', text: 'Public repositories, URLs and sitemaps, public leadership references and evidence-backed asset relationships.' },
              { icon: Sparkles, title: 'Brand & threat intelligence', text: 'Lookalike candidates, logo misuse, breach exposure, Dark Web collector findings, code leaks and analyst/AI analysis.' },
            ].map((item) => (
              <div key={item.title} className="flex items-start gap-3 rounded-xl border border-ink-line/60 bg-ink-900/50 p-3.5">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-ink-line bg-ink-850 text-brand-orange"><item.icon size={15} /></div>
                <div><div className="text-[12.5px] font-semibold text-white">{item.title}</div><div className="mt-0.5 text-[11.5px] leading-relaxed text-muted">{item.text}</div></div>
              </div>
            ))}
          </div>
          <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-ink-line/60 pt-4 text-[11.5px] text-muted">
            <span className="inline-flex items-center gap-1.5"><ShieldCheck size={13} className="text-emerald-400" /> Every finding keeps source, confidence and evidence hash</span>
            <span className="inline-flex items-center gap-1.5"><Info size={13} className="text-brand-orange" /> Failed collectors never erase successful results</span>
          </div>
        </section>

        {/* Right column */}
        <div className="space-y-5 xl:col-span-2">
          <section className="card p-5">
            <div className="flex items-center justify-between">
              <h2 className="font-display text-[15px] font-bold">Continue investigating</h2>
              <Link to="/companies" className="text-[11.5px] text-muted hover:text-white">All companies →</Link>
            </div>
            {companies.length === 0 ? (
              <div className="mt-3 flex items-start gap-2.5 rounded-lg border border-ink-line/70 bg-ink-900/60 p-3.5 text-[12px] leading-relaxed text-muted">
                <Crosshair size={15} className="mt-0.5 shrink-0 text-brand-orange" />
                No company workspace exists yet. Enter a domain above to create the first one — it is added automatically after validation.
              </div>
            ) : (
              <div className="mt-3 space-y-1.5">
                {companies.slice(0, 4).map((c) => (
                  <Link key={c.id} to={`/companies/${c.id}`} className="group flex items-center gap-3 rounded-lg border border-transparent px-2 py-2 transition hover:border-ink-line hover:bg-ink-850">
                    <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-ink-800 font-display text-[12px] font-bold text-brand-orange">{c.name.slice(0, 2).toUpperCase()}</div>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[12.5px] font-semibold text-white group-hover:text-brand-orange">{c.name}</div>
                      <div className="truncate font-mono text-[10.5px] text-muted">{c.primary_domain}</div>
                    </div>
                    <div className="text-right">
                      {c.latest_investigation ? <StatusChip status={c.latest_investigation.status} /> : <span className="text-[10.5px] text-muted">No run</span>}
                      <div className="mt-0.5 text-[10px] text-muted">{c.latest_investigation ? timeAgo(c.latest_investigation.created_at) : ''}</div>
                    </div>
                    <ChevronRight size={14} className="text-muted group-hover:text-white" />
                  </Link>
                ))}
              </div>
            )}
          </section>

          <section className="card p-5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-display text-[15px] font-bold">Source connectivity</h2>
              {providers !== null && <span className="chip border-ink-line bg-ink-800/60 text-muted">{connected.length} connected · {configured.length} ready of {providers.length}</span>}
            </div>
            {providers === null ? (
              <div className="mt-3 space-y-2"><div className="skeleton h-8 w-full" /><div className="skeleton h-8 w-3/4" /></div>
            ) : providers.length === 0 ? (
              <p className="mt-2 text-[12px] text-muted">Provider status is not available.</p>
            ) : (
              <>
                <p className="mt-1.5 text-[11.5px] leading-relaxed text-muted">Real status from backend connection tests. Providers that need API keys show as not configured until a Super Admin saves and verifies credentials.</p>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {[...providers].sort((a, b) => (a.status === 'connected' ? -1 : 0) - (b.status === 'connected' ? -1 : 0)).slice(0, 12).map((p) => (
                    <span key={p.provider} title={p.last_error || p.description} className={`chip ${p.status === 'connected' ? 'border-emerald-500/25 bg-emerald-500/5 text-emerald-200/90' : p.status === 'waiting_for_worker' ? 'border-sky-500/25 bg-sky-500/5 text-sky-200/90' : p.status === 'unavailable' || p.status === 'error' ? 'border-brand-red/25 bg-brand-red/5 text-[#ff9a9e]' : 'border-ink-line bg-ink-800/50 text-muted'}`}>
                      <span className={`h-1.5 w-1.5 rounded-full ${p.status === 'connected' ? 'bg-emerald-400' : p.status === 'waiting_for_worker' ? 'bg-sky-400' : p.status === 'unavailable' || p.status === 'error' ? 'bg-brand-red' : 'bg-[#52525b]'}`} />
                      {p.display_name}
                    </span>
                  ))}
                  {providers.length > 12 && <Link to="/settings?tab=integrations" className="chip border-ink-line bg-ink-800/50 text-muted hover:text-white">+{providers.length - 12} more</Link>}
                </div>
                <Link to="/settings?tab=integrations" className="mt-3 inline-flex items-center gap-1 text-[11.5px] text-muted hover:text-white">View all providers and limits <ChevronRight size={12} /></Link>
              </>
            )}
          </section>

          {user?.cross_tenant && (
            <div className="flex items-start gap-2 rounded-xl border border-ink-line/60 bg-ink-900/40 px-3.5 py-3 text-[11.5px] leading-relaxed text-muted">
              <Info size={14} className="mt-0.5 shrink-0 text-brand-orange" />
              <span>Signed in as {user.display_name}. Your investigations are created in <span className="font-semibold text-[#d4d4d8]">{user.tenant.name}</span>. Cross-tenant roles can open workspaces of client organizations from Companies.</span>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

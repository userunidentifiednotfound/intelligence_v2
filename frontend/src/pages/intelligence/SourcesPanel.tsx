import { useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertTriangle, ChevronDown, ChevronRight, Clock, ExternalLink, Info, Settings, ShieldCheck, Wifi, WifiOff } from 'lucide-react'
import { Chip, Loading, Note, SectionHeader, StatusChip } from '../../components/ui'
import { fmtDate, timeAgo } from '../../lib/format'

const ORDER = ['domain_infrastructure', 'vulnerability_intelligence', 'threat_intelligence', 'breach_intelligence', 'repositories', 'ai', 'dark_web']

export function SourcesPanel({ overview, loading }: { overview: any; loading: boolean }) {
  const [open, setOpen] = useState<Record<string, boolean>>({ domain_infrastructure: true, breach_intelligence: true, dark_web: true, ai: true, threat_intelligence: false, vulnerability_intelligence: false, repositories: false })
  if (loading && !overview) return <Loading label="Loading provider status…" />
  if (!overview) return <Note tone="danger">Provider status is not available.</Note>
  const cats = ORDER.map((k) => overview.categories.find((c: any) => c.key === k)).filter(Boolean)
  return (
    <div className="space-y-4">
      <SectionHeader title="Open sources & threat feeds" subtitle="Real connection state for every configured provider. A provider is only shown as connected after its backend connection test succeeds. Configure credentials in Settings → Integrations." actions={<Link to="/settings?tab=integrations" className="btn-ghost text-xs"><Settings size={13} /> Configure providers</Link>} />
      <div className="grid gap-3 lg:grid-cols-3">
        {overview.categories.map((c: any) => (
          <div key={c.key} className="card-soft flex items-center justify-between gap-3 px-3.5 py-2.5">
            <div className="text-[12px] font-semibold text-white">{c.label}</div>
            <div className="flex items-center gap-1.5"><span className="text-[11px] text-muted">{c.connected}/{c.providers.length}</span><span className={`h-1.5 w-1.5 rounded-full ${c.connected > 0 ? 'bg-emerald-400' : 'bg-[#52525b]'}`} /></div>
          </div>
        ))}
      </div>

      {/* Dark web collector & breach source special summaries */}
      <div className="grid gap-3 lg:grid-cols-2">
        <div className="card p-4">
          <div className="flex items-center justify-between gap-2"><div className="flex items-center gap-2 text-[13px] font-semibold text-white"><Wifi size={15} className="text-brand-orange" /> External Dark Web collector</div><StatusChip status={overview.darkweb?.configured ? (overview.darkweb?.workers_online ? 'connected' : 'waiting_for_worker') : 'not_configured'} /></div>
          <p className="mt-1.5 text-[12px] leading-relaxed text-muted">{overview.darkweb?.workers_online ? `${overview.darkweb.workers_online} collection worker(s) online with recent verified heartbeats.` : overview.darkweb?.configured ? 'Signing token is saved, but no worker has sent a verified heartbeat in the last 5 minutes.' : 'No Dark Web intelligence collector connected. DWI never crawls Tor directly. Connect an externally operated Kali worker via the signed ingestion API.'}</p>
          <div className="mt-2.5 flex flex-wrap gap-1.5">{(overview.darkweb?.workers || []).slice(0, 6).map((w: any) => <span key={w.worker_id} className={`chip ${w.status === 'online' ? 'border-emerald-500/25 bg-emerald-500/5 text-emerald-300' : 'border-ink-line bg-ink-900 text-muted'}`}>{w.worker_id} · {w.status}{w.last_heartbeat_at ? ` · ${timeAgo(w.last_heartbeat_at)}` : ''}</span>)}{(!overview.darkweb?.workers || overview.darkweb.workers.length === 0) && <span className="text-[11.5px] text-muted">No worker has ever registered.</span>}</div>
        </div>
        <div className="card p-4">
          <div className="flex items-center gap-2 text-[13px] font-semibold text-white"><ShieldCheck size={15} className="text-brand-orange" /> Breach intelligence providers</div>
          <div className="mt-2 space-y-1.5">
            {(overview.breach_sources || []).map((b: any) => (
              <div key={b.provider} className="flex flex-wrap items-center gap-2 rounded-lg border border-ink-line/70 bg-ink-900/50 px-2.5 py-2 text-[12px]">
                <span className="font-medium text-white">{b.name}</span>
                <StatusChip status={b.is_enabled ? b.status : 'disabled'} />
                <span className="ml-auto text-[10.5px] text-muted">{b.last_sync_at ? `Synced ${timeAgo(b.last_sync_at)}` : 'Never synced'}</span>
                {b.last_error && <span className="w-full text-[10.5px] text-[#ff9a9e]">{b.last_error}</span>}
              </div>
            ))}
          </div>
          <div className="mt-2 text-[11px] leading-relaxed text-muted">Password material is never stored or displayed. For Dark Web ID, DWI uses the provider-issued API endpoint and credentials — never portal scraping.</div>
        </div>
      </div>

      {/* Provider categories */}
      <div className="space-y-3">
        {cats.map((cat: any) => {
          const isOpen = !!open[cat.key]
          const connected = cat.providers.filter((p: any) => p.status === 'connected').length
          return (
            <section key={cat.key} className="card overflow-hidden">
              <button className="flex w-full items-center gap-3 px-4 py-3.5 text-left transition hover:bg-ink-800/40" onClick={() => setOpen((p) => ({ ...p, [cat.key]: !p[cat.key] }))}>
                {isOpen ? <ChevronDown size={16} className="text-muted" /> : <ChevronRight size={16} className="text-muted" />}
                <div><div className="font-display text-[14px] font-bold text-white">{cat.label}</div><div className="mt-0.5 text-[11px] text-muted">{cat.providers.length} provider{cat.providers.length === 1 ? '' : 's'}</div></div>
                <div className="ml-auto flex flex-wrap items-center gap-1.5">{[...cat.providers].map((p: any) => <span key={p.provider} title={`${p.display_name}: ${p.status.replace(/_/g, ' ')}`} className={`h-2 w-2 rounded-full ${p.status === 'connected' ? 'bg-emerald-400' : p.status === 'waiting_for_worker' ? 'bg-sky-400' : p.status === 'error' || p.status === 'unavailable' ? 'bg-brand-red' : p.status === 'not_configured' ? 'bg-[#52525b]' : 'bg-amber-400/70'}`} />)}<span className="ml-1 text-[11px] text-muted">{connected} connected</span></div>
              </button>
              {isOpen && (
                <div className="grid gap-3 border-t border-ink-line/60 bg-ink-900/30 p-4 md:grid-cols-2 xl:grid-cols-3">
                  {cat.providers.map((p: any) => (
                    <div key={p.provider} className="rounded-xl border border-ink-line bg-ink-850/70 p-3.5">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="truncate text-[13px] font-semibold text-white">{p.display_name}</div>
                          <div className="mt-0.5 font-mono text-[10px] text-muted">{p.provider} · {p.mode}</div>
                        </div>
                        <StatusChip status={p.status} />
                      </div>
                      <p className="mt-2 text-[11.5px] leading-relaxed text-muted">{p.description}</p>
                      {p.capabilities?.length > 0 && <div className="mt-2 flex flex-wrap gap-1">{p.capabilities.slice(0, 5).map((c: string) => <span key={c} className="rounded border border-ink-line bg-ink-900 px-1.5 py-0.5 text-[10px] text-muted">{c}</span>)}</div>}
                      <div className="mt-3 grid gap-1 text-[10.5px] text-muted">
                        <div className="flex items-center justify-between gap-2"><span>Last successful request</span><span className="text-[#c9c9d1]">{p.last_success_at ? timeAgo(p.last_success_at) : '—'}</span></div>
                        <div className="flex items-center justify-between gap-2"><span>Last test</span><span className="text-[#c9c9d1]">{p.last_tested_at ? fmtDate(p.last_tested_at) : 'never'}</span></div>
                        <div className="flex items-center justify-between gap-2"><span>Rate limit remaining</span><span className="text-[#c9c9d1]">{p.rate_limit_remaining ?? '—'}</span></div>
                        {p.config?.model && <div className="flex items-center justify-between gap-2"><span>Model</span><span className="font-mono text-[#c9c9d1]">{p.config.model}</span></div>}
                      </div>
                      {p.last_error && <div className="mt-2 rounded-lg border border-brand-red/20 bg-brand-red/5 px-2.5 py-1.5 text-[10.5px] leading-relaxed text-[#ff9a9e]">{p.last_error}</div>}
                      {p.status === 'not_configured' && <div className="mt-2 text-[10.5px] text-[#ffbd7a]">Missing configuration: {p.credential_fields.filter((f: any) => !f.configured).map((f: any) => f.env_var || f.name).join(', ') || 'credentials'}.</div>}
                      {p.status === 'disabled' && <div className="mt-2 text-[10.5px] text-muted">Provider is disabled by an administrator.</div>}
                    </div>
                  ))}
                </div>
              )}
            </section>
          )
        })}
      </div>
      <Note tone="info"><Info size={12} className="mr-1 inline" /> Provider status reflects the last real connection test or last successful request. Saving an API key marks a provider as untested until the test succeeds. Built-in sources are tested automatically at backend startup when enabled.</Note>
    </div>
  )
}

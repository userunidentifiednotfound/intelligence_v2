import { useCallback, useEffect, useState } from 'react'
import { AlertTriangle, Database, EyeOff, KeyRound, Plus, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react'
import { api, errorText, post } from '../../lib/api'
import { useAuth } from '../../context/AuthContext'
import { useToast } from '../../context/ToastContext'
import { Chip, EmptyState, Loading, Note, SectionHeader, Spinner, StatCard, StatusChip, TableWrap } from '../../components/ui'
import { fmtDate, num, pct, timeAgo } from '../../lib/format'

export function BreachPanel({ companyId, companyName, sources, onChanged }: { companyId: string; companyName: string; sources: any[]; onChanged: () => Promise<void> | void }) {
  const { can } = useAuth()
  const { toast } = useToast()
  const [data, setData] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [syncJobs, setSyncJobs] = useState<any[] | null>(null)
  const [idType, setIdType] = useState('email')
  const [idValue, setIdValue] = useState('')
  const [jobErrors, setJobErrors] = useState<string[]>([])

  const load = useCallback(async () => {
    setError(null)
    try { setData(await api(`/api/companies/${companyId}/breach`)) }
    catch (e) { setError(errorText(e)) } finally { setLoading(false) }
  }, [companyId])
  useEffect(() => { setLoading(true); setSyncJobs(null); setJobErrors([]); load() }, [load])

  const canSync = can('breach.sync')

  const runSync = async (provider?: string) => {
    setBusy(provider || 'all'); setJobErrors([]); setSyncJobs(null)
    try {
      const res = await post<any>(`/api/companies/${companyId}/breach/sync`, provider ? { providers: [provider] } : {})
      setData(res)
      setSyncJobs(res.jobs_run || [])
      const errs = (res.jobs_run || []).filter((j: any) => j.error).map((j: any) => `${j.provider}: ${j.error}`)
      setJobErrors(errs)
      const ok = (res.jobs_run || []).filter((j: any) => j.status !== 'failed' && j.status !== 'error').length
      toast(ok > 0 ? 'Breach synchronization finished. Review per-provider results.' : 'No provider could complete the sync. Review the errors shown.', ok > 0 ? 'success' : 'info')
      onChanged()
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const addIdentifier = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!idValue.trim()) return
    setBusy('identifier')
    try {
      await post(`/api/companies/${companyId}/breach/identifiers`, { identifier: idValue.trim(), identifier_type: idType })
      setIdValue(''); toast('Identifier added for breach synchronization.', 'success'); await load()
    } catch (err) { toast(errorText(err), 'error') } finally { setBusy(null) }
  }

  if (loading && !data) return <Loading label="Loading breach intelligence…" />
  if (error && !data) return <Note tone="danger">{error}</Note>
  if (!data) return null
  const records: any[] = data.records || []
  const identifiers: any[] = data.identifiers || []
  const serverSources: any[] = data.sources || []
  const jobs: any[] = data.sync_jobs || []
  const pwExposed = records.filter((r) => r.password_exposed).length
  const breaches = new Set(records.map((r) => r.breach_name)).size

  return (
    <div className="space-y-5">
      <SectionHeader title="Breach intelligence" subtitle={`Organization-scoped breach exposure for ${companyName}. Password material must be hidden by default and is never stored or displayed. A breach record is exposure, not proof of active compromise.`} actions={
        canSync ? <button className="btn-primary text-xs" onClick={() => runSync()} disabled={!!busy}>{busy === 'all' ? <Spinner size={13} /> : <RefreshCw size={13} />} Sync all breach providers</button> : undefined
      } />
      <Note tone="info"><EyeOff size={12} className="mr-1 inline" /> {data.notice} Do not test, reuse or share exposed credentials. Viewing this dashboard is recorded in the breach access audit log.</Note>
      {!canSync && <Note tone="warn">Your role can review stored breach exposure but cannot add identifiers or run provider synchronization.</Note>}

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatCard label="Breach records" value={num(records.length)} icon={<Database size={15} />} />
        <StatCard label="Distinct breaches" value={num(breaches)} icon={<ShieldAlert size={15} />} />
        <StatCard label="Password exposure indicators" value={num(pwExposed)} icon={<KeyRound size={15} />} accent={pwExposed > 0} hint="Password material never stored" />
        <StatCard label="Tracked identifiers" value={num(identifiers.length)} icon={<ShieldCheck size={15} />} />
      </div>

      {/* Providers */}
      <div>
        <SectionHeader title="Breach providers" subtitle="Real synchronization status. Credentials and endpoints are configured by a Super Admin in Settings → Integrations. HIBP domain search requires a Pwned 1+ key; DeHashed requires its licensed API; Dark Web ID uses its provider-issued API only." />
        <div className="grid gap-3 lg:grid-cols-3">
          {(serverSources.length ? serverSources : sources).map((s: any) => {
            const providerKey = s.provider
            const live = sources.find((x: any) => x.provider === providerKey)
            const status = live?.status || s.status
            return (
              <div key={providerKey} className="card p-4">
                <div className="flex items-start justify-between gap-2"><div><div className="font-display text-[14px] font-bold text-white">{s.name}</div><div className="font-mono text-[10px] text-muted">{providerKey}</div></div><StatusChip status={status} /></div>
                <p className="mt-2 text-[12px] leading-relaxed text-muted">{s.description}</p>
                <div className="mt-3 space-y-1 text-[11px] text-muted">
                  <div>Last successful sync: <span className="text-[#d4d4d8]">{s.last_sync_at ? `${timeAgo(s.last_sync_at)} (${fmtDate(s.last_sync_at, false)})` : 'never'}</span></div>
                  {s.organization_identifier && <div>Organization identifier: <span className="font-mono text-[#d4d4d8]">{s.organization_identifier}</span></div>}
                  {live?.last_error && <div className="rounded border border-brand-red/20 bg-brand-red/5 px-2 py-1.5 text-[10.5px] text-[#ff9a9e]">{live.last_error}</div>}
                  {s.last_error && !live?.last_error && <div className="rounded border border-brand-red/20 bg-brand-red/5 px-2 py-1.5 text-[10.5px] text-[#ff9a9e]">{s.last_error}</div>}
                </div>
                {canSync && <button className="btn-ghost mt-3 w-full text-xs" onClick={() => runSync(providerKey)} disabled={!!busy}>{busy === providerKey ? <Spinner size={13} /> : <RefreshCw size={13} />} Sync {s.name}</button>}
              </div>
            )
          })}
        </div>
        {jobErrors.length > 0 && <div className="mt-3"><Note tone="warn">{jobErrors.map((e, i) => <div key={i}>· {e}</div>)}</Note></div>}
        {syncJobs && syncJobs.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-2">
            {syncJobs.map((j: any, i: number) => (
              <div key={i} className="card-soft flex flex-wrap items-center gap-2 px-3 py-2 text-[11.5px]"><span className="font-mono text-[#ffb27a]">{j.provider}</span><StatusChip status={j.status} /><span className="text-muted">{num(j.records_found || 0)} records</span>{j.error && <span className="w-full text-[10.5px] text-[#ff9a9e]">{j.error}</span>}</div>
            ))}
          </div>
        )}
        <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px] text-muted"><AlertTriangle size={12} /> Provider not connected will not fabricate breach data. Configure missing keys in Settings → Integrations.</div>
      </div>

      {/* Identifiers */}
      <div className="grid gap-5 xl:grid-cols-3">
        <section className="card p-4 xl:col-span-1">
          <h2 className="font-display text-[14px] font-bold">Monitored identifiers</h2>
          <p className="mt-1 text-[11.5px] leading-relaxed text-muted">Email addresses and company domains checked against breach providers. The primary domain and company email addresses can be monitored explicitly.</p>
          {canSync && (
            <form onSubmit={addIdentifier} className="mt-3 space-y-2">
              <div className="flex gap-2">
                <select className="input w-28 py-2 text-[12px]" value={idType} onChange={(e) => setIdType(e.target.value)}><option value="email">Email</option><option value="domain">Domain</option></select>
                <input className="input py-2 text-[12px]" value={idValue} onChange={(e) => setIdValue(e.target.value)} placeholder={idType === 'email' ? 'security@company.com' : 'company.com'} />
              </div>
              <button type="submit" className="btn-ghost w-full text-xs" disabled={busy === 'identifier' || !idValue.trim()}>{busy === 'identifier' ? <Spinner size={13} /> : <Plus size={13} />} Add identifier</button>
            </form>
          )}
          <div className="mt-3 max-h-64 space-y-1.5 overflow-y-auto">
            {identifiers.length === 0 && <div className="rounded-lg border border-dashed border-ink-line px-3 py-4 text-center text-[11.5px] text-muted">No identifiers added yet.</div>}
            {identifiers.map((i: any) => <div key={i.id} className="flex items-center gap-2 rounded-lg border border-ink-line bg-ink-900/60 px-2.5 py-2 text-[12px]"><Chip tone="muted">{i.identifier_type}</Chip><span className="min-w-0 flex-1 break-all font-mono text-[11px] text-[#e4e4e7]">{i.identifier}</span><span className="text-[10px] text-muted">{i.source}</span></div>)}
          </div>
        </section>

        {/* Exposure table */}
        <section className="xl:col-span-2">
          <div className="mb-2 flex items-center justify-between"><h2 className="font-display text-[14px] font-bold">Password & credential exposure dashboard</h2><span className="text-[11px] text-muted">{records.length} record{records.length === 1 ? '' : 's'}</span></div>
          {records.length === 0 ? <div className="card"><EmptyState icon={<ShieldCheck size={20} />} title="No breach records stored" description="No connected breach provider has returned records for this company. Providers that are not configured are not queried and nothing is fabricated. Add identifiers and run a sync once a provider is connected." /></div> : (
            <TableWrap>
              <thead><tr><th>Identifier</th><th>Breach</th><th>Exposed data</th><th>Password exposure</th><th>Origin / provider</th><th>Exposure date</th><th>Discovered</th><th>Verification</th></tr></thead>
              <tbody>
                {records.map((r: any) => (
                  <tr key={r.id}>
                    <td className="break-all font-mono text-[11.5px] text-white">{r.identifier}<div className="mt-0.5 text-[10px] text-muted">{r.identifier_type}</div></td>
                    <td className="font-medium text-[#e4e4e7]">{r.breach_name}{r.provider_reference && <div className="mt-0.5 truncate text-[10px] text-muted" title={r.provider_reference}>{r.provider_reference}</div>}</td>
                    <td className="max-w-[200px]"><div className="flex flex-wrap gap-1">{(r.data_categories || []).slice(0, 6).map((c: string) => <span key={c} className="rounded border border-ink-line bg-ink-900 px-1.5 py-0.5 text-[10px] text-muted">{c}</span>)}</div></td>
                    <td>{r.password_exposed ? <span className="chip border-brand-red/30 bg-brand-red/8 text-[#ff8f95]"><KeyRound size={10} /> Exposed indicator</span> : <Chip>Not indicated</Chip>}<div className="mt-1 text-[10px] text-muted">Password hidden — never stored</div></td>
                    <td><div className="text-[12px]">{r.provider}</div><div className="text-[10px] text-muted">Breach source</div></td>
                    <td className="whitespace-nowrap text-[11px] text-muted">{fmtDate(r.exposure_date, false)}</td>
                    <td className="whitespace-nowrap text-[11px] text-muted">{fmtDate(r.discovery_date, false)}</td>
                    <td><Chip tone={r.verification_state === 'Corroborated' ? 'orange' : 'muted'}>{r.verification_state}</Chip><div className="mt-0.5 text-[10px] text-muted">conf {pct(r.confidence)}</div></td>
                  </tr>
                ))}
              </tbody>
            </TableWrap>
          )}
          {jobs.length > 0 && (
            <div className="mt-3">
              <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted">Recent sync jobs</div>
              <div className="flex flex-wrap gap-2">{jobs.slice(0, 8).map((j: any) => <div key={j.id} className="card-soft flex flex-wrap items-center gap-2 px-2.5 py-1.5 text-[11px]"><span className="font-mono text-[#ffb27a]">{j.provider}</span><StatusChip status={j.status} /><span className="text-muted">{j.records_found} found · {timeAgo(j.created_at)}</span>{j.error && <span className="w-full text-[10px] text-[#ff9a9e]">{j.error}</span>}</div>)}</div>
            </div>
          )}
        </section>
      </div>
      <Note tone="warn">Exposed passwords are hidden by default by design: DWI stores only a boolean exposure indicator, never password material. Address or other personal data exposure indicators are shown only where the provider authorizes it. Do not attempt credential stuffing or password reuse testing — it is prohibited.</Note>
    </div>
  )
}

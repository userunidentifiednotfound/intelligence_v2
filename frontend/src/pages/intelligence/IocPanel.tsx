import { useEffect, useState } from 'react'
import { AlertTriangle, ChevronDown, ChevronRight, Clock, Database, Search, ShieldAlert } from 'lucide-react'
import { api, errorText, post } from '../../lib/api'
import { useToast } from '../../context/ToastContext'
import { Chip, EmptyState, Note, SectionHeader, Spinner, StatusChip } from '../../components/ui'
import { fmtDate, safeJson, timeAgo } from '../../lib/format'

const TYPES = [
  ['ip', 'IP address'], ['domain', 'Domain'], ['url', 'URL'], ['email', 'Email identifier'], ['cve', 'CVE ID'],
  ['sha256', 'SHA-256 file hash'], ['md5', 'MD5 file hash'], ['sha1', 'SHA-1 file hash'], ['certificate_fingerprint', 'Certificate fingerprint'],
]

export function IocPanel({ companyId, companyName, canEnrich }: { companyId: string | null; companyName: string | null; canEnrich: boolean }) {
  const { toast } = useToast()
  const [type, setType] = useState('ip')
  const [value, setValue] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<any>(null)
  const [history, setHistory] = useState<any[]>([])
  const [loadingHistory, setLoadingHistory] = useState(true)
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})

  const loadHistory = async () => {
    setLoadingHistory(true)
    try {
      const q = companyId ? `?company_id=${companyId}&limit=40` : '?limit=40'
      const res = await api<{ indicators: any[] }>(`/api/intelligence/indicators${q}`)
      setHistory(res.indicators)
    } catch { setHistory([]) } finally { setLoadingHistory(false) }
  }
  useEffect(() => { loadHistory() /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [companyId])

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!value.trim()) return
    setBusy(true); setError(null); setResult(null)
    try {
      const res = await post<any>('/api/intelligence/enrich', { indicator_type: type, value: value.trim(), company_id: companyId || null })
      setResult(res)
      toast('Indicator enriched. Provider results are stored separately.', 'success')
      loadHistory()
    } catch (err) { setError(errorText(err)) } finally { setBusy(false) }
  }

  return (
    <div className="space-y-5">
      <SectionHeader title="Multi-provider IOC enrichment" subtitle="Validate an indicator, fan out to connected providers in parallel, and keep each provider's result separate with timestamp and source. Conflicting signals stay visible." />
      <form onSubmit={submit} className="card p-4">
        <div className="flex flex-col gap-2.5 lg:flex-row lg:items-end">
          <div className="lg:w-52"><label className="label">Indicator type</label><select className="input" value={type} onChange={(e) => setType(e.target.value)}>{TYPES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></div>
          <div className="flex-1"><label className="label">Indicator value</label><input className="input font-mono text-[12.5px]" value={value} onChange={(e) => setValue(e.target.value)} placeholder="e.g. 8.8.8.8, example.com, CVE-2021-44228, file hash…" autoComplete="off" spellCheck={false} /></div>
          <button type="submit" className="btn-primary lg:w-44" disabled={busy || !value.trim() || !canEnrich}>{busy ? <Spinner size={15} /> : <Search size={15} />} Enrich indicator</button>
        </div>
        <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted">
          <span>Context: {companyId ? <span className="text-[#d4d4d8]">{companyName || 'selected company'}</span> : 'no company (tenant-level indicator)'}</span>
          <span className="text-[#3f3f46]">·</span>
          <span>Providers without configured API keys will report as not configured — no fabricated results.</span>
        </div>
        {!canEnrich && <div className="mt-3"><Note tone="warn">Your role can view indicator history but cannot run enrichment. A Company Admin or DWI analyst can enrich indicators.</Note></div>}
        {error && <div className="mt-3"><Note tone="danger">{error}</Note></div>}
      </form>

      {result && (
        <section className="space-y-3">
          <div className="card flex flex-wrap items-center gap-3 p-4">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-brand-orange/30 bg-brand-orange/10 text-brand-orange"><Search size={16} /></div>
            <div className="min-w-0"><div className="text-[10px] font-semibold uppercase tracking-wider text-muted">Indicator</div><div className="break-all font-mono text-[13px] font-semibold text-white">{result.indicator.value}</div></div>
            <Chip tone="muted">{result.indicator.type}</Chip>
            {result.indicator.risk_score != null && <Chip tone={result.indicator.risk_score >= 70 ? 'red' : result.indicator.risk_score >= 40 ? 'orange' : 'muted'}>Provider risk signal {result.indicator.risk_score}</Chip>}
            <div className="ml-auto text-[11px] text-muted">Stored {fmtDate(result.indicator.last_seen)}</div>
          </div>
          <div className="grid gap-3 lg:grid-cols-2 xl:grid-cols-3">
            {(result.enrichments || []).map((en: any) => (
              <div key={en.id} className="card p-4">
                <div className="flex items-start justify-between gap-2"><div className="font-display text-[13.5px] font-bold text-white">{en.display_name || en.provider}</div><StatusChip status={en.status} /></div>
                <div className="mt-1 text-[10px] font-mono text-muted">{en.provider} · {fmtDate(en.fetched_at)}</div>
                <p className="mt-2.5 text-[12px] leading-relaxed text-[#d4d4d8]">{en.summary || 'No summary returned.'}</p>
                {en.error && <div className="mt-2 rounded-lg border border-brand-red/25 bg-brand-red/5 px-2.5 py-2 text-[11px] leading-relaxed text-[#ff9a9e]">{en.error}</div>}
                {en.result && (
                  <div className="mt-2">
                    <button className="inline-flex items-center gap-1 text-[11px] text-muted hover:text-white" onClick={() => setExpanded((p) => ({ ...p, [en.id]: !p[en.id] }))}>{expanded[en.id] ? <ChevronDown size={12} /> : <ChevronRight size={12} />} Provider detail</button>
                    {expanded[en.id] && <pre className="mt-1.5 max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-ink-line bg-ink-950 p-2.5 font-mono text-[10.5px] text-[#c9c9d1]">{safeJson(en.result)}</pre>}
                  </div>
                )}
              </div>
            ))}
            {(result.enrichments || []).length === 0 && <div className="card p-4 text-[12px] text-muted">No provider returned an enrichment record.</div>}
          </div>
          <Note tone="info">{result.note}</Note>
        </section>
      )}

      <section>
        <SectionHeader title="Indicator history" subtitle="Recently enriched indicators in this tenant context with the latest result per provider." />
        {loadingHistory ? <div className="card flex justify-center p-8"><Spinner /></div> : history.length === 0 ? <div className="card"><EmptyState icon={<Database size={19} />} title="No indicators enriched yet" description="Enrich an IP address, domain, URL, email identifier, CVE or file hash above. Results appear here with provider attribution." /></div> : (
          <div className="space-y-2">
            {history.map((ind) => {
              const open = !!expanded[ind.id]
              return (
                <div key={ind.id} className="card overflow-hidden">
                  <button className="flex w-full flex-wrap items-center gap-2.5 px-4 py-3 text-left" onClick={() => setExpanded((p) => ({ ...p, [ind.id]: !p[ind.id] }))}>
                    {open ? <ChevronDown size={14} className="text-muted" /> : <ChevronRight size={14} className="text-muted" />}
                    <Chip tone="muted">{ind.type}</Chip>
                    <span className="min-w-0 break-all font-mono text-[12px] text-white">{ind.value}</span>
                    {ind.risk_score != null && <Chip tone={ind.risk_score >= 70 ? 'red' : ind.risk_score >= 40 ? 'orange' : 'muted'}>risk signal {ind.risk_score}</Chip>}
                    <span className="ml-auto flex flex-wrap items-center gap-1.5">{(ind.enrichments || []).slice(0, 4).map((e: any) => <span key={e.id} className={`chip ${e.status === 'ok' || e.status === 'success' ? 'border-emerald-500/25 bg-emerald-500/5 text-emerald-300/90' : e.status === 'not_configured' ? 'border-ink-line bg-ink-900 text-muted' : 'border-amber-500/25 bg-amber-500/5 text-amber-200/90'}`}>{e.display_name || e.provider}: {e.status}</span>)}<span className="text-[10.5px] text-muted">{timeAgo(ind.last_seen)}</span></span>
                  </button>
                  {open && (
                    <div className="border-t border-ink-line/60 bg-ink-900/40 p-4">
                      <div className="grid gap-3 md:grid-cols-2">
                        {(ind.enrichments || []).map((e: any) => (
                          <div key={e.id} className="rounded-lg border border-ink-line bg-ink-850/70 p-3">
                            <div className="flex items-center justify-between gap-2"><span className="text-[12px] font-semibold text-white">{e.display_name || e.provider}</span><StatusChip status={e.status} /></div>
                            <div className="mt-1 text-[10.5px] text-muted">{fmtDate(e.fetched_at)}</div>
                            <p className="mt-1.5 text-[11.5px] leading-relaxed text-[#d4d4d8]">{e.summary || 'No summary.'}</p>
                            {e.error && <div className="mt-1.5 text-[11px] text-[#ff9a9e]">{e.error}</div>}
                          </div>
                        ))}
                        {(ind.enrichments || []).length === 0 && <div className="text-[12px] text-muted">No enrichments recorded.</div>}
                      </div>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </section>
      <div className="flex items-start gap-2 px-1 text-[11px] leading-relaxed text-muted"><AlertTriangle size={13} className="mt-0.5 shrink-0" /> IOC enrichment is passive lookup of third-party intelligence. A provider risk score is a signal, not proof of maliciousness; validate against your own telemetry.</div>
    </div>
  )
}

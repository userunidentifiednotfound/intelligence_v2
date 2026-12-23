import { useCallback, useEffect, useState } from 'react'
import { AlertTriangle, BookOpen, Code2, FileCode2, FileWarning, GitCommitHorizontal, KeyRound, RefreshCw, ShieldCheck } from 'lucide-react'
import { api, errorText, post } from '../../lib/api'
import { useAuth } from '../../context/AuthContext'
import { useToast } from '../../context/ToastContext'
import { Chip, EmptyState, ExtLink, Loading, Note, SectionHeader, Spinner, StatCard, TableWrap } from '../../components/ui'
import { fmtDate, num, pct } from '../../lib/format'

export function CodeLeakPanel({ companyId, onChanged }: { companyId: string; onChanged: () => Promise<void> | void }) {
  const { can } = useAuth()
  const { toast } = useToast()
  const [data, setData] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [scanResult, setScanResult] = useState<any>(null)

  const load = useCallback(async () => {
    setError(null)
    try { setData(await api(`/api/intelligence/companies/${companyId}/code-leak`)) } catch (e) { setError(errorText(e)) } finally { setLoading(false) }
  }, [companyId])
  useEffect(() => { setLoading(true); setScanResult(null); load() }, [load])

  const scan = async () => {
    setBusy(true); setScanResult(null); setError(null)
    try {
      const res = await post<any>(`/api/intelligence/companies/${companyId}/code-leak/scan`)
      setScanResult(res)
      toast('Code leak scan finished. Secret values are masked and never stored.', 'success')
      await load(); onChanged()
    } catch (e) { setError(errorText(e)); toast(errorText(e), 'error') } finally { setBusy(false) }
  }

  if (loading && !data) return <Loading label="Loading code leak intelligence…" />
  if (error && !data) return <Note tone="danger">{error}</Note>
  if (!data) return null
  const findings: any[] = data.findings || []
  const secrets: any[] = data.secret_indicators || []
  const events: any[] = data.events || []
  const canScan = can('codeleak.scan')

  return (
    <div className="space-y-5">
      <SectionHeader title="Code leak intelligence" subtitle={`Public repository domain references and masked secret indicators for ${data.company?.name || 'the selected company'}. Uses official repository APIs and searches only within authorized public repository scope.`} actions={
        canScan ? <button className="btn-primary text-xs" onClick={scan} disabled={busy || !data.available}>{busy ? <Spinner size={13} /> : <Code2 size={13} />} Run code leak scan</button> : undefined
      } />
      {!data.available && (
        <Note tone="warn"><KeyRound size={12} className="mr-1 inline" /> {data.reason} Configure a GitHub token in Settings → Integrations to enable GitHub code search. Repository discovery and the repository tab still work with public endpoints.</Note>
      )}
      {!canScan && <Note tone="info">Your role can review stored code leak findings but cannot run scans.</Note>}
      {error && <Note tone="danger">{error}</Note>}
      {scanResult && (
        <div className="card p-4">
          <div className="flex flex-wrap items-center gap-2 text-[12.5px] font-semibold text-white"><ShieldCheck size={15} className="text-emerald-400" /> Scan completed</div>
          <div className="mt-2 flex flex-wrap gap-2 text-[11.5px]">
            {Object.entries(scanResult).filter(([k, v]) => ['string', 'number'].includes(typeof v)).map(([k, v]: any) => <span key={k} className="chip border-ink-line bg-ink-900 text-muted">{k.replace(/_/g, ' ')}: <span className="text-[#e4e4e7]">{v}</span></span>)}
          </div>
          {(scanResult.errors || scanResult.notes) && <div className="mt-2 text-[11.5px] leading-relaxed text-muted">{Array.isArray(scanResult.errors) ? scanResult.errors.join(' · ') : Array.isArray(scanResult.notes) ? scanResult.notes.join(' · ') : ''}</div>}
        </div>
      )}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatCard label="Repository findings" value={num(findings.length)} icon={<FileCode2 size={15} />} />
        <StatCard label="Masked secret indicators" value={num(secrets.length)} icon={<KeyRound size={15} />} accent={secrets.length > 0} hint="Raw values never stored" />
        <StatCard label="Code leak events" value={num(events.length)} icon={<GitCommitHorizontal size={15} />} />
        <StatCard label="GitHub code search" value={data.available ? 'Available' : 'Not configured'} icon={<BookOpen size={15} />} hint={data.available ? 'Token configured' : 'Requires GitHub token'} />
      </div>
      <Note tone="info">{data.note}</Note>

      <div>
        <SectionHeader title="Repository findings" subtitle="Pattern-based candidates from scanned public repositories that reference the company domain, credentials, configuration or other sensitive patterns. Each finding needs analyst validation." />
        {findings.length === 0 ? <div className="card"><EmptyState icon={<FileCode2 size={20} />} title="No repository findings stored" description={data.available ? 'Run a code leak scan to inspect public repositories associated with the company.' : 'A GitHub token is required for code search. Findings found by earlier scans would appear here.'} /></div> : (
          <TableWrap>
            <thead><tr><th>Finding</th><th>Repository & file</th><th>Type</th><th>Summary</th><th>Confidence</th><th>Verification</th><th>Observed</th></tr></thead>
            <tbody>
              {findings.map((f: any) => (
                <tr key={f.id}>
                  <td className="max-w-[200px]"><div className="font-semibold text-white">{f.title}</div><Chip tone="orange">{f.finding_type}</Chip></td>
                  <td className="max-w-[280px]"><div className="font-mono text-[11.5px] text-white">{f.repository_full_name}</div><div className="break-all font-mono text-[10.5px] text-muted">{f.file_path || '—'}</div>{f.html_url && <ExtLink href={f.html_url}>Open source file</ExtLink>}</td>
                  <td className="text-[11px] text-muted">{f.provider}</td>
                  <td className="max-w-[320px] text-[12px] leading-relaxed text-muted">{f.summary || '—'}</td>
                  <td>{pct(f.confidence)}</td>
                  <td><Chip>{f.verification_state}</Chip></td>
                  <td className="whitespace-nowrap text-[11px] text-muted">{fmtDate(f.observed_at)}</td>
                </tr>
              ))}
            </tbody>
          </TableWrap>
        )}
      </div>

      <div>
        <SectionHeader title="Exposed secret indicators (masked)" subtitle="Only a masked hint and metadata are stored. Raw secret values are never stored, displayed, logged, included in reports or sent to the AI agent." />
        {secrets.length === 0 ? <div className="card"><EmptyState icon={<KeyRound size={20} />} title="No secret indicators stored" description="Run a code leak scan on connected repositories. Only pattern-based indicators with masked values are stored." /></div> : (
          <div className="grid gap-3 lg:grid-cols-2">
            {secrets.map((s: any) => (
              <div key={s.id} className="card border-brand-red/20 p-4">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-brand-red/25 bg-brand-red/8 text-brand-red"><FileWarning size={15} /></div>
                  <span className="text-[13px] font-semibold text-white">{s.secret_type}</span>
                  <span className="rounded border border-ink-line bg-ink-950 px-2 py-0.5 font-mono text-[11.5px] text-[#ffb27a]">{s.masked_value}</span>
                  <Chip tone="muted">confidence {pct(s.confidence)}</Chip>
                </div>
                <div className="mt-2.5 break-all font-mono text-[11px] text-muted">{s.file_path || '—'}{s.commit_sha ? ` @ ${s.commit_sha.slice(0, 12)}` : ''}</div>
                <div className="mt-2 flex flex-wrap gap-1.5 text-[11px]"><span className="text-muted">Detection:</span><span className="text-[#d4d4d8]">{s.detection_source}</span><span className="text-muted">· Observed {fmtDate(s.observed_at)}</span></div>
                {s.remediation && <div className="mt-2.5 rounded-lg border border-ink-line bg-ink-900/60 p-2.5 text-[11.5px] leading-relaxed text-[#d4d4d8]"><span className="font-semibold text-white">Remediation:</span> {s.remediation}</div>}
              </div>
            ))}
          </div>
        )}
      </div>

      {events.length > 0 && (
        <div>
          <SectionHeader title="Code leak activity" subtitle="Recorded scan activity for this company." />
          <TableWrap>
            <thead><tr><th>Event</th><th>Summary</th><th>Occurred</th></tr></thead>
            <tbody>
              {events.map((e: any) => <tr key={e.id}><td><Chip>{e.event_type}</Chip></td><td className="text-[12px] text-muted">{e.summary || '—'}</td><td className="whitespace-nowrap text-[11px] text-muted">{fmtDate(e.occurred_at)}</td></tr>)}
            </tbody>
          </TableWrap>
        </div>
      )}
      <div className="flex items-start gap-2 px-1 text-[11px] leading-relaxed text-muted"><AlertTriangle size={13} className="mt-0.5 shrink-0" /> Do not attempt to validate or use any suspected secret value. Treat masked indicators as leads for the repository owner to rotate credentials. External repository content is untrusted.</div>
    </div>
  )
}

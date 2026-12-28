import { useEffect, useState } from 'react'
import { Download, FileJson, FileText, Loader2, Plus, Sparkles, X } from 'lucide-react'
import { api, post, errorText } from '../lib/api'
import { fmtDate, safeJson } from '../lib/format'
import { EmptyState, Loading, Note, Spinner, Toggle } from './ui'
import { MarkdownLite } from './Markdown'
import { useToast } from '../context/ToastContext'

export function ReportsDrawer({ companyId, open, onClose, canGenerate }: { companyId: string; open: boolean; onClose: () => void; canGenerate: boolean }) {
  const { toast } = useToast()
  const [reports, setReports] = useState<any[]>([])
  const [loading, setLoading] = useState(false)
  const [selected, setSelected] = useState<any>(null)
  const [loadingDoc, setLoadingDoc] = useState(false)
  const [generating, setGenerating] = useState(false)
  const [rtype, setRtype] = useState<'executive' | 'technical'>('executive')
  const [useAi, setUseAi] = useState(false)
  const [aiStatus, setAiStatus] = useState<any>(null)
  const [error, setError] = useState<string | null>(null)
  const [view, setView] = useState<'preview' | 'json'>('preview')
  const [creating, setCreating] = useState(false)

  const loadList = async (selectId?: string) => {
    if (!open) return
    setLoading(true); setError(null)
    try {
      const res = await api<{ reports: any[] }>(`/api/companies/${companyId}/reports`)
      setReports(res.reports)
      if (selectId) openReport(selectId)
      else if (res.reports.length > 0 && !selected) openReport(res.reports[0].id)
      else if (res.reports.length === 0) setSelected(null)
    } catch (e) { setError(errorText(e)) } finally { setLoading(false) }
  }

  const openReport = async (id: string) => {
    setLoadingDoc(true); setView('preview')
    try {
      const doc = await api(`/api/companies/${companyId}/reports/${id}`)
      setSelected(doc)
    } catch (e) { toast(errorText(e), 'error') } finally { setLoadingDoc(false) }
  }

  useEffect(() => {
    if (!open) return
    loadList()
    api('/api/ai/status').then(setAiStatus).catch(() => setAiStatus(null))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, companyId])

  const generate = async () => {
    setGenerating(true); setError(null)
    try {
      const doc = await post(`/api/companies/${companyId}/reports/generate`, { report_type: rtype, use_ai: useAi })
      toast('Report generated from stored evidence.', 'success')
      setCreating(false)
      setSelected(doc)
      setView('preview')
      const res = await api<{ reports: any[] }>(`/api/companies/${companyId}/reports`)
      setReports(res.reports)
    } catch (e) { setError(errorText(e)) } finally { setGenerating(false) }
  }

  if (!open) return null
  const aiReady = !!aiStatus?.can_chat

  return (
    <div className="fixed inset-0 z-[96] flex justify-end">
      <div className="absolute inset-0 bg-black/70 backdrop-blur-sm" onClick={onClose} />
      <aside className="relative z-10 flex h-full w-full max-w-5xl flex-col border-l border-ink-line bg-ink-900 shadow-panel animate-fade-up">
        <div className="flex items-center justify-between gap-3 border-b border-ink-line px-5 py-3.5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-ink-line bg-white p-1.5">
              <img src="/dwi-logo.svg" alt="DWI logo" className="h-full w-full object-contain" />
            </div>
            <div>
              <div className="font-display text-[15px] font-bold">Intelligence reports</div>
              <div className="text-[10.5px] text-muted">DWI-branded report with bar, column, donut, gauge, radar and stacked charts · Word (DOCX), Markdown and JSON</div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {canGenerate && <button className="btn-primary text-xs" onClick={() => { setCreating((v) => !v); setError(null) }}><Plus size={14} /> New report</button>}
            <button className="rounded-lg p-1.5 text-muted hover:bg-ink-800 hover:text-white" onClick={onClose}><X size={18} /></button>
          </div>
        </div>

        <div className="flex min-h-0 flex-1 flex-col lg:flex-row">
          {/* List */}
          <div className="max-h-[200px] w-full shrink-0 overflow-y-auto border-b border-ink-line p-3 lg:max-h-none lg:w-64 lg:border-b-0 lg:border-r">
            <div className="mb-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-muted">Saved reports</div>
            {loading && reports.length === 0 ? <div className="flex justify-center py-6"><Spinner /></div> : reports.length === 0 ? (
              <div className="px-1 py-4 text-[12px] text-muted">No reports yet. {canGenerate ? 'Generate the first report from real workspace data.' : 'A Company Admin or DWI analyst can generate one.'}</div>
            ) : (
              <div className="space-y-1">
                {reports.map((r) => (
                  <button key={r.id} onClick={() => openReport(r.id)} className={`w-full rounded-lg px-2.5 py-2 text-left transition ${selected?.id === r.id ? 'bg-ink-800' : 'hover:bg-ink-850'}`}>
                    <div className="line-clamp-2 text-[12.5px] font-medium text-[#e4e4e7]">{r.title}</div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[10.5px] text-muted">
                      <span className="chip border-ink-line bg-ink-900 px-1.5 py-0 text-[9.5px] capitalize">{r.report_type}</span>
                      {r.ai_assisted && <span className="chip border-brand-orange/30 bg-brand-orange/10 px-1.5 py-0 text-[9.5px] text-brand-orange">AI-assisted</span>}
                      <span>{fmtDate(r.created_at, false)}</span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Main */}
          <div className="min-h-0 flex-1 overflow-y-auto p-5">
            {creating && (
              <div className="mb-5 rounded-xl border border-brand-orange/25 bg-ink-850/80 p-4">
                <div className="text-[13px] font-semibold text-white">Generate a new report</div>
                <div className="mt-3 grid gap-2 sm:grid-cols-2">
                  <button type="button" onClick={() => setRtype('executive')} className={`rounded-lg border px-3 py-2.5 text-left ${rtype === 'executive' ? 'border-brand-orange/60 bg-brand-orange/8' : 'border-ink-line bg-ink-900/60'}`}><div className="text-[12.5px] font-semibold text-white">Executive</div><div className="mt-0.5 text-[11px] text-muted">Posture, priority findings and recommendations.</div></button>
                  <button type="button" onClick={() => setRtype('technical')} className={`rounded-lg border px-3 py-2.5 text-left ${rtype === 'technical' ? 'border-brand-orange/60 bg-brand-orange/8' : 'border-ink-line bg-ink-900/60'}`}><div className="text-[12.5px] font-semibold text-white">Technical</div><div className="mt-0.5 text-[11px] text-muted">Adds technology, repository and detailed exposure tables.</div></button>
                </div>
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <Toggle checked={useAi && aiReady} onChange={(v) => setUseAi(v && aiReady)} label="Add AI-assisted executive analysis" />
                    <div className="mt-1 text-[10.5px] text-muted">{aiReady ? 'Gemini writes a short labeled analysis from a structured facts summary. Deterministic sections stay unchanged.' : 'Gemini is not connected. The report will contain deterministic sections only.'}</div>
                  </div>
                  <button className="btn-primary text-xs" disabled={generating} onClick={generate}>{generating ? <Spinner size={13} /> : <Sparkles size={13} />} {generating ? 'Generating…' : 'Generate report'}</button>
                </div>
                {error && <div className="mt-3"><Note tone="danger">{error}</Note></div>}
              </div>
            )}

            {loadingDoc ? <Loading label="Loading report…" /> : !selected ? (
              <EmptyState icon={<FileText size={20} />} title="No report selected" description={canGenerate ? 'Press New report to build an evidence-backed report from the stored workspace data.' : 'Reports generated by your team will appear here.'} />
            ) : (
              <div>
                <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-ink-line pb-3">
                  <div className="flex min-w-0 items-center gap-3">
                    <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl border border-ink-line bg-white p-2.5 shadow-[0_8px_24px_-14px_rgba(123,92,230,0.9)]">
                      <img src="/dwi-logo.svg" alt="DWI logo" className="h-full w-full object-contain" />
                    </div>
                    <div className="min-w-0">
                      <div className="font-display text-[17px] font-bold text-white">{selected.title}</div>
                      <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-muted">
                        <span>Generated {fmtDate(selected.created_at)}</span>
                        <span>·</span><span className="capitalize">{selected.report_type}</span>
                        {selected.content_json?.company?.name && <><span>·</span><span>Prepared for {selected.content_json.company.name}</span></>}
                        {selected.ai_assisted && <span className="chip border-brand-orange/30 bg-brand-orange/10 text-brand-orange">AI-assisted section labeled</span>}
                      </div>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="flex rounded-lg border border-ink-line bg-ink-900 p-0.5 text-[11.5px]">
                      <button className={`rounded-md px-2.5 py-1.5 ${view === 'preview' ? 'bg-ink-800 text-white' : 'text-muted'}`} onClick={() => setView('preview')}>Preview</button>
                      <button className={`rounded-md px-2.5 py-1.5 ${view === 'json' ? 'bg-ink-800 text-white' : 'text-muted'}`} onClick={() => setView('json')}>JSON facts</button>
                    </div>
                    <a className="btn-primary text-xs" href={`/api/companies/${companyId}/reports/${selected.id}/download?format=docx`}><Download size={13} /> Word (DOCX)</a>
                    <a className="btn-ghost text-xs" href={`/api/companies/${companyId}/reports/${selected.id}/download?format=md`}><FileText size={13} /> Markdown</a>
                    <a className="btn-ghost text-xs" href={`/api/companies/${companyId}/reports/${selected.id}/download?format=json`}><FileJson size={13} /> JSON</a>
                  </div>
                </div>
                {view === 'preview' ? <MarkdownLite content={selected.content_markdown} /> : <pre className="max-h-[65vh] overflow-auto rounded-xl border border-ink-line bg-ink-950 p-4 font-mono text-[11px] leading-relaxed text-[#d4d4d8]">{safeJson(selected.content_json)}</pre>}
              </div>
            )}
          </div>
        </div>
      </aside>
    </div>
  )
}

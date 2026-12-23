import { useEffect, useState } from 'react'
import { Database, Download, Fingerprint, ShieldCheck, X } from 'lucide-react'
import { api, errorText } from '../lib/api'
import { fmtDate, safeJson } from '../lib/format'
import { KV, Loading, Note } from './ui'

export function EvidenceDrawer({ evidenceId, onClose }: { evidenceId: string | null; onClose: () => void }) {
  const [data, setData] = useState<any>(null)
  const [error, setError] = useState<string | null>(null)
  const [showRaw, setShowRaw] = useState(false)

  useEffect(() => {
    if (!evidenceId) { setData(null); return }
    setData(null); setError(null); setShowRaw(false)
    api(`/api/evidence/${evidenceId}`).then(setData).catch((e) => setError(errorText(e)))
  }, [evidenceId])

  if (!evidenceId) return null
  const ev = data?.evidence

  return (
    <div className="fixed inset-0 z-[95] flex justify-end">
      <div className="absolute inset-0 bg-black/70 backdrop-blur-sm" onClick={onClose} />
      <aside className="relative z-10 flex h-full w-full max-w-2xl flex-col border-l border-ink-line bg-ink-900 shadow-panel animate-fade-up">
        <div className="flex items-center justify-between border-b border-ink-line px-5 py-3.5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-ink-line bg-ink-850 text-brand-orange"><Database size={15} /></div>
            <div>
              <div className="font-display text-[15px] font-bold">Evidence artifact</div>
              <div className="text-[10.5px] text-muted">Encrypted at rest · content-addressed · access logged</div>
            </div>
          </div>
          <button className="rounded-lg p-1.5 text-muted hover:bg-ink-800 hover:text-white" onClick={onClose}><X size={18} /></button>
        </div>
        <div className="flex-1 overflow-y-auto p-5">
          {error ? <Note tone="danger">{error}</Note> : !data ? <Loading label="Decrypting evidence…" /> : (
            <div className="space-y-4">
              <div className="rounded-xl border border-ink-line bg-ink-850/70 p-4">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="chip border-ink-line bg-ink-900 text-muted">{ev.kind}</span>
                  {ev.source && <span className="chip border-ink-line bg-ink-900 text-muted">{ev.source}</span>}
                  <span className="ml-auto text-[11px] text-muted">Collected {fmtDate(ev.created_at)}</span>
                </div>
                <div className="mt-3 flex items-start gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3">
                  <Fingerprint size={15} className="mt-0.5 shrink-0 text-emerald-400" />
                  <div className="min-w-0">
                    <div className="text-[10.5px] font-semibold uppercase tracking-wider text-emerald-300/90">SHA-256 integrity digest</div>
                    <div className="mt-0.5 break-all font-mono text-[11px] text-[#d4d4d8]">{ev.sha256}</div>
                  </div>
                </div>
              </div>
              <div className="rounded-xl border border-ink-line bg-ink-850/50 px-4 py-1">
                <KV k="Finding" v={ev.finding_id || '—'} mono />
                <KV k="Asset" v={ev.asset || '—'} mono />
                <KV k="Discovery method" v={ev.discovery_method || '—'} />
                <KV k="Source" v={ev.source || '—'} />
                <KV k="Content type" v={ev.content_type || 'application/json'} mono />
                <KV k="Artifact size" v={ev.size_bytes ? `${ev.size_bytes.toLocaleString()} bytes` : '—'} />
                <KV k="Chain of custody" v={data.chain_of_custody} />
                <KV k="Integrity algorithm" v={`${data.integrity?.algorithm} · verified on write`} />
              </div>
              <div className="flex items-center justify-between">
                <div className="text-[12px] font-semibold text-white">Preserved artifact content</div>
                <div className="flex items-center gap-2">
                  <button className="btn-subtle text-[11.5px]" onClick={() => setShowRaw((v) => !v)}>{showRaw ? 'Show formatted' : 'Show raw text'}</button>
                  <a className="btn-ghost text-[11.5px]" href={`/api/evidence/${evidenceId}/raw`} target="_blank" rel="noopener noreferrer"><Download size={12} /> Open raw</a>
                </div>
              </div>
              <pre className="max-h-[420px] overflow-auto rounded-xl border border-ink-line bg-ink-950 p-4 font-mono text-[11px] leading-relaxed text-[#d4d4d8] whitespace-pre-wrap break-words">{showRaw ? (typeof data.content === 'string' ? data.content : safeJson(data.content)) : (typeof data.content === 'string' ? data.content : safeJson(data.content))}</pre>
              {data.truncated && <Note tone="warn">The artifact is larger than the viewer limit and may be truncated. Use Open raw for the complete encrypted original.</Note>}
              <div className="flex items-start gap-2 text-[11px] leading-relaxed text-muted"><ShieldCheck size={13} className="mt-0.5 shrink-0" /> Original artifacts are never modified. Viewing and raw access are recorded in the evidence access log and platform audit log.</div>
            </div>
          )}
        </div>
      </aside>
    </div>
  )
}

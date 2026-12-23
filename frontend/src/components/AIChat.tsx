import { FormEvent, KeyboardEvent, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { AlertTriangle, ArrowUp, Bot, ChevronDown, ChevronRight, FileText, History, Loader2, Plus, Search, Sparkles, Trash2, Wrench, X } from 'lucide-react'
import { api, del, post, errorText } from '../lib/api'
import { timeAgo } from '../lib/format'
import { useAuth } from '../context/AuthContext'
import { useCompanies } from '../context/CompanyContext'
import { useToast } from '../context/ToastContext'
import { MarkdownLite } from './Markdown'
import { Note, Spinner } from './ui'

interface AiMsg {
  id?: string
  role: 'user' | 'assistant'
  content: string
  citations?: any[]
  tool_calls?: any[]
  actions?: any[]
  created_at?: string
  error?: boolean
}
interface AiSessionRow { id: string; title: string | null; company_id: string | null; updated_at: string; created_at: string }

const FULL_PROMPTS = [
  "Summarize the company's overall security exposure.",
  'Show me all subdomains.',
  'Which of our assets have critical vulnerabilities?',
  'Find certificates expiring soon.',
  'Check whether our brand has suspicious lookalike domains.',
  'Show company email exposure from connected breach sources.',
  'Find related Dark Web mentions.',
  'Which exposed services need attention?',
  'Generate an executive intelligence report.',
]

export function AIChat({ companyId, investigationId, compact = false, showSessions = false, onClose }: { companyId?: string; investigationId?: string; compact?: boolean; showSessions?: boolean; onClose?: () => void }) {
  const { user, can, isSuperAdmin } = useAuth()
  const { companies, activeCompanyId, setActiveCompanyId } = useCompanies()
  const { toast } = useToast()
  const navigate = useNavigate()
  const [status, setStatus] = useState<any>(null)
  const [statusLoading, setStatusLoading] = useState(true)
  const [messages, setMessages] = useState<AiMsg[]>([])
  const [input, setInput] = useState('')
  const [sending, setSending] = useState(false)
  const [sessionId, setSessionId] = useState<string | null>(null)
  const [sessions, setSessions] = useState<AiSessionRow[]>([])
  const [expandedTools, setExpandedTools] = useState<Record<number, boolean>>({})
  const [error, setError] = useState<string | null>(null)
  const endRef = useRef<HTMLDivElement>(null)
  const taRef = useRef<HTMLTextAreaElement>(null)

  const contextCompany = useMemo(() => {
    if (companyId) return companies.find((c) => c.id === companyId) || null
    return companies.find((c) => c.id === activeCompanyId) || null
  }, [companyId, companies, activeCompanyId])
  const effectiveCompanyId = companyId || contextCompany?.id || undefined

  useEffect(() => {
    api('/api/ai/status').then(setStatus).catch(() => setStatus(null)).finally(() => setStatusLoading(false))
  }, [])

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' })
  }, [messages, sending])

  const loadSessions = async () => {
    if (!showSessions) return
    try {
      const res = await api<{ sessions: AiSessionRow[] }>('/api/ai/sessions')
      setSessions(res.sessions)
    } catch { /* ignore */ }
  }
  useEffect(() => { loadSessions() }, [showSessions])

  // Reset the conversation when the context changes (keep full-page session when explicitly resumed).
  useEffect(() => {
    if (!showSessions) {
      setMessages([])
      setSessionId(null)
      setError(null)
    }
  }, [effectiveCompanyId, investigationId, showSessions])

  const openSession = async (id: string) => {
    try {
      const res = await api<any>(`/api/ai/sessions/${id}`)
      setSessionId(id)
      const callsByText: Record<string, any[]> = {}
      setMessages((res.messages || []).map((m: any) => ({ id: m.id, role: m.role, content: m.content, citations: m.citations || [], created_at: m.created_at })))
      if (res.session?.company_id) setActiveCompanyId(res.session.company_id)
      setError(null)
      void callsByText
    } catch (e) { toast(errorText(e), 'error') }
  }

  const newChat = () => {
    setSessionId(null)
    setMessages([])
    setError(null)
    setInput('')
  }

  const removeSession = async (id: string) => {
    if (!confirm('Delete this AI conversation? The audit trail of tool calls and usage is kept.')) return
    try {
      await del(`/api/ai/sessions/${id}`)
      if (sessionId === id) newChat()
      loadSessions()
    } catch (e) { toast(errorText(e), 'error') }
  }

  const canChat = !!status?.can_chat && can('ai.use')

  const sendMessage = async (text?: string) => {
    const content = (text ?? input).trim()
    if (!content || sending || !canChat) return
    setError(null)
    setInput('')
    setMessages((prev) => [...prev, { role: 'user', content }])
    setSending(true)
    try {
      const res = await post<any>('/api/ai/chat', {
        message: content,
        company_id: effectiveCompanyId || null,
        investigation_id: investigationId || null,
        session_id: sessionId || null,
      })
      setSessionId(res.session_id)
      setMessages((prev) => [...prev, { role: 'assistant', content: res.message.content, citations: res.message.citations || [], tool_calls: res.tool_calls || [], actions: res.actions || [], created_at: res.message.created_at }])
      if (showSessions) loadSessions()
    } catch (e) {
      const msg = errorText(e)
      setError(msg)
      setMessages((prev) => [...prev, { role: 'assistant', content: msg, error: true }])
    } finally {
      setSending(false)
    }
  }

  const onSubmit = (e: FormEvent) => { e.preventDefault(); sendMessage() }
  const onKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMessage() }
  }

  const runAction = (a: any) => {
    if (a.type === 'investigation_draft') {
      if (compact) onClose?.()
      navigate(`/?domain=${encodeURIComponent(a.domain)}&scope=${encodeURIComponent(a.scope_mode || 'passive')}&draft=1`)
    } else if (a.type === 'report_draft') {
      if (compact) onClose?.()
      navigate(`/companies/${effectiveCompanyId}?tab=investigations&reports=1`)
    }
  }

  const sessionsCol = showSessions ? (
    <aside className="hidden w-60 shrink-0 flex-col border-r border-ink-line bg-ink-900/60 md:flex">
      <div className="p-3">
        <button className="btn-ghost w-full text-xs" onClick={newChat}><Plus size={14} /> New conversation</button>
      </div>
      <div className="flex items-center gap-1.5 px-4 pb-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-muted"><History size={12} /> History</div>
      <div className="flex-1 space-y-1 overflow-y-auto px-2 pb-4">
        {sessions.length === 0 && <div className="px-2 py-3 text-[12px] text-muted">No conversations yet.</div>}
        {sessions.map((s) => (
          <div key={s.id} className={`group flex items-start gap-1 rounded-lg px-2.5 py-2 text-left transition ${sessionId === s.id ? 'bg-ink-800' : 'hover:bg-ink-800/60'}`}>
            <button className="min-w-0 flex-1" onClick={() => openSession(s.id)}>
              <div className="truncate text-[12.5px] text-[#e4e4e7]">{s.title || 'Untitled conversation'}</div>
              <div className="mt-0.5 text-[10.5px] text-muted">{timeAgo(s.updated_at)}</div>
            </button>
            <button className="mt-0.5 text-muted opacity-0 transition hover:text-brand-red group-hover:opacity-100" onClick={() => removeSession(s.id)} title="Delete conversation"><Trash2 size={13} /></button>
          </div>
        ))}
      </div>
    </aside>
  ) : null

  const chatBody = (
    <div className="flex min-h-0 flex-1 flex-col">
      {/* Context bar */}
      <div className="flex flex-wrap items-center gap-2 border-b border-ink-line/70 px-4 py-2.5">
        {companyId ? (
          <span className="chip border-ink-line bg-ink-800/70 text-muted"><Search size={11} /> {contextCompany ? `${contextCompany.name} · ${contextCompany.primary_domain}` : 'Company context'}</span>
        ) : (
          <select className="rounded-md border border-ink-line bg-ink-800 px-2 py-1 text-[12px] text-white focus:outline-none max-w-[230px]" value={activeCompanyId || ''} onChange={(e) => { setActiveCompanyId(e.target.value || null); if (sessionId) newChat() }} aria-label="AI context company">
            <option value="">No company selected</option>
            {companies.map((c) => <option key={c.id} value={c.id}>{c.name} — {c.primary_domain}</option>)}
          </select>
        )}
        <span className="ml-auto inline-flex items-center gap-1 text-[10.5px] text-muted"><Sparkles size={11} className="text-brand-orange" /> {status?.connected ? status.model : 'Gemini'}</span>
      </div>

      {/* Messages */}
      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-4">
        {statusLoading ? (
          <div className="flex items-center justify-center py-10"><Spinner /></div>
        ) : !status ? (
          <Note tone="danger">Could not load AI status. Check the backend connection.</Note>
        ) : !canChat ? (
          <div className="mx-auto max-w-md space-y-3 py-6 text-center">
            <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl border border-ink-line bg-ink-800 text-muted"><Bot size={20} /></div>
            <div className="font-display text-[15px] font-semibold">AI agent is not available yet</div>
            <p className="text-[12.5px] leading-relaxed text-muted">{status.message}</p>
            {!status.enabled && status.configured && <p className="text-[12px] text-muted">Enable the provider in Settings to continue.</p>}
            <div className="pt-1">
              {isSuperAdmin ? (
                <Link to="/settings?tab=integrations&provider=gemini" onClick={() => compact && onClose?.()} className="btn-ghost text-xs">Open Gemini integration settings</Link>
              ) : (
                <span className="text-[11.5px] text-muted">Ask a Super Admin to connect Gemini in Settings → Integrations.</span>
              )}
            </div>
          </div>
        ) : messages.length === 0 ? (
          <div className="space-y-4">
            <div>
              <div className="font-display text-[15px] font-semibold">Ask about the selected company</div>
              <p className="mt-1 text-[12.5px] leading-relaxed text-muted">The agent retrieves stored records through backend tools. It never starts scans, saves reports or verifies findings without your confirmation. Every answer separates observed facts from assessments.</p>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(compact ? FULL_PROMPTS.slice(0, 5) : FULL_PROMPTS).map((p) => (
                <button key={p} className="rounded-lg border border-ink-line bg-ink-850 px-2.5 py-1.5 text-left text-[12px] text-[#d4d4d8] transition hover:border-brand-orange/40 hover:bg-ink-800" onClick={() => sendMessage(p)}>{p}</button>
              ))}
            </div>
            {!effectiveCompanyId && <Note tone="warn">No company is selected. Choose one above to let the agent query company assets. You can still ask it to draft a domain investigation.</Note>}
            <Note>Gemini is connected. Usage is tracked per workspace. Treat answers as analytical assistance and verify against evidence.</Note>
          </div>
        ) : (
          <div className="space-y-4">
            {messages.map((m, idx) => (
              <div key={m.id || idx} className={`flex ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}>
                <div className={`max-w-[92%] ${m.role === 'user' ? 'rounded-2xl rounded-br-md bg-brand-orange px-3.5 py-2.5 text-[13px] font-medium text-ink-950' : m.error ? 'w-full rounded-xl border border-brand-red/35 bg-brand-red/5 px-3.5 py-3 text-[12.5px] text-[#ffd1d3]' : 'w-full'}`}>
                  {m.role === 'user' ? m.content : m.error ? (
                    <div className="flex items-start gap-2"><AlertTriangle size={14} className="mt-0.5 shrink-0 text-brand-red" /><span>{m.content}</span></div>
                  ) : (
                    <>
                      <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-muted"><Bot size={12} className="text-brand-orange" /> DWI Agent</div>
                      <div className="mt-1"><MarkdownLite content={m.content} /></div>
                      {m.actions && m.actions.length > 0 && (
                        <div className="mt-2 flex flex-wrap gap-2">
                          {m.actions.map((a, ai) => (
                            <button key={ai} className="btn-ghost text-xs" onClick={() => runAction(a)}>
                              {a.type === 'investigation_draft' ? <Search size={13} /> : <FileText size={13} />} {a.label || 'Open draft'}
                            </button>
                          ))}
                        </div>
                      )}
                      {m.tool_calls && m.tool_calls.length > 0 && (
                        <div className="mt-2.5 rounded-lg border border-ink-line bg-ink-900/70">
                          <button className="flex w-full items-center gap-2 px-2.5 py-2 text-[11px] font-semibold uppercase tracking-wider text-muted hover:text-white" onClick={() => setExpandedTools((p) => ({ ...p, [idx]: !p[idx] }))}>
                            {expandedTools[idx] ? <ChevronDown size={12} /> : <ChevronRight size={12} />} <Wrench size={11} /> {m.tool_calls.length} backend tool{m.tool_calls.length > 1 ? 's' : ''} used
                          </button>
                          {expandedTools[idx] && (
                            <div className="space-y-1.5 border-t border-ink-line px-2.5 py-2">
                              {m.tool_calls.map((tc, ti) => (
                                <div key={ti} className="text-[11px]">
                                  <div className="flex items-center gap-2"><span className="font-mono text-[#ffb27a]">{tc.name}</span><span className={tc.status === 'success' ? 'text-emerald-400' : 'text-[#ff6b72]'}>{tc.status}</span></div>
                                  <div className="mt-0.5 break-all text-muted">{tc.arguments ? JSON.stringify(tc.arguments) : ''}</div>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                      {(!m.tool_calls || m.tool_calls.length === 0) && m.citations && m.citations.length > 0 && (
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {m.citations.map((c: any, ci: number) => <span key={ci} className="chip border-ink-line bg-ink-900 text-muted"><Wrench size={10} /> {c.name}</span>)}
                        </div>
                      )}
                    </>
                  )}
                </div>
              </div>
            ))}
            {sending && (
              <div className="flex items-center gap-2 px-1 text-[12px] text-muted"><Loader2 size={14} className="animate-spin text-brand-orange" /> The agent is querying backend tools…</div>
            )}
            <div ref={endRef} />
          </div>
        )}
      </div>

      {/* Composer */}
      <div className="border-t border-ink-line/70 bg-ink-900/60 p-3">
        {error && !messages.some((m) => m.error) && <div className="mb-2 text-[11.5px] text-[#ff8f95]">{error}</div>}
        <form onSubmit={onSubmit} className="relative">
          <textarea
            ref={taRef}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={onKey}
            rows={compact ? 2 : 2}
            disabled={!canChat || sending}
            placeholder={canChat ? 'Ask about assets, CVEs, brand, breaches, Dark Web or risk…' : 'AI agent unavailable'}
            className="input resize-none pr-12 text-[13px] leading-relaxed disabled:opacity-60 max-h-36"
          />
          <button type="submit" disabled={!canChat || sending || !input.trim()} className="absolute bottom-2.5 right-2.5 flex h-8 w-8 items-center justify-center rounded-lg bg-brand-orange text-ink-950 transition hover:bg-[#ff7d24] disabled:opacity-30" title="Send (Enter)">
            {sending ? <Loader2 size={15} className="animate-spin" /> : <ArrowUp size={16} />}
          </button>
        </form>
        <div className="mt-1.5 flex items-center justify-between text-[10.5px] text-muted">
          <span>Enter to send · Shift+Enter for a new line</span>
          {status?.usage && <span>{status.usage.requests} request{status.usage.requests === 1 ? '' : 's'} · {status.usage.input_tokens + status.usage.output_tokens} tokens</span>}
        </div>
      </div>
    </div>
  )

  if (showSessions) {
    return (
      <div className="card flex min-h-[560px] overflow-hidden" style={{ height: compact ? '65vh' : 'calc(100vh - 220px)' }}>
        {sessionsCol}
        <div className="flex min-w-0 flex-1 flex-col">{chatBody}</div>
        {onClose && <button className="absolute right-3 top-3 text-muted hover:text-white" onClick={onClose}><X size={18} /></button>}
      </div>
    )
  }
  return chatBody
}

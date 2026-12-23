export function fmtDate(v?: string | null, withTime = true): string {
  if (!v) return '—'
  const d = new Date(v)
  if (isNaN(d.getTime())) return '—'
  return d.toLocaleString(undefined, withTime ? { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' } : { year: 'numeric', month: 'short', day: '2-digit' })
}

export function timeAgo(v?: string | null): string {
  if (!v) return '—'
  const d = new Date(v).getTime()
  if (isNaN(d)) return '—'
  const s = Math.max(1, Math.floor((Date.now() - d) / 1000))
  if (s < 60) return `${s}s ago`
  const m = Math.floor(s / 60)
  if (m < 60) return `${m}m ago`
  const h = Math.floor(m / 60)
  if (h < 24) return `${h}h ago`
  const days = Math.floor(h / 24)
  return `${days}d ago`
}

export function num(v: any): string {
  if (v === null || v === undefined || v === '') return '—'
  const n = Number(v)
  if (isNaN(n)) return String(v)
  return n.toLocaleString()
}

export function pct(v: any): string {
  if (v === null || v === undefined) return '—'
  return `${Math.round(Number(v) * 100)}%`
}

export function truncate(s: string, n = 120): string {
  if (!s) return ''
  return s.length > n ? s.slice(0, n - 1) + '…' : s
}

export function evidenceText(v: any): string {
  if (v === null || v === undefined || v === '') return ''
  if (typeof v === 'string') return v
  if (typeof v === 'number' || typeof v === 'boolean') return String(v)
  if (typeof v === 'object') {
    if (typeof v.detail === 'string') return v.detail
    if (typeof v.message === 'string') return v.message
    try { return JSON.stringify(v) } catch { return '' }
  }
  return String(v)
}

export function safeJson(v: any): string {
  try { return JSON.stringify(v, null, 2) } catch { return String(v) }
}

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']

export function severityColor(sev?: string | null): string {
  switch ((sev || '').toLowerCase()) {
    case 'critical': return 'text-[#ff4d55] border-[#ff4d55]/35 bg-[#E31B23]/12'
    case 'high': return 'text-[#ff8a4c] border-[#ff8a4c]/35 bg-[#FF6A00]/10'
    case 'medium': return 'text-[#f5c451] border-[#f5c451]/30 bg-[#f5c451]/8'
    case 'low': return 'text-[#7cc7ff] border-[#7cc7ff]/25 bg-[#7cc7ff]/8'
    default: return 'text-muted border-ink-line bg-ink-800/60'
  }
}

export function statusColor(status?: string | null): string {
  const s = (status || '').toLowerCase()
  if (['connected', 'completed', 'resolved', 'verified', 'online', 'success', 'ok'].includes(s)) return 'text-emerald-300 border-emerald-400/30 bg-emerald-500/10'
  if (['running', 'pending', 'new', 'untested', 'waiting_for_worker', 'observed'].includes(s)) return 'text-sky-300 border-sky-400/30 bg-sky-500/10'
  if (['partial', 'corroborated', 'medium'].includes(s)) return 'text-amber-300 border-amber-400/30 bg-amber-500/10'
  if (['failed', 'error', 'unavailable', 'cancelled', 'rejected', 'high', 'critical'].includes(s)) return 'text-[#ff6b72] border-[#ff6b72]/30 bg-[#E31B23]/10'
  if (['not_configured', 'disabled'].includes(s)) return 'text-muted border-ink-line bg-ink-800/60'
  return 'text-muted border-ink-line bg-ink-800/60'
}

export function riskTone(score?: number | null, grade?: string | null): { text: string; stroke: string; bg: string; label: string } {
  const s = score ?? 0
  if (grade === 'F' || s >= 80) return { text: 'text-[#ff4d55]', stroke: '#E31B23', bg: 'bg-[#E31B23]/10', label: 'Critical' }
  if (grade === 'D' || s >= 60) return { text: 'text-[#ff8a4c]', stroke: '#FF6A00', bg: 'bg-[#FF6A00]/10', label: 'High' }
  if (grade === 'C' || s >= 40) return { text: 'text-amber-300', stroke: '#f5c451', bg: 'bg-amber-400/10', label: 'Moderate' }
  if (grade === 'B' || s >= 20) return { text: 'text-sky-300', stroke: '#7cc7ff', bg: 'bg-sky-400/10', label: 'Low' }
  return { text: 'text-emerald-300', stroke: '#34d399', bg: 'bg-emerald-400/10', label: 'Minimal' }
}

export const ROLE_LABEL: Record<string, string> = {
  SUPER_ADMIN: 'Super Admin',
  COMPANY_ADMIN: 'Company Admin',
  DWI_EMPLOYEE: 'DWI Employee',
  COMPANY_EMPLOYEE: 'Company Employee',
}

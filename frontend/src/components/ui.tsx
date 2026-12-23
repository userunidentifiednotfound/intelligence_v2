import { ReactNode, useEffect } from 'react'
import { AlertCircle, CheckCircle2, Loader2, X, Inbox, ExternalLink } from 'lucide-react'
import { fmtDate, riskTone, statusColor } from '../lib/format'

export function Spinner({ size = 16, className = '' }: { size?: number; className?: string }) {
  return <Loader2 size={size} className={`animate-spin ${className}`} />
}

export function Loading({ label = 'Loading…' }: { label?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-16 text-muted">
      <Spinner size={22} className="text-brand-orange" />
      <span className="text-[13px]">{label}</span>
    </div>
  )
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="card flex flex-col items-center justify-center gap-3 px-6 py-12 text-center">
      <div className="flex h-11 w-11 items-center justify-center rounded-full bg-brand-red/10 border border-brand-red/30 text-brand-red"><AlertCircle size={20} /></div>
      <p className="text-[13px] text-[#e4e4e7] max-w-md">{message}</p>
      {onRetry && <button className="btn-ghost text-xs" onClick={onRetry}>Try again</button>}
    </div>
  )
}

export function EmptyState({ title, description, icon, action }: { title: string; description?: string; icon?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2.5 px-6 py-12 text-center">
      <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-ink-line bg-ink-900 text-muted">{icon || <Inbox size={19} />}</div>
      <div className="font-display text-[15px] font-semibold text-white">{title}</div>
      {description && <p className="max-w-md text-[12.5px] leading-relaxed text-muted">{description}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  )
}

export function StatusChip({ status, label }: { status?: string | null; label?: string }) {
  return <span className={`chip ${statusColor(status)}`}>{(label || status || 'unknown').replace(/_/g, ' ')}</span>
}

export function Chip({ children, tone = 'muted' }: { children: ReactNode; tone?: 'muted' | 'red' | 'orange' | 'green' | 'blue' }) {
  const map: Record<string, string> = {
    muted: 'text-muted border-ink-line bg-ink-800/60',
    red: 'text-[#ff6b72] border-[#ff6b72]/30 bg-[#E31B23]/10',
    orange: 'text-[#ff9a57] border-[#FF6A00]/35 bg-[#FF6A00]/10',
    green: 'text-emerald-300 border-emerald-400/30 bg-emerald-500/10',
    blue: 'text-sky-300 border-sky-400/30 bg-sky-500/10',
  }
  return <span className={`chip ${map[tone]}`}>{children}</span>
}

export function StatCard({ label, value, icon, hint, accent }: { label: string; value: ReactNode; icon?: ReactNode; hint?: string; accent?: boolean }) {
  return (
    <div className={`card p-4 ${accent ? 'border-brand-red/30' : ''}`}>
      <div className="flex items-center justify-between gap-2">
        <div className="text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">{label}</div>
        {icon && <div className={`${accent ? 'text-brand-red' : 'text-muted'}`}>{icon}</div>}
      </div>
      <div className="mt-2 font-display text-2xl font-bold leading-none text-white">{value}</div>
      {hint && <div className="mt-1.5 text-[11.5px] text-muted">{hint}</div>}
    </div>
  )
}

export function RiskRing({ score, grade, size = 92, label = true }: { score?: number | null; grade?: string | null; size?: number; label?: boolean }) {
  const s = Math.max(0, Math.min(100, Number(score ?? 0)))
  const tone = riskTone(score, grade)
  const r = (size - 10) / 2
  const c = 2 * Math.PI * r
  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} stroke="#292929" strokeWidth="7" fill="none" />
        <circle cx={size / 2} cy={size / 2} r={r} stroke={score === null || score === undefined ? '#3f3f46' : tone.stroke} strokeWidth="7" fill="none" strokeDasharray={c} strokeDashoffset={c * (1 - s / 100)} strokeLinecap="round" style={{ transition: 'stroke-dashoffset .6s ease' }} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className={`font-display text-xl font-bold leading-none ${tone.text}`}>{score === null || score === undefined ? '—' : Math.round(s)}</span>
        {label && <span className="mt-0.5 text-[9px] font-semibold uppercase tracking-wider text-muted">{grade ? `Grade ${grade}` : 'Risk'}</span>}
      </div>
    </div>
  )
}

export function SectionHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 className="font-display text-[17px] font-bold text-white">{title}</h2>
        {subtitle && <div className="mt-0.5 max-w-3xl text-[12.5px] leading-relaxed text-muted">{subtitle}</div>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

export function Note({ children, tone = 'info' }: { children: ReactNode; tone?: 'info' | 'warn' | 'danger' | 'ok' }) {
  const map = {
    info: 'border-ink-line bg-ink-900/70 text-muted',
    warn: 'border-amber-500/25 bg-amber-500/5 text-amber-100/85',
    danger: 'border-brand-red/30 bg-brand-red/5 text-[#ffd1d3]',
    ok: 'border-emerald-500/25 bg-emerald-500/5 text-emerald-100/85',
  }
  return <div className={`rounded-lg border px-3.5 py-2.5 text-[12px] leading-relaxed ${map[tone]}`}>{children}</div>
}

export function Modal({ open, onClose, title, children, width = 'max-w-lg' }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode; width?: string }) {
  useEffect(() => {
    if (!open) return
    const fn = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', fn)
    return () => window.removeEventListener('keydown', fn)
  }, [open, onClose])
  if (!open) return null
  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center p-4">
      <div className="absolute inset-0 bg-black/75 backdrop-blur-sm" onClick={onClose} />
      <div className={`relative z-10 w-full ${width} max-h-[88vh] overflow-y-auto rounded-2xl border border-ink-line bg-ink-900 shadow-panel animate-fade-up`}>
        <div className="sticky top-0 z-10 flex items-center justify-between gap-3 border-b border-ink-line bg-ink-900/95 px-5 py-3.5 backdrop-blur">
          <div className="font-display text-[15px] font-bold">{title}</div>
          <button className="text-muted hover:text-white" onClick={onClose}><X size={18} /></button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  )
}

export function KV({ k, v, mono }: { k: string; v: ReactNode; mono?: boolean }) {
  return (
    <div className="flex flex-col gap-0.5 py-2 sm:flex-row sm:gap-4">
      <div className="w-44 shrink-0 text-[11px] font-semibold uppercase tracking-wider text-muted">{k}</div>
      <div className={`min-w-0 flex-1 text-[13px] text-[#e4e4e7] break-words ${mono ? 'font-mono text-[12px]' : ''}`}>{v === null || v === undefined || v === '' ? '—' : v}</div>
    </div>
  )
}

export function TableWrap({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <div className={`card overflow-hidden ${className}`}><div className="max-h-[560px] overflow-auto"><table className="table-base">{children}</table></div></div>
}

export function CopyButton({ text }: { text: string }) {
  const copy = () => { navigator.clipboard?.writeText(text) }
  return <button onClick={copy} className="text-muted hover:text-white" title="Copy"><CheckCircle2 size={13} className="opacity-60" /></button>
}

export function ExtLink({ href, children }: { href: string; children: ReactNode }) {
  return <a href={href} target="_blank" rel="noopener noreferrer" className="link inline-flex items-center gap-1 break-all">{children}<ExternalLink size={11} className="shrink-0" /></a>
}

export function Time({ v, withTime = true }: { v?: string | null; withTime?: boolean }) {
  return <span title={v || ''}>{fmtDate(v, withTime)}</span>
}

export function Toggle({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label?: string }) {
  return (
    <button type="button" role="switch" aria-checked={checked} onClick={() => onChange(!checked)} className="inline-flex items-center gap-2 text-[12.5px] text-[#d4d4d8]">
      <span className={`relative h-5 w-9 rounded-full transition ${checked ? 'bg-brand-orange' : 'bg-ink-line'}`}>
        <span className={`absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all ${checked ? 'left-[18px]' : 'left-0.5'}`} />
      </span>
      {label}
    </button>
  )
}

export function ProgressBar({ value, tone = '#FF6A00' }: { value: number; tone?: string }) {
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-ink-line/70">
      <div className="h-full rounded-full transition-all duration-500" style={{ width: `${Math.max(0, Math.min(100, value))}%`, background: tone }} />
    </div>
  )
}

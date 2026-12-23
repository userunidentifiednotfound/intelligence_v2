import { FormEvent, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Check, KeyRound, LogOut, ShieldAlert, X } from 'lucide-react'
import { AuthShell } from './Login'
import { useAuth } from '../context/AuthContext'
import { post, errorText } from '../lib/api'
import { Spinner } from '../components/ui'

export default function ChangePassword() {
  const { user, refresh, logout } = useAuth()
  const navigate = useNavigate()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const rules = useMemo(() => [
    { label: 'At least 12 characters', ok: next.length >= 12 },
    { label: 'Uppercase and lowercase letters', ok: /[A-Z]/.test(next) && /[a-z]/.test(next) },
    { label: 'At least one number', ok: /\d/.test(next) },
    { label: 'At least one symbol', ok: /[^A-Za-z0-9]/.test(next) },
    { label: 'Does not contain your username', ok: !!next && !next.toLowerCase().includes((user?.username || '').toLowerCase()) },
  ], [next, user?.username])
  const allOk = rules.every((r) => r.ok) && next === confirm && next !== current && !!current

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!allOk) return
    setBusy(true); setError(null)
    try {
      await post('/api/auth/change-password', { current_password: current, new_password: next })
      await refresh()
      window.dispatchEvent(new CustomEvent('dwi:user-updated'))
      navigate('/', { replace: true })
    } catch (err) {
      setError(errorText(err))
    } finally { setBusy(false) }
  }

  return (
    <AuthShell>
      <div className="card p-6 sm:p-7">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-brand-orange/30 bg-brand-orange/10 text-brand-orange"><ShieldAlert size={19} /></div>
          <div>
            <h2 className="font-display text-[20px] font-bold leading-tight">Set your own password</h2>
            <p className="text-[12px] text-muted">Required before your first workspace session.</p>
          </div>
        </div>
        <div className="mt-4 rounded-lg border border-ink-line bg-ink-900/70 px-3.5 py-2.5 text-[12px] text-muted">
          Signed in as <span className="font-semibold text-white">{user?.display_name}</span> (@{user?.username}). Your initial password must be replaced.
        </div>
        <form onSubmit={submit} className="mt-5 space-y-4">
          <div><label className="label">Current password</label><input className="input" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required autoFocus /></div>
          <div><label className="label">New password</label><input className="input" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} required /></div>
          <div><label className="label">Confirm new password</label><input className="input" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required /></div>
          <div className="grid grid-cols-1 gap-1.5 rounded-lg border border-ink-line bg-ink-900/60 p-3 sm:grid-cols-2">
            {rules.map((r) => <div key={r.label} className={`flex items-center gap-1.5 text-[11.5px] ${r.ok ? 'text-emerald-300' : 'text-muted'}`}>{r.ok ? <Check size={12} /> : <X size={12} />} {r.label}</div>)}
            <div className={`flex items-center gap-1.5 text-[11.5px] ${next && confirm && next === confirm ? 'text-emerald-300' : 'text-muted'}`}>{next && confirm && next === confirm ? <Check size={12} /> : <X size={12} />} Passwords match</div>
          </div>
          {error && <div className="rounded-lg border border-brand-red/35 bg-brand-red/8 px-3.5 py-2.5 text-[12.5px] text-[#ffd1d3]">{error}</div>}
          <button type="submit" disabled={busy || !allOk} className="btn-primary w-full py-3">{busy ? <Spinner /> : <KeyRound size={15} />} Save password and continue</button>
          <button type="button" className="btn-subtle w-full text-xs" onClick={async () => { await logout(); navigate('/login') }}><LogOut size={13} /> Sign out instead</button>
        </form>
      </div>
    </AuthShell>
  )
}

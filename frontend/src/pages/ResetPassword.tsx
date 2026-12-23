import { FormEvent, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { ArrowLeft, KeyRound, ShieldCheck } from 'lucide-react'
import { AuthShell } from './Login'
import { post, errorText } from '../lib/api'
import { Spinner } from '../components/ui'

export default function ResetPassword() {
  const [params] = useSearchParams()
  const navigate = useNavigate()
  const [username, setUsername] = useState(params.get('username') || '')
  const [token, setToken] = useState(params.get('token') || '')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (password !== confirm) { setError('The new passwords do not match.'); return }
    setBusy(true); setError(null)
    try {
      await post('/api/auth/reset-password', { username: username.trim(), token: token.trim(), new_password: password })
      setDone(true)
    } catch (err) {
      setError(errorText(err))
    } finally { setBusy(false) }
  }

  if (done) {
    return (
      <AuthShell>
        <div className="card p-7 text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-300"><ShieldCheck size={22} /></div>
          <h2 className="mt-4 font-display text-xl font-bold">Password reset complete</h2>
          <p className="mt-2 text-[13px] leading-relaxed text-muted">Your password was changed and existing sessions were revoked. Sign in with your new password.</p>
          <button className="btn-primary mt-5 w-full" onClick={() => navigate('/login')}>Go to sign in</button>
        </div>
      </AuthShell>
    )
  }

  return (
    <AuthShell>
      <Link to="/login" className="mb-6 inline-flex items-center gap-1.5 text-[12px] text-muted hover:text-white"><ArrowLeft size={14} /> Back to sign in</Link>
      <h2 className="font-display text-[26px] font-extrabold tracking-tight">Reset your password</h2>
      <p className="mt-1.5 text-[13px] leading-relaxed text-muted">Enter the one-time reset token from your administrator and choose a new password.</p>
      <form onSubmit={submit} className="mt-6 space-y-4">
        <div><label className="label">Username</label><input className="input" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required /></div>
        <div><label className="label">Reset token</label><input className="input font-mono text-[12px]" value={token} onChange={(e) => setToken(e.target.value)} required placeholder="One-time token" /></div>
        <div><label className="label">New password</label><input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" required /></div>
        <div><label className="label">Confirm new password</label><input className="input" type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" required /></div>
        <p className="text-[11.5px] leading-relaxed text-muted">Minimum 12 characters with uppercase, lowercase, a number and a symbol. Do not reuse your username.</p>
        {error && <div className="rounded-lg border border-brand-red/35 bg-brand-red/8 px-3.5 py-2.5 text-[12.5px] text-[#ffd1d3]">{error}</div>}
        <button type="submit" disabled={busy} className="btn-primary w-full py-3">{busy ? <Spinner /> : <KeyRound size={15} />} Reset password</button>
      </form>
    </AuthShell>
  )
}

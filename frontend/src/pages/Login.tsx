import { FormEvent, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { ArrowRight, Eye, EyeOff, Lock, ShieldCheck, Crosshair, Network, Sparkles } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { errorText } from '../lib/api'
import { Spinner } from '../components/ui'

export function AuthShell({ children }: { children: React.ReactNode }) {
  return (
    <div className="relative flex min-h-screen">
      <div className="pointer-events-none absolute inset-0 grid-bg opacity-70" />
      <div className="relative z-10 hidden w-[46%] flex-col justify-between border-r border-ink-line/70 bg-ink-900/60 p-10 backdrop-blur-xl lg:flex xl:p-14">
        <div className="flex items-center gap-3">
          <div className="relative flex h-11 w-11 items-center justify-center rounded-xl bg-gradient-to-br from-brand-red to-brand-deep shadow-[0_10px_30px_-10px_rgba(227,27,35,0.9)]">
            <ShieldCheck size={21} className="text-white" />
            <span className="absolute -right-0.5 -top-0.5 h-2.5 w-2.5 rounded-full bg-brand-orange ring-2 ring-ink-900" />
          </div>
          <div className="leading-none">
            <div className="font-display text-2xl font-extrabold tracking-tight">DWI</div>
            <div className="mt-1 text-[9px] font-semibold uppercase tracking-[0.22em] text-muted">Dark Web Intelligence</div>
          </div>
        </div>
        <div className="max-w-lg">
          <div className="mb-5 inline-flex items-center gap-2 rounded-full border border-brand-red/25 bg-brand-red/5 px-3 py-1 text-[11px] font-semibold text-[#ff9a9e]">
            <span className="h-1.5 w-1.5 rounded-full bg-brand-red" /> Domain-first company intelligence
          </div>
          <h1 className="font-display text-[42px] font-extrabold leading-[1.08] tracking-tight xl:text-[50px]">
            Understand everything exposed about your company.
          </h1>
          <p className="mt-5 max-w-md text-[14px] leading-relaxed text-muted">
            Enter one primary domain. DWI maps your digital footprint, correlates vulnerabilities and threat intelligence, and helps you respond from a single evidence-backed workspace.
          </p>
          <div className="mt-9 space-y-3.5">
            {[
              { icon: Crosshair, title: 'One investigation workflow', text: 'Discover domains, infrastructure, certificates, technologies, CVEs, repositories and brand indicators.' },
              { icon: Network, title: 'Correlated company profile', text: 'Every finding keeps its source, confidence, verification state and evidence hash.' },
              { icon: Sparkles, title: 'AI agent with real tools', text: 'Answers are grounded in stored tenant-scoped records — never invented findings.' },
            ].map((f) => (
              <div key={f.title} className="flex items-start gap-3">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-ink-line bg-ink-850 text-brand-orange"><f.icon size={15} /></div>
                <div>
                  <div className="text-[13px] font-semibold text-white">{f.title}</div>
                  <div className="mt-0.5 text-[12px] leading-relaxed text-muted">{f.text}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
        <div className="text-[11px] text-[#5f5f68]">DWI · Dark Web Intelligence Platform · Authorized use only</div>
      </div>
      <div className="relative z-10 flex flex-1 items-center justify-center p-5 sm:p-10">
        <div className="w-full max-w-[400px]">{children}</div>
      </div>
    </div>
  )
}

export default function Login() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [show, setShow] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!username.trim() || !password) return
    setBusy(true); setError(null)
    try {
      const user = await login(username.trim(), password)
      if (user.must_change_password) {
        navigate('/change-password', { replace: true })
      } else {
        const from = (location.state as any)?.from
        navigate(from && from !== '/login' ? from : '/', { replace: true })
      }
    } catch (err) {
      setError(errorText(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <AuthShell>
      <div className="mb-8 flex items-center gap-3 lg:hidden">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-brand-red to-brand-deep"><ShieldCheck size={19} /></div>
        <div><div className="font-display text-xl font-extrabold">DWI</div><div className="text-[8px] font-semibold uppercase tracking-[0.2em] text-muted">Dark Web Intelligence</div></div>
      </div>
      <div className="mb-7">
        <h2 className="font-display text-[28px] font-extrabold tracking-tight">Sign in</h2>
        <p className="mt-1.5 text-[13px] text-muted">Use your DWI account to access your workspace.</p>
      </div>
      <form onSubmit={submit} className="space-y-4">
        <div>
          <label className="label" htmlFor="username">Username</label>
          <input id="username" className="input" autoComplete="username" autoFocus value={username} onChange={(e) => setUsername(e.target.value)} placeholder="your.username" />
        </div>
        <div>
          <div className="flex items-center justify-between">
            <label className="label" htmlFor="password">Password</label>
            <Link to="/reset-password" className="mb-1.5 text-[11.5px] text-muted hover:text-brand-orange">Reset with a token</Link>
          </div>
          <div className="relative">
            <input id="password" className="input pr-10" type={show ? 'text' : 'password'} autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Enter your password" />
            <button type="button" onClick={() => setShow((v) => !v)} className="absolute right-3 top-1/2 -translate-y-1/2 text-muted hover:text-white" aria-label="Toggle password visibility">{show ? <EyeOff size={16} /> : <Eye size={16} />}</button>
          </div>
        </div>
        {error && <div className="rounded-lg border border-brand-red/35 bg-brand-red/8 px-3.5 py-2.5 text-[12.5px] text-[#ffd1d3]">{error}</div>}
        <button type="submit" disabled={busy || !username.trim() || !password} className="btn-primary w-full py-3">
          {busy ? <Spinner size={16} /> : <Lock size={15} />} Sign in securely <ArrowRight size={15} />
        </button>
      </form>
      <div className="mt-6 rounded-xl border border-ink-line/70 bg-ink-900/60 p-3.5 text-[11.5px] leading-relaxed text-muted">
        Accounts created by an administrator require a password change at first sign-in. Password reset tokens are issued by an administrator and expire after one hour.
      </div>
      <div className="mt-6 flex items-center justify-center gap-2 text-[11px] text-[#5f5f68]"><ShieldCheck size={12} /> Server-side sessions · Argon2 password hashing · Role-based access</div>
    </AuthShell>
  )
}

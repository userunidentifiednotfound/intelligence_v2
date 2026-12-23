import { FormEvent, useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Activity, Building2, Check, KeyRound, Lock, Plus, RefreshCw, ScrollText, Settings2, ShieldCheck, UserRound, X } from 'lucide-react'
import { api, errorText, post } from '../lib/api'
import { useAuth } from '../context/AuthContext'
import { useToast } from '../context/ToastContext'
import { Chip, Loading, Note, SectionHeader, Spinner, StatusChip, TableWrap } from '../components/ui'
import { fmtDate, ROLE_LABEL, timeAgo } from '../lib/format'
import { IntegrationsTab } from './settings/IntegrationsTab'
import { UsersTab } from './settings/UsersTab'

export default function Settings() {
  const { user, isSuperAdmin, isAdmin, refresh } = useAuth()
  const [params, setParams] = useSearchParams()
  const tabs = useMemo(() => {
    const base = [
      { key: 'account', label: 'Account', icon: UserRound },
      { key: 'integrations', label: 'Integrations', icon: Settings2 },
    ]
    if (isAdmin) base.push({ key: 'users', label: 'Users', icon: ShieldCheck } as any)
    if (isSuperAdmin) base.push({ key: 'organizations', label: 'Organizations', icon: Building2 } as any, { key: 'audit', label: 'Audit logs', icon: ScrollText } as any)
    return base
  }, [isAdmin, isSuperAdmin])
  const qTab = params.get('tab') || 'account'
  const tab = tabs.some((t) => t.key === qTab) ? qTab : 'account'
  const focusProvider = params.get('provider')

  const selectTab = (k: string) => {
    const next = new URLSearchParams(params); next.set('tab', k); next.delete('provider'); setParams(next, { replace: true })
  }

  return (
    <div className="space-y-5">
      <SectionHeader title="Settings" subtitle="Your account, centralized integration configuration, user administration and audit logs. Administration options appear only for authorized roles." />
      <div className="rounded-xl border border-ink-line/70 bg-ink-900/80 p-1.5">
        <div className="flex gap-0.5 overflow-x-auto">
          {tabs.map((t: any) => <button key={t.key} onClick={() => selectTab(t.key)} className={`tab ${tab === t.key ? 'tab-active' : ''}`}><t.icon size={14} /> {t.label}</button>)}
        </div>
      </div>
      {tab === 'account' && <AccountTab />}
      {tab === 'integrations' && <IntegrationsTab focusProvider={focusProvider} />}
      {tab === 'users' && isAdmin && <UsersTab isSuperAdmin={isSuperAdmin} />}
      {tab === 'organizations' && isSuperAdmin && <OrganizationsTab />}
      {tab === 'audit' && isSuperAdmin && <AuditTab />}
      {!user && <Loading />}
    </div>
  )
}

function AccountTab() {
  const { user, refresh } = useAuth()
  const { toast } = useToast()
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
  const ok = rules.every((r) => r.ok) && next === confirm && next !== current && !!current

  const change = async (e: FormEvent) => {
    e.preventDefault(); setError(null)
    if (!ok) return
    setBusy(true)
    try {
      await post('/api/auth/change-password', { current_password: current, new_password: next })
      setCurrent(''); setNext(''); setConfirm('')
      await refresh()
      toast('Password changed. All other active sessions were revoked.', 'success')
    } catch (err) { setError(errorText(err)) } finally { setBusy(false) }
  }

  if (!user) return null
  return (
    <div className="grid gap-5 xl:grid-cols-2">
      <section className="card p-5">
        <div className="flex items-center gap-3">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-gradient-to-br from-ink-800 to-ink-900 font-display text-[16px] font-bold text-brand-orange ring-1 ring-ink-line">{user.display_name.slice(0, 2).toUpperCase()}</div>
          <div><div className="font-display text-[17px] font-bold text-white">{user.display_name}</div><div className="mt-0.5 font-mono text-[11.5px] text-muted">@{user.username}</div></div>
          <div className="ml-auto"><Chip tone="orange">{ROLE_LABEL[user.role] || user.role}</Chip></div>
        </div>
        <div className="mt-4 space-y-2 rounded-xl border border-ink-line bg-ink-900/60 p-4 text-[12.5px]">
          <Row label="Email" value={user.email || '—'} />
          <Row label="Workspace" value={`${user.tenant.name} (${user.tenant.slug})`} />
          <Row label="Roles" value={user.roles.map((r) => ROLE_LABEL[r] || r).join(', ')} />
          <Row label="Cross-tenant access" value={user.cross_tenant ? 'Yes — authorized DWI role' : 'No — own workspace only'} />
          <Row label="Memberships" value={user.memberships.map((m) => m.name).join(', ')} />
          <Row label="MFA-ready" value={user.mfa_enabled ? 'MFA enabled' : 'MFA fields present; TOTP enrollment not enabled in this build'} />
        </div>
        <div className="mt-4">
          <div className="mb-2 text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">Effective permissions ({user.permissions.includes('*') ? 'all' : user.permissions.length})</div>
          <div className="flex flex-wrap gap-1.5">{user.permissions.includes('*') ? <Chip tone="red">Wildcard — all platform permissions</Chip> : user.permissions.map((p) => <span key={p} className="rounded border border-ink-line bg-ink-900 px-1.5 py-0.5 font-mono text-[10px] text-muted">{p}</span>)}</div>
        </div>
        <div className="mt-4 flex items-start gap-2 text-[11px] leading-relaxed text-muted"><Lock size={13} className="mt-0.5 shrink-0" /> Passwords are hashed with Argon2. Sessions are server-side, stored hashed, expire automatically and are revocable.</div>
      </section>

      <section className="card p-5">
        <h2 className="font-display text-[16px] font-bold">Change password</h2>
        <p className="mt-1 text-[12px] text-muted">Changing your password revokes every other active session for your account.</p>
        <form onSubmit={change} className="mt-4 space-y-3.5">
          <div><label className="label">Current password</label><input className="input" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required /></div>
          <div><label className="label">New password</label><input className="input" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} required /></div>
          <div><label className="label">Confirm new password</label><input className="input" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required /></div>
          <div className="grid gap-1.5 rounded-lg border border-ink-line bg-ink-900/60 p-3 sm:grid-cols-2">
            {rules.map((r) => <div key={r.label} className={`flex items-center gap-1.5 text-[11.5px] ${r.ok ? 'text-emerald-300' : 'text-muted'}`}>{r.ok ? <Check size={12} /> : <X size={12} />} {r.label}</div>)}
            <div className={`flex items-center gap-1.5 text-[11.5px] ${next && confirm && next === confirm ? 'text-emerald-300' : 'text-muted'}`}>{next && confirm && next === confirm ? <Check size={12} /> : <X size={12} />} Passwords match</div>
          </div>
          {error && <Note tone="danger">{error}</Note>}
          <button type="submit" className="btn-primary w-full text-xs" disabled={busy || !ok}>{busy ? <Spinner size={13} /> : <KeyRound size={14} />} Update password</button>
        </form>
      </section>
    </div>
  )
}

function Row({ label, value }: { label: string; value: string }) {
  return <div className="flex flex-col gap-0.5 sm:flex-row sm:gap-3"><div className="w-44 shrink-0 text-[11px] font-semibold uppercase tracking-wider text-muted">{label}</div><div className="min-w-0 flex-1 text-[#e4e4e7] break-words">{value}</div></div>
}

function OrganizationsTab() {
  const { toast } = useToast()
  const [orgs, setOrgs] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const load = async () => { setLoading(true); try { const r = await api<{ organizations: any[] }>('/api/admin/organizations'); setOrgs(r.organizations) } catch (e) { toast(errorText(e), 'error') } finally { setLoading(false) } }
  useEffect(() => { load() }, [])
  const create = async (e: FormEvent) => {
    e.preventDefault(); setError(null)
    if (!name.trim() || !slug.trim()) return
    setBusy(true)
    try { await post('/api/admin/organizations', { name: name.trim(), slug: slug.trim().toLowerCase() }); setName(''); setSlug(''); toast('Organization created.', 'success'); await load() }
    catch (err) { setError(errorText(err)) } finally { setBusy(false) }
  }
  return (
    <div className="space-y-4">
      <SectionHeader title="Organizations" subtitle="Tenant workspaces for multi-tenant isolation. Every company, membership and tenant-scoped record belongs to one organization and is protected by row-level security." />
      <form onSubmit={create} className="card p-4">
        <div className="flex flex-col gap-2.5 md:flex-row md:items-end">
          <div className="flex-1"><label className="label">Organization name</label><input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Client Workspace" /></div>
          <div className="flex-1"><label className="label">Slug</label><input className="input font-mono text-[12px]" value={slug} onChange={(e) => setSlug(e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, '-'))} placeholder="acme-client" /></div>
          <button type="submit" className="btn-primary text-xs" disabled={busy || !name.trim() || !slug.trim()}>{busy ? <Spinner size={13} /> : <Plus size={14} />} Create organization</button>
        </div>
        {error && <div className="mt-3"><Note tone="danger">{error}</Note></div>}
      </form>
      {loading ? <div className="card flex justify-center p-8"><Spinner /></div> : (
        <TableWrap>
          <thead><tr><th>Organization</th><th>Slug</th><th>Users</th><th>Companies</th><th>Created</th></tr></thead>
          <tbody>{orgs.map((o) => <tr key={o.id}><td className="font-semibold text-white">{o.name}</td><td className="font-mono text-[11.5px] text-muted">{o.slug}</td><td>{o.users}</td><td>{o.companies}</td><td className="text-[11px] text-muted">{fmtDate(o.created_at, false)}</td></tr>)}</tbody>
        </TableWrap>
      )}
      <Note tone="info">Row-level security is enforced on 55 tenant tables using transaction-local tenant context. Cross-tenant visibility is restricted to SUPER_ADMIN and DWI_EMPLOYEE roles.</Note>
    </div>
  )
}

function AuditTab() {
  const { toast } = useToast()
  const [kind, setKind] = useState<'audit' | 'login'>('audit')
  const [logs, setLogs] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [action, setAction] = useState('')
  const [expanded, setExpanded] = useState<string | null>(null)

  const load = async (k = kind, act = action) => {
    setLoading(true)
    try {
      const res = k === 'audit' ? await api<any>(`/api/admin/audit-logs?limit=200${act.trim() ? `&action=${encodeURIComponent(act.trim())}` : ''}`) : await api<any>('/api/admin/login-audit?limit=200')
      setLogs(res.logs || [])
    } catch (e) { toast(errorText(e), 'error') } finally { setLoading(false) }
  }
  useEffect(() => { load(kind, action) /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [kind])

  return (
    <div className="space-y-4">
      <SectionHeader title="Audit logs" subtitle="Immutable platform audit trail and login audit. Evidence access, breach dashboard views, provider changes, investigations, uploads, exports and AI tool calls are recorded." actions={
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex rounded-lg border border-ink-line bg-ink-900 p-0.5 text-[11.5px]"><button className={`rounded-md px-2.5 py-1.5 ${kind === 'audit' ? 'bg-ink-800 text-white' : 'text-muted'}`} onClick={() => { setKind('audit'); setExpanded(null) }}><Activity size={12} className="mr-1 inline" /> Platform audit</button><button className={`rounded-md px-2.5 py-1.5 ${kind === 'login' ? 'bg-ink-800 text-white' : 'text-muted'}`} onClick={() => { setKind('login'); setExpanded(null) }}><KeyRound size={12} className="mr-1 inline" /> Login audit</button></div>
          {kind === 'audit' && <input className="input w-48 py-2 text-[12px]" placeholder="Filter action (e.g. ai., brand.)" value={action} onChange={(e) => setAction(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') load('audit', action) }} />}
          <button className="btn-ghost text-xs" onClick={() => load(kind, action)}><RefreshCw size={13} /> Refresh</button>
        </div>
      } />
      {loading ? <div className="card flex justify-center p-8"><Spinner /></div> : logs.length === 0 ? <div className="card p-8 text-center text-[12.5px] text-muted">No audit records match.</div> : kind === 'audit' ? (
        <TableWrap>
          <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Tenant</th><th>Resource</th><th>IP</th><th>Details</th></tr></thead>
          <tbody>
            {logs.map((l) => (
              <tr key={l.id}>
                <td className="whitespace-nowrap text-[11px] text-muted">{fmtDate(l.created_at)}</td>
                <td className="text-[11.5px]">{l.username ? <span className="font-mono">@{l.username}</span> : <span className="text-muted">system</span>}</td>
                <td><Chip tone={l.action.includes('failed') || l.action.includes('deleted') ? 'red' : l.action.startsWith('admin.') || l.action.startsWith('provider.') ? 'orange' : 'muted'}>{l.action}</Chip></td>
                <td className="text-[11px] text-muted">{l.tenant_name || 'platform'}</td>
                <td className="max-w-[200px] text-[11px]"><span className="text-muted">{l.resource_type}</span>{l.resource_id && <div className="truncate font-mono text-[10px] text-muted" title={l.resource_id}>{l.resource_id}</div>}</td>
                <td className="font-mono text-[10.5px] text-muted">{l.ip_address || '—'}</td>
                <td className="max-w-[280px] text-[10.5px] text-muted"><button className="text-left hover:text-white" onClick={() => setExpanded(expanded === l.id ? null : l.id)} title="Toggle details">{l.details && Object.keys(l.details).length > 0 ? (expanded === l.id ? <pre className="whitespace-pre-wrap break-all font-mono text-[10px]">{JSON.stringify(l.details, null, 2)}</pre> : <span className="font-mono break-all line-clamp-2">{JSON.stringify(l.details)}</span>) : '—'}</button></td>
              </tr>
            ))}
          </tbody>
        </TableWrap>
      ) : (
        <TableWrap>
          <thead><tr><th>Time</th><th>Username</th><th>Result</th><th>Reason</th><th>IP address</th><th>User agent</th></tr></thead>
          <tbody>
            {logs.map((l) => (
              <tr key={l.id}>
                <td className="whitespace-nowrap text-[11px] text-muted">{fmtDate(l.created_at)}</td>
                <td className="font-mono text-[11.5px]">{l.username}</td>
                <td><StatusChip status={l.success ? 'success' : 'failed'} /></td>
                <td className="text-[11.5px]">{l.reason}</td>
                <td className="font-mono text-[10.5px] text-muted">{l.ip_address || '—'}</td>
                <td className="max-w-[320px] truncate text-[10.5px] text-muted" title={l.user_agent || ''}>{l.user_agent || '—'}</td>
              </tr>
            ))}
          </tbody>
        </TableWrap>
      )}
      <div className="text-[11px] text-muted">Audit records are append-only and shown newest first ({logs.length} shown). Login failures, lockouts and password resets are tracked separately from platform actions.</div>
    </div>
  )
}

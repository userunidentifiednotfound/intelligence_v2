import { useEffect, useMemo, useState } from 'react'
import { Copy, KeyRound, Plus, RefreshCw, Search, UserCheck, UserX, Users } from 'lucide-react'
import { api, errorText, patch, post } from '../../lib/api'
import { useToast } from '../../context/ToastContext'
import { Chip, Modal, Note, SectionHeader, Spinner, StatusChip, TableWrap } from '../../components/ui'
import { fmtDate, ROLE_LABEL, timeAgo } from '../../lib/format'
import { useAuth } from '../../context/AuthContext'

const ALL_ROLES = ['SUPER_ADMIN', 'COMPANY_ADMIN', 'DWI_EMPLOYEE', 'COMPANY_EMPLOYEE']

export function UsersTab({ isSuperAdmin }: { isSuperAdmin: boolean }) {
  const { toast } = useToast()
  const { user: me } = useAuth()
  const [users, setUsers] = useState<any[]>([])
  const [orgs, setOrgs] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState<string | null>(null)
  const [q, setQ] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [form, setForm] = useState({ username: '', display_name: '', email: '', role_code: isSuperAdmin ? 'DWI_EMPLOYEE' : 'COMPANY_EMPLOYEE', organization_id: '', temporary_password: '' })
  const [formError, setFormError] = useState<string | null>(null)
  const [secret, setSecret] = useState<{ title: string; username: string; value: string; note: string; extra?: string } | null>(null)

  const load = async () => {
    setLoading(true)
    try {
      const res = await api<{ users: any[] }>('/api/admin/users')
      setUsers(res.users)
      if (isSuperAdmin) {
        const o = await api<{ organizations: any[] }>('/api/admin/organizations')
        setOrgs(o.organizations)
      }
    } catch (e) { toast(errorText(e), 'error') } finally { setLoading(false) }
  }
  useEffect(() => { load() /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [isSuperAdmin])

  const filtered = useMemo(() => {
    const term = q.trim().toLowerCase()
    return users.filter((u) => !term || `${u.username} ${u.display_name} ${u.email || ''} ${u.role} ${(u.memberships || []).map((m: any) => m.name).join(' ')}`.toLowerCase().includes(term))
  }, [users, q])

  const toggleActive = async (u: any) => {
    if (u.is_active && !confirm(`Deactivate @${u.username}? Active sessions are revoked immediately.`)) return
    setBusy(u.id)
    try { await patch(`/api/admin/users/${u.id}`, { is_active: !u.is_active }); toast(`@${u.username} ${u.is_active ? 'deactivated' : 'activated'}.`, 'success'); await load() }
    catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const changeRole = async (u: any, role_code: string) => {
    if (role_code === u.role) return
    if (!confirm(`Change @${u.username}'s role from ${ROLE_LABEL[u.role] || u.role} to ${ROLE_LABEL[role_code] || role_code}?`)) return
    setBusy(u.id)
    try { await patch(`/api/admin/users/${u.id}`, { role_code }); toast('Role updated.', 'success'); await load() }
    catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const resetPassword = async (u: any) => {
    setBusy(u.id)
    try {
      const res = await post<any>(`/api/admin/users/${u.id}/reset-password`)
      setSecret({ title: 'One-time password reset token', username: res.username, value: res.token, note: res.note, extra: `Expires ${fmtDate(res.expires_at)}. Reset page: /reset-password` })
      await load()
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const createUser = async (e: React.FormEvent) => {
    e.preventDefault(); setFormError(null)
    if (!form.username.trim() || !form.display_name.trim()) { setFormError('Username and display name are required.'); return }
    setBusy('create')
    try {
      const body: any = { username: form.username.trim(), display_name: form.display_name.trim(), email: form.email.trim() || null, role_code: form.role_code }
      if (isSuperAdmin && form.organization_id) body.organization_id = form.organization_id
      if (form.temporary_password) body.temporary_password = form.temporary_password
      const res = await post<any>('/api/admin/users', body)
      setCreateOpen(false)
      setSecret({ title: 'Account created', username: res.user.username, value: res.temporary_password, note: 'This temporary password is shown once. The user must change it at first login. Share it through a secure channel — it is not stored anywhere in plaintext.', extra: `${ROLE_LABEL[res.user.role] || res.user.role} · ${res.user.tenant?.name || ''}` })
      setForm({ username: '', display_name: '', email: '', role_code: isSuperAdmin ? 'DWI_EMPLOYEE' : 'COMPANY_EMPLOYEE', organization_id: '', temporary_password: '' })
      await load()
    } catch (err) { setFormError(errorText(err)) } finally { setBusy(null) }
  }

  const copy = (text: string) => { navigator.clipboard?.writeText(text).then(() => toast('Copied to clipboard.', 'success')).catch(() => toast('Copy failed — select and copy manually.', 'error')) }

  return (
    <div className="space-y-4">
      <SectionHeader title={isSuperAdmin ? 'Users' : 'Company users'} subtitle={isSuperAdmin ? 'Manage all accounts, roles, activation and password reset tokens. Exactly four roles exist: Super Admin, Company Admin, DWI Employee and Company Employee.' : 'Manage Company Employee accounts in your workspace. Company Admins can only create and manage Company Employee accounts.'} actions={
        <>
          <button className="btn-ghost text-xs" onClick={load}><RefreshCw size={13} /> Refresh</button>
          <button className="btn-primary text-xs" onClick={() => { setFormError(null); setCreateOpen(true) }}><Plus size={14} /> Create user</button>
        </>
      } />
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative w-full max-w-sm"><Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" /><input className="input py-2 pl-9 text-[12.5px]" placeholder="Search users, roles or workspaces…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        <div className="flex flex-wrap gap-1.5"><Chip>{users.length} users</Chip><Chip tone="green">{users.filter((u) => u.is_active).length} active</Chip>{users.filter((u) => u.must_change_password).length > 0 && <Chip tone="orange">{users.filter((u) => u.must_change_password).length} must change password</Chip>}</div>
      </div>
      {loading ? <div className="card flex justify-center p-8"><Spinner /></div> : (
        <TableWrap>
          <thead><tr><th>User</th><th>Role</th><th>Workspace</th><th>Status</th><th>Last login</th><th>Actions</th></tr></thead>
          <tbody>
            {filtered.map((u) => (
              <tr key={u.id}>
                <td><div className="flex items-center gap-2.5"><div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-ink-800 text-[11px] font-bold text-brand-orange ring-1 ring-ink-line">{u.display_name.slice(0, 2).toUpperCase()}</div><div><div className="font-semibold text-white">{u.display_name} {u.id === me?.id && <span className="text-[10px] font-normal text-muted">(you)</span>}</div><div className="font-mono text-[10.5px] text-muted">@{u.username}{u.email ? ` · ${u.email}` : ''}</div></div></div></td>
                <td>
                  {isSuperAdmin && u.id !== me?.id ? (
                    <select className="rounded-md border border-ink-line bg-ink-800 px-2 py-1 text-[11.5px] text-white" value={u.role} disabled={busy === u.id} onChange={(e) => changeRole(u, e.target.value)}>{ALL_ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}</select>
                  ) : <Chip tone={u.role === 'SUPER_ADMIN' ? 'red' : u.role === 'COMPANY_ADMIN' ? 'orange' : 'muted'}>{ROLE_LABEL[u.role] || u.role}</Chip>}
                </td>
                <td className="text-[11.5px]">{(u.memberships || []).map((m: any) => <div key={m.tenant_id}>{m.name}{m.is_primary ? ' · primary' : ''}</div>)}</td>
                <td><div className="flex flex-wrap gap-1"><StatusChip status={u.is_active ? 'active' : 'disabled'} label={u.is_active ? 'Active' : 'Deactivated'} />{u.must_change_password && <Chip tone="orange">First-login change pending</Chip>}{u.mfa_enabled && <Chip tone="blue">MFA enabled</Chip>}</div></td>
                <td className="whitespace-nowrap text-[11px] text-muted">{u.last_login_at ? `${timeAgo(u.last_login_at)}` : 'Never'}<div>{fmtDate(u.created_at, false)}</div></td>
                <td>
                  <div className="flex flex-wrap gap-1.5">
                    {(isSuperAdmin || (u.role === 'COMPANY_EMPLOYEE' && (u.memberships || []).some((m: any) => m.tenant_id === me?.tenant_id))) && (
                      <>
                        <button className="btn-ghost px-2 py-1 text-[11px]" disabled={busy === u.id || u.id === me?.id} onClick={() => toggleActive(u)} title={u.is_active ? 'Deactivate user' : 'Activate user'}>{u.is_active ? <UserX size={12} /> : <UserCheck size={12} />} {u.is_active ? 'Deactivate' : 'Activate'}</button>
                        <button className="btn-ghost px-2 py-1 text-[11px]" disabled={busy === u.id} onClick={() => resetPassword(u)} title="Generate one-time reset token"><KeyRound size={12} /> Reset token</button>
                      </>
                    )}
                  </div>
                </td>
              </tr>
            ))}
            {filtered.length === 0 && <tr><td colSpan={6} className="py-8 text-center text-muted">No users match your filter.</td></tr>}
          </tbody>
        </TableWrap>
      )}
      <Note tone="info">Initial seeded accounts are forced to change their password at first login. Password reset tokens are one-time, expire after one hour and revoke existing sessions when used. MFA fields exist in the data model and auth context (MFA-ready); TOTP enrollment is not enabled in this build.</Note>

      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title="Create user">
        <form onSubmit={createUser} className="space-y-3.5">
          <div className="grid gap-3 sm:grid-cols-2">
            <div><label className="label">Username *</label><input className="input" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value.toLowerCase() })} placeholder="jane.doe" autoComplete="off" /></div>
            <div><label className="label">Display name *</label><input className="input" value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} placeholder="Jane Doe" /></div>
          </div>
          <div><label className="label">Email (optional)</label><input className="input" type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} placeholder="jane@company.com" /></div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div><label className="label">Role</label>{isSuperAdmin ? <select className="input" value={form.role_code} onChange={(e) => setForm({ ...form, role_code: e.target.value })}>{ALL_ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}</select> : <select className="input" value="COMPANY_EMPLOYEE" disabled><option value="COMPANY_EMPLOYEE">Company Employee</option></select>}</div>
            {isSuperAdmin && <div><label className="label">Workspace</label><select className="input" value={form.organization_id} onChange={(e) => setForm({ ...form, organization_id: e.target.value })}><option value="">My workspace ({orgs.find((o) => o.id === me?.tenant_id)?.name || 'default'})</option>{orgs.map((o) => <option key={o.id} value={o.id}>{o.name} ({o.slug})</option>)}</select></div>}
          </div>
          <div><label className="label">Temporary password (optional — leave blank to generate securely)</label><input className="input font-mono text-[12px]" type="text" value={form.temporary_password} onChange={(e) => setForm({ ...form, temporary_password: e.target.value })} placeholder="Leave blank to auto-generate" autoComplete="off" /><div className="mt-1 text-[10.5px] text-muted">Must meet policy: 12+ characters, upper/lower/number/symbol, no username. The account always requires a password change at first login.</div></div>
          {formError && <Note tone="danger">{formError}</Note>}
          <div className="flex justify-end gap-2"><button type="button" className="btn-ghost text-xs" onClick={() => setCreateOpen(false)}>Cancel</button><button type="submit" className="btn-primary text-xs" disabled={busy === 'create'}>{busy === 'create' ? <Spinner size={13} /> : <Plus size={14} />} Create user</button></div>
        </form>
      </Modal>

      <Modal open={!!secret} onClose={() => setSecret(null)} title={secret?.title || ''}>
        {secret && (
          <div className="space-y-3">
            <div className="rounded-lg border border-brand-orange/30 bg-brand-orange/5 p-3 text-[12px] leading-relaxed text-amber-100/90"><strong>Shown once.</strong> {secret.note}</div>
            <div className="rounded-xl border border-ink-line bg-ink-950 p-4">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-muted">Username</div>
              <div className="mt-1 font-mono text-[14px] font-semibold text-white">{secret.username}</div>
              <div className="mt-3 text-[10px] font-semibold uppercase tracking-wider text-muted">Temporary credential / token</div>
              <div className="mt-1 flex items-center gap-2"><code className="min-w-0 flex-1 break-all rounded-lg border border-ink-line bg-ink-900 px-3 py-2 font-mono text-[12.5px] text-[#ffb27a]">{secret.value}</code><button className="btn-ghost shrink-0 text-xs" onClick={() => copy(secret.value)}><Copy size={13} /> Copy</button></div>
              {secret.extra && <div className="mt-2 text-[11px] text-muted">{secret.extra}</div>}
            </div>
            <div className="flex justify-end"><button className="btn-primary text-xs" onClick={() => setSecret(null)}>I have saved it securely</button></div>
          </div>
        )}
      </Modal>
    </div>
  )
}

import { useEffect, useMemo, useRef, useState } from 'react'
import { ChevronDown, ChevronRight, KeyRound, Lock, PlugZap, RefreshCw, Save, Settings2, ShieldCheck, TestTube2, Trash2 } from 'lucide-react'
import { api, errorText, post, put } from '../../lib/api'
import { useToast } from '../../context/ToastContext'
import { Note, Spinner, StatusChip } from '../../components/ui'
import { fmtDate, timeAgo } from '../../lib/format'

const EXTRA_SECRETS = new Set(['ingest_token'])
const CONFIG_LABELS: Record<string, string> = {
  model: 'Model name', binary_path: 'Binary path (optional)', verify_tls: 'Verify TLS certificates', organization_identifier: 'Organization identifier',
  account_id: 'Account / tenant ID', api_base_url: 'API base URL (https only)', base_url: 'Base URL (http/https)', ingest_token: 'Collector signing token (secret)',
}
const CATEGORY_ORDER = ['domain_infrastructure', 'vulnerability_intelligence', 'threat_intelligence', 'breach_intelligence', 'repositories', 'ai', 'dark_web']

export function IntegrationsTab({ focusProvider, onChanged }: { focusProvider?: string | null; onChanged?: () => void }) {
  const { toast } = useToast()
  const [data, setData] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [openId, setOpenId] = useState<string | null>(focusProvider || null)
  const [creds, setCreds] = useState<Record<string, Record<string, string>>>({})
  const [configs, setConfigs] = useState<Record<string, Record<string, string>>>({})
  const [enabled, setEnabled] = useState<Record<string, boolean>>({})
  const [busy, setBusy] = useState<string | null>(null)
  const focusedRef = useRef<HTMLDivElement | null>(null)

  const load = async (keepOpen = true) => {
    setError(null)
    try {
      const res = await api('/api/providers')
      setData(res)
      const c: Record<string, Record<string, string>> = {}
      const cfg: Record<string, Record<string, string>> = {}
      const en: Record<string, boolean> = {}
      for (const p of res.providers) {
        c[p.provider] = {}
        cfg[p.provider] = {}
        en[p.provider] = p.is_enabled
        for (const k of p.config_fields || []) {
          if (EXTRA_SECRETS.has(k)) continue
          cfg[p.provider][k] = p.config?.[k] === true ? 'true' : p.config?.[k] === false ? 'false' : (p.config?.[k] ?? '')
        }
      }
      setCreds(c); setConfigs(cfg); setEnabled(en)
      if (!keepOpen && focusProvider) setOpenId(focusProvider)
    } catch (e) { setError(errorText(e)) } finally { setLoading(false) }
  }
  useEffect(() => { load() /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [])
  useEffect(() => { if (focusProvider) setOpenId(focusProvider) }, [focusProvider])
  useEffect(() => {
    if (focusProvider && openId === focusProvider) {
      const t = window.setTimeout(() => focusedRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 120)
      return () => window.clearTimeout(t)
    }
  }, [focusProvider, openId, loading])

  const providers = data?.providers || []
  const canManage = !!data?.can_manage
  const categories = useMemo(() => {
    const cats = data?.categories || []
    return [...cats].sort((a: any, b: any) => CATEGORY_ORDER.indexOf(a.key) - CATEGORY_ORDER.indexOf(b.key))
  }, [data])
  const getP = (id: string) => providers.find((p: any) => p.provider === id)

  const save = async (provider: string, test: boolean) => {
    setBusy(provider)
    try {
      const c: Record<string, string> = {}
      for (const [k, v] of Object.entries(creds[provider] || {})) if (v.trim()) c[k] = v.trim()
      const cfg: Record<string, any> = {}
      for (const [k, v] of Object.entries(configs[provider] || {})) {
        if (v === '' || v === undefined) continue
        cfg[k] = k === 'verify_tls' ? v === 'true' : v
      }
      await put(`/api/providers/${provider}`, { credentials: Object.keys(c).length ? c : undefined, config: Object.keys(cfg).length ? cfg : undefined, is_enabled: enabled[provider], test })
      toast(test ? 'Saved. Connection test finished — review the status.' : 'Configuration saved. Run a connection test to verify connectivity.', 'success')
      await load()
      onChanged?.()
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const runTest = async (provider: string) => {
    setBusy(provider)
    try {
      await post(`/api/providers/${provider}/test`)
      toast('Connection test finished. Status reflects the real result.', 'success')
      await load()
      onChanged?.()
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const clearCreds = async (provider: string) => {
    if (!confirm('Clear the saved credentials for this provider? Environment fallbacks, if any, still apply until removed from the server environment.')) return
    setBusy(provider)
    try { await put(`/api/providers/${provider}`, { clear_credentials: true }); toast('Saved credentials cleared.', 'success'); await load(); onChanged?.() }
    catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  if (loading && !data) return <div className="flex justify-center py-12"><Spinner size={20} /></div>
  if (error && !data) return <Note tone="danger">{error}</Note>

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="font-display text-[17px] font-bold">Integrations & providers</h2>
          <p className="mt-0.5 max-w-3xl text-[12.5px] leading-relaxed text-muted">One centralized configuration for every provider. Credentials are encrypted at rest on the server and never returned to the browser. A provider is shown as connected only after its real connection test succeeds.</p>
        </div>
        <button className="btn-ghost text-xs" onClick={() => load()}><RefreshCw size={13} /> Refresh statuses</button>
      </div>
      {!canManage && <Note tone="info"><Lock size={12} className="mr-1 inline" /> You can review provider status and errors. Only a Super Admin can save credentials or run connection tests.</Note>}
      {canManage && <Note tone="warn"><ShieldCheck size={12} className="mr-1 inline" /> Credentials are write-only. Leave a credential field blank to keep the saved value. Changing settings marks the provider as untested until you run a test.</Note>}

      {categories.map((cat: any) => {
        const list = cat.providers || []
        if (list.length === 0) return null
        return (
          <section key={cat.key}>
            <div className="mb-2 flex items-center gap-2">
              <h3 className="text-[11px] font-bold uppercase tracking-[0.16em] text-muted">{cat.label}</h3>
              <span className="chip border-ink-line bg-ink-900 text-muted">{cat.connected} connected / {list.length}</span>
              <div className="h-px flex-1 bg-ink-line/60" />
            </div>
            <div className="space-y-2">
              {list.map((p: any) => {
                const open = openId === p.provider
                const b = busy === p.provider
                const credFields: any[] = p.credential_fields || []
                const configKeys: string[] = (p.config_fields || []).filter((k: string) => !credFields.some((f: any) => f.name === k))
                return (
                  <div key={p.provider} ref={p.provider === focusProvider ? focusedRef : undefined} className={`card overflow-hidden ${open ? 'border-brand-orange/30' : ''} ${p.provider === focusProvider ? 'ring-1 ring-brand-orange/30' : ''}`}>
                    <button className="flex w-full flex-wrap items-center gap-2.5 px-4 py-3.5 text-left transition hover:bg-ink-800/40" onClick={() => setOpenId(open ? null : p.provider)}>
                      {open ? <ChevronDown size={15} className="shrink-0 text-muted" /> : <ChevronRight size={15} className="shrink-0 text-muted" />}
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2"><span className="text-[13px] font-semibold text-white">{p.display_name}</span><span className="font-mono text-[10px] text-muted">{p.provider}</span><span className="chip border-ink-line bg-ink-900 text-[10px] text-muted">{p.mode.replace(/_/g, ' ')}</span>{!p.is_enabled && <span className="chip border-ink-line bg-ink-900 text-[10px] text-muted">disabled</span>}</div>
                        <div className="mt-0.5 line-clamp-1 text-[11.5px] text-muted">{p.description}</div>
                      </div>
                      <div className="flex shrink-0 flex-wrap items-center justify-end gap-2">
                        {p.status === 'connected' && p.last_success_at && <span className="hidden text-[10.5px] text-muted sm:inline">Last success {timeAgo(p.last_success_at)}</span>}
                        <StatusChip status={p.status} />
                      </div>
                    </button>
                    {open && (
                      <div className="border-t border-ink-line/60 bg-ink-900/40 px-4 py-4">
                        <div className="grid gap-4 lg:grid-cols-5">
                          <div className="space-y-2.5 lg:col-span-3">
                            {credFields.length === 0 && configKeys.length === 0 && <div className="rounded-lg border border-ink-line bg-ink-850 px-3 py-2.5 text-[12px] text-muted">This built-in provider needs no credentials. Connectivity is verified by the real connection test.</div>}
                            {credFields.map((f: any) => (
                              <div key={f.name}>
                                <label className="label">{f.label || f.name.replace(/_/g, ' ')}{f.required ? ' *' : ''} {f.configured && <span className="ml-1 normal-case tracking-normal text-emerald-400/90">· configured{f.source === 'environment' ? ' via environment variable' : ' (saved, encrypted)'}</span>}</label>
                                <input type="password" autoComplete="new-password" className="input font-mono text-[12px]" disabled={!canManage} value={creds[p.provider]?.[f.name] || ''} onChange={(e) => setCreds((prev) => ({ ...prev, [p.provider]: { ...(prev[p.provider] || {}), [f.name]: e.target.value } }))} placeholder={f.configured ? 'Saved — leave blank to keep' : f.env_var ? `Not saved — or set ${f.env_var} on the server` : `Enter ${f.label || f.name}`} />
                                {f.env_var && <div className="mt-1 text-[10.5px] text-muted">Environment fallback: <span className="font-mono">{f.env_var}</span></div>}
                              </div>
                            ))}
                            {configKeys.map((k) => {
                              const isSecret = EXTRA_SECRETS.has(k)
                              const isBool = k === 'verify_tls'
                              const isSelect = k === 'model' && p.provider === 'gemini'
                              return (
                                <div key={k}>
                                  <label className="label">{CONFIG_LABELS[k] || k.replace(/_/g, ' ')} {isSecret && <span className="ml-1 normal-case tracking-normal text-muted">· encrypted secret</span>}</label>
                                  {isBool ? (
                                    <select className="input" disabled={!canManage} value={configs[p.provider]?.[k] || 'true'} onChange={(e) => setConfigs((prev) => ({ ...prev, [p.provider]: { ...(prev[p.provider] || {}), [k]: e.target.value } }))}><option value="true">Verify TLS certificates (recommended)</option><option value="false">Do not verify TLS (lab/self-signed only)</option></select>
                                  ) : isSelect ? (
                                    <input className="input font-mono text-[12px]" disabled={!canManage} value={configs[p.provider]?.[k] || ''} onChange={(e) => setConfigs((prev) => ({ ...prev, [p.provider]: { ...(prev[p.provider] || {}), [k]: e.target.value } }))} placeholder="gemini-flash-lite-latest" />
                                  ) : isSecret ? (
                                    <input type="password" autoComplete="new-password" className="input font-mono text-[12px]" disabled={!canManage} value={creds[p.provider]?.[k] || ''} onChange={(e) => setCreds((prev) => ({ ...prev, [p.provider]: { ...(prev[p.provider] || {}), [k]: e.target.value } }))} placeholder={(p.config_fields || []).includes(k) && p.has_credentials && creds[p.provider]?.[k] ? '' : 'Shared HMAC signing secret for the external worker — leave blank to keep saved'} />
                                  ) : (
                                    <input className="input font-mono text-[12px]" disabled={!canManage} value={configs[p.provider]?.[k] || ''} onChange={(e) => setConfigs((prev) => ({ ...prev, [p.provider]: { ...(prev[p.provider] || {}), [k]: e.target.value } }))} placeholder={k === 'binary_path' ? '/usr/local/bin/tool' : k === 'organization_identifier' ? 'Provider organization / tenant identifier' : k === 'api_base_url' ? 'https://provider-api.example' : k === 'base_url' ? 'e.g. http://127.0.0.1:8888 (SearXNG instance)' : 'Optional'} />
                                  )}
                                </div>
                              )
                            })}
                            {canManage && p.provider === 'darkweb_collector' && (
                              <div className="rounded-lg border border-ink-line bg-ink-850 p-3 text-[11.5px] leading-relaxed text-muted">
                                <span className="font-semibold text-white">Worker signing contract:</span> send <span className="font-mono text-[10.5px] text-[#d4d4d8]">X-DWI-Worker-Id</span>, <span className="font-mono text-[10.5px] text-[#d4d4d8]">X-DWI-Timestamp</span> (unix seconds, valid 5 minutes) and <span className="font-mono text-[10.5px] text-[#d4d4d8]">X-DWI-Signature</span> = hex HMAC-SHA256(secret, timestamp + "." + raw_body). Endpoints: <span className="font-mono text-[10.5px] text-[#d4d4d8]">POST /api/ingest/darkweb</span> and <span className="font-mono text-[10.5px] text-[#d4d4d8]">POST /api/ingest/darkweb/heartbeat</span>. Optional <span className="font-mono text-[10.5px] text-[#d4d4d8]">X-DWI-Idempotency-Key</span> for replay protection.
                              </div>
                            )}
                            {canManage && (
                              <div className="flex flex-wrap items-center gap-2 pt-1">
                                <button className="btn-primary text-xs" disabled={b} onClick={() => save(p.provider, true)}>{b ? <Spinner size={13} /> : <TestTube2 size={13} />} Save & test connection</button>
                                <button className="btn-ghost text-xs" disabled={b} onClick={() => save(p.provider, false)}><Save size={13} /> Save only</button>
                                <button className="btn-ghost text-xs" disabled={b} onClick={() => runTest(p.provider)}><PlugZap size={13} /> Test current</button>
                                <label className="ml-1 inline-flex items-center gap-2 text-[12px] text-[#d4d4d8]"><input type="checkbox" className="h-4 w-4 accent-[#FF6A00]" checked={!!enabled[p.provider]} onChange={(e) => setEnabled((prev) => ({ ...prev, [p.provider]: e.target.checked }))} /> Enabled</label>
                              </div>
                            )}
                          </div>

                          <div className="space-y-2 rounded-xl border border-ink-line bg-ink-850/70 p-3.5 text-[11.5px] lg:col-span-2">
                            <div className="flex items-center gap-2 text-[12px] font-semibold text-white"><Settings2 size={13} className="text-brand-orange" /> Connection status</div>
                            <div className="flex items-center justify-between gap-2"><span className="text-muted">Status</span><StatusChip status={p.is_enabled ? p.status : 'disabled'} /></div>
                            <div className="flex items-center justify-between gap-2"><span className="text-muted">Last tested</span><span className="text-[#d4d4d8]">{p.last_tested_at ? fmtDate(p.last_tested_at) : 'never'}</span></div>
                            <div className="flex items-center justify-between gap-2"><span className="text-muted">Last success</span><span className="text-[#d4d4d8]">{p.last_success_at ? timeAgo(p.last_success_at) : '—'}</span></div>
                            <div className="flex items-center justify-between gap-2"><span className="text-muted">Last latency</span><span className="text-[#d4d4d8]">{p.last_test_latency_ms != null ? `${p.last_test_latency_ms} ms` : '—'}</span></div>
                            <div className="flex items-center justify-between gap-2"><span className="text-muted">Rate limit remaining</span><span className="text-[#d4d4d8]">{p.rate_limit_remaining ?? '—'}</span></div>
                            {p.capabilities?.length > 0 && <div><div className="mb-1 mt-2 text-muted">Capabilities</div><div className="flex flex-wrap gap-1">{p.capabilities.map((c: string) => <span key={c} className="rounded border border-ink-line bg-ink-900 px-1.5 py-0.5 text-[10px] text-muted">{c}</span>)}</div></div>}
                            {p.last_error && <div className="mt-2 rounded-lg border border-brand-red/25 bg-brand-red/5 px-2.5 py-2 text-[11px] leading-relaxed text-[#ff9a9e]"><span className="font-semibold">Last error:</span> {p.last_error}</div>}
                            {p.status === 'not_configured' && <div className="mt-2 rounded-lg border border-amber-500/20 bg-amber-500/5 px-2.5 py-2 text-[11px] leading-relaxed text-amber-100/85">Missing required configuration: {p.credential_fields.filter((f: any) => !f.configured).map((f: any) => f.label || f.name).join(', ') || 'credentials'}.</div>}
                            {p.details?.note && <div className="mt-2 text-[10.5px] leading-relaxed text-muted">{p.details.note}</div>}
                            {canManage && p.has_credentials && <button className="btn-subtle mt-2 w-full justify-start px-2 text-[11px] text-[#ff9a9e]" disabled={b} onClick={() => clearCreds(p.provider)}><Trash2 size={12} /> Clear saved credentials</button>}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          </section>
        )
      })}
      <div className="flex items-start gap-2 px-1 text-[11px] leading-relaxed text-muted"><KeyRound size={13} className="mt-0.5 shrink-0" /> API keys and tokens are encrypted with server-side Fernet encryption. They are never returned by any API response or written to logs. Environment variable fallbacks are read at runtime.</div>
    </div>
  )
}

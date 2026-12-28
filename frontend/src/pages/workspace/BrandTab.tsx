import { ChangeEvent, useEffect, useState } from 'react'
import { AlertTriangle, Camera, CheckCircle2, Fingerprint, Globe2, Image as ImageIcon, Loader2, RefreshCw, Save, Search, ShieldAlert, Trash2, Upload, UserSearch } from 'lucide-react'
import { api, del, errorText, patch, post, put } from '../../lib/api'
import { Chip, EmptyState, ExtLink, Note, SectionHeader, Spinner, StatCard, StatusChip, TableWrap } from '../../components/ui'
import { fmtDate, pct, truncate } from '../../lib/format'
import { useAuth } from '../../context/AuthContext'
import { useToast } from '../../context/ToastContext'

const CAND_STATES = ['Candidate', 'Observed', 'Corroborated', 'Verified impersonation', 'Rejected']
const LOGO_STATES = ['Candidate', 'Observed', 'Corroborated', 'Verified', 'Rejected']
const RESULT_STATES = ['Candidate', 'Observed', 'Corroborated', 'Verified', 'Rejected']

function stateTone(s: string) {
  if (s === 'Verified' || s === 'Verified impersonation' || s === 'Corroborated') return 'red'
  if (s === 'Rejected') return 'muted'
  if (s === 'Observed') return 'blue'
  return 'orange'
}

export function BrandTab({ companyId, data, onRefresh }: { companyId: string; data: any; onRefresh: () => Promise<void> | void }) {
  const { can } = useAuth()
  const { toast } = useToast()
  const profile = data.profile
  const [names, setNames] = useState('')
  const [urls, setUrls] = useState('')
  const [notes, setNotes] = useState('')
  const [busy, setBusy] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [errors, setErrors] = useState<string[]>([])
  const [expanded, setExpanded] = useState<string | null>(null)
  const [uploadName, setUploadName] = useState<string | null>(null)

  useEffect(() => {
    setNames((profile?.brand_names || []).join('\n'))
    setUrls((profile?.authorized_urls || []).join('\n'))
    setNotes(profile?.notes || '')
  }, [profile])

  const canManage = can('brand.manage')
  const canVerify = can('brand.verify')
  const candidates = data.candidates || []
  const logos = data.logos || []
  const matches = data.logo_matches || []
  const results = data.impersonation_results || []
  const c = data.counts || {}

  const saveProfile = async () => {
    setBusy('profile'); setInfo(null)
    try {
      await put(`/api/companies/${companyId}/brand`, {
        brand_names: names.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
        authorized_urls: urls.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
        notes: notes.trim() || null,
      })
      await onRefresh(); toast('Brand profile saved. Run a new investigation to refresh candidate discovery with updated aliases.', 'success')
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const onFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    if (!['image/png', 'image/jpeg', 'image/webp', 'image/svg+xml'].includes(file.type)) { toast('Logo must be a PNG, JPEG, WebP or SVG image.', 'error'); return }
    if (file.size > 5_000_000) { toast('Logo file must be 5 MB or smaller.', 'error'); return }
    setBusy('logo'); setUploadName(file.name)
    try {
      const fd = new FormData(); fd.append('file', file)
      await api(`/api/companies/${companyId}/brand/logos`, { method: 'POST', body: fd })
      await onRefresh(); toast('Official logo uploaded and perceptual hash computed.', 'success')
    } catch (err) { toast(errorText(err), 'error') } finally { setBusy(null); setUploadName(null) }
  }

  const deleteLogo = async (id: string) => {
    if (!confirm('Delete this official logo? Existing logo matches stay for the audit trail but can no longer be compared to it.')) return
    setBusy(`del-${id}`)
    try { await del(`/api/companies/${companyId}/brand/logos/${id}`); await onRefresh(); toast('Logo deleted.', 'success') }
    catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const fetchLogo = async () => {
    setBusy('fetch-logo')
    try {
      const res = await post<any>(`/api/companies/${companyId}/brand/logos/fetch`)
      await onRefresh(); toast('Official logo fetched from the company website.', 'success')
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const searchWebLogos = async () => {
    setBusy('web-search'); setInfo(null); setErrors([])
    try {
      const res = await post<any>(`/api/companies/${companyId}/brand/logo-web-search`)
      await onRefresh()
      setInfo(`Searched the surface web via ${(res.sources || []).join(', ') || 'public image search'} with ${(res.queries || []).length} quer${(res.queries || []).length === 1 ? 'y' : 'ies'}. Found ${res.discovered ?? 0} image reference(s), checked ${res.images_scanned ?? 0} image(s) and stored ${res.matches?.length || 0} logo copy match(es). Similarity is not proof of counterfeiting — review each match.`)
      if (res.errors?.length) setErrors(res.errors)
      toast('Surface web logo search finished.', 'success')
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const scanLogos = async () => {
    setBusy('scan'); setInfo(null); setErrors([])
    try {
      const res = await post<any>(`/api/companies/${companyId}/brand/logo-scan`)
      await onRefresh()
      setInfo(`Scanned ${res.pages_scanned} public candidate page(s) and ${res.images_scanned} image(s). ${res.matches?.length || 0} image similarity match(es) found (similarity ≥ 80%). Similarity is not proof of counterfeiting — review each match.`)
      if (res.errors?.length) setErrors(res.errors)
      toast('Logo misuse scan finished.', 'success')
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const runSearch = async () => {
    setBusy('search'); setInfo(null); setErrors([])
    try {
      const res = await post<any>(`/api/companies/${companyId}/brand/impersonation-search`)
      await onRefresh()
      setInfo(`Checked public sources: ${res.sources?.join(', ') || 'none available'}. ${res.results?.length || 0} reference(s) stored. Ownership and intent are not inferred from name similarity alone.`)
      if (res.errors?.length) setErrors(res.errors)
      toast('Impersonation search finished.', 'success')
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const verify = async (kind: 'candidate' | 'logo' | 'result', id: string, state: string) => {
    setBusy(`v-${id}`)
    try {
      const path = kind === 'candidate' ? `/api/brand/candidates/${id}` : kind === 'logo' ? `/api/logo-matches/${id}` : `/api/impersonation-results/${id}`
      await patch(path, { state })
      await onRefresh(); toast(`State set to ${state}.`, 'success')
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        <StatCard label="Candidates" value={c.candidates ?? 0} icon={<Fingerprint size={15} />} hint={`${c.resolved_candidates ?? 0} resolve in DNS`} />
        <StatCard label="Corroborated" value={c.corroborated ?? 0} icon={<AlertTriangle size={15} />} />
        <StatCard label="Verified impersonation" value={c.verified_impersonation ?? 0} icon={<ShieldAlert size={15} />} accent={(c.verified_impersonation || 0) > 0} />
        <StatCard label="Rejected" value={c.rejected ?? 0} icon={<CheckCircle2 size={15} />} />
        <StatCard label="Official logos" value={c.logos ?? 0} icon={<ImageIcon size={15} />} />
        <StatCard label="Logo matches" value={c.logo_matches ?? 0} icon={<Camera size={15} />} />
      </div>
      <Note tone="info">A similarity score, suspicious page title or logo resemblance is not proof of fraud. Use the verification states: Candidate → Observed → Corroborated → Verified impersonation, or Rejected. Every change is recorded in the audit log.</Note>

      {/* Profile & logos */}
      <div className="grid gap-5 xl:grid-cols-2">
        <section className="card p-4">
          <SectionHeader title="Brand profile" subtitle="Brand names and authorized official URLs guide candidate generation and verification." />
          {!canManage && <Note tone="warn">Your role can review brand intelligence but cannot edit the brand profile, upload logos or run scans.</Note>}
          <div className="mt-3 grid gap-3">
            <div><label className="label">Brand names / aliases (one per line)</label><textarea className="input min-h-[76px] resize-y text-[12.5px]" value={names} onChange={(e) => setNames(e.target.value)} disabled={!canManage} placeholder={'Acme\nAcme Pay'} /></div>
            <div><label className="label">Authorized official URLs (one per line)</label><textarea className="input min-h-[60px] resize-y text-[12.5px]" value={urls} onChange={(e) => setUrls(e.target.value)} disabled={!canManage} placeholder={'https://www.example.com\nhttps://pay.example.com'} /></div>
            <div><label className="label">Analyst notes</label><input className="input text-[12.5px]" value={notes} onChange={(e) => setNotes(e.target.value)} disabled={!canManage} placeholder="Brand protection context, official social handles, escalation contacts…" /></div>
            {canManage && <div><button className="btn-primary text-xs" onClick={saveProfile} disabled={busy === 'profile'}>{busy === 'profile' ? <Spinner size={13} /> : <Save size={13} />} Save brand profile</button></div>}
          </div>
          <div className="mt-4 border-t border-ink-line/60 pt-4">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div><div className="text-[12.5px] font-semibold text-white">Official brand logos</div><div className="text-[11px] text-muted">PNG, JPEG, WebP or SVG up to 5 MB. SVG logos are converted to PNG on upload. pHash is computed server-side from a 64-bit DCT perceptual hash.</div></div>
              {canManage && (
                <div className="flex flex-wrap items-center gap-2">
                  <label className={`btn-ghost text-xs cursor-pointer ${busy === 'logo' ? 'opacity-60 pointer-events-none' : ''}`}>
                    {busy === 'logo' ? <Spinner size={13} /> : <Upload size={13} />} {busy === 'logo' ? `Uploading ${uploadName || ''}…` : 'Upload logo'}
                    <input type="file" accept="image/png,image/jpeg,image/webp,image/svg+xml,.svg" className="hidden" onChange={onFile} />
                  </label>
                  <button className="btn-ghost text-xs" onClick={fetchLogo} disabled={busy === 'fetch-logo'}>{busy === 'fetch-logo' ? <Spinner size={13} /> : <Globe2 size={13} />} Fetch logo from website</button>
                </div>
              )}
            </div>
            {logos.length === 0 ? <div className="rounded-lg border border-dashed border-ink-line px-3 py-5 text-center text-[12px] text-muted">No official logo uploaded yet. Upload one to enable visual logo misuse comparison.</div> : (
              <div className="grid gap-2.5 sm:grid-cols-2">
                {logos.map((l: any) => (
                  <div key={l.id} className="flex items-center gap-3 rounded-lg border border-ink-line bg-ink-900/60 p-2.5">
                    <div className="flex h-14 w-14 shrink-0 items-center justify-center overflow-hidden rounded-lg border border-ink-line bg-[repeating-conic-gradient(#1f1f1f_0%_25%,#151515_0%_50%)] bg-[length:14px_14px]"><img src={l.image_url} alt={l.filename} className="max-h-full max-w-full object-contain" /></div>
                    <div className="min-w-0 flex-1"><div className="truncate text-[12px] font-medium text-white">{l.filename}</div><div className="mt-0.5 text-[10.5px] text-muted">{l.width && l.height ? `${l.width}×${l.height} · ` : ''}{l.content_type}</div><div className="mt-0.5 truncate font-mono text-[10px] text-muted" title={l.phash}>{l.phash || ''}</div></div>
                    {canManage && <button className="text-muted hover:text-brand-red" onClick={() => deleteLogo(l.id)} disabled={busy === `del-${l.id}`} title="Delete logo">{busy === `del-${l.id}` ? <Spinner size={14} /> : <Trash2 size={14} />}</button>}
                  </div>
                ))}
              </div>
            )}
            {logos.length > 0 && canManage && (
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <button className="btn-ghost text-xs" onClick={scanLogos} disabled={busy === 'scan'}>{busy === 'scan' ? <Spinner size={13} /> : <Camera size={13} />} Scan candidate pages for logo misuse</button>
                <button className="btn-ghost text-xs" onClick={searchWebLogos} disabled={busy === 'web-search'}>{busy === 'web-search' ? <Spinner size={13} /> : <Globe2 size={13} />} Search surface web for logo copies</button>
                <span className="text-[11px] text-muted">Public image search uses SearXNG when configured (Bing Images / DuckDuckGo Images fallback) and compares found images with your logos by perceptual hash (70% or higher). Candidate scan checks up to 8 lookalike-domain pages.</span>
              </div>
            )}
          </div>
        </section>

        {/* Impersonation search */}
        <section className="card p-4">
          <SectionHeader title="Impersonation search" subtitle="Public-web and public-social references connected to brand names, separated into identity matches, suspected lookalike accounts and unverified mentions." actions={
            canManage ? <button className="btn-ghost text-xs" onClick={runSearch} disabled={busy === 'search'}>{busy === 'search' ? <Spinner size={13} /> : <UserSearch size={13} />} Run impersonation search</button> : undefined
          } />
          <div className="space-y-2 text-[11.5px] leading-relaxed text-muted">
            <p>Uses official GitHub user search from the public API and Reddit public search JSON. No portal scraping and no automated friend/connection requests. A lookalike account name does not prove ownership or criminal activity.</p>
            <p>Official GitHub organizations previously corroborated by repository discovery are marked as identity matches. Public mentions may include unrelated discussion.</p>
          </div>
          {info && <div className="mt-3"><Note tone="ok">{info}</Note></div>}
          {errors.length > 0 && <div className="mt-2"><Note tone="warn">{errors.map((e, i) => <div key={i}>· {e}</div>)}</Note></div>}
          {results.length === 0 ? <EmptyState icon={<UserSearch size={19} />} title="No impersonation search results stored" description="Run the search to check public GitHub accounts and Reddit mentions connected to the brand." /> : (
            <div className="mt-3 space-y-2">
              {results.map((r: any) => (
                <div key={r.id} className="rounded-xl border border-ink-line bg-ink-900/60 p-3.5">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[12.5px] font-semibold text-white">{r.handle_or_name}</span>
                        <Chip tone={r.source === 'github' ? 'muted' : 'orange'}>{r.source}</Chip>
                        <Chip tone={r.result_type === 'suspected_lookalike_account' ? 'red' : r.result_type === 'identity_match_known_official' ? 'green' : r.result_type === 'suspected_scam_mention' ? 'orange' : 'muted'}>{r.result_type.replace(/_/g, ' ')}</Chip>
                      </div>
                      {r.url && <div className="mt-1"><ExtLink href={r.url}>{truncate(r.url, 62)}</ExtLink></div>}
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <Chip>conf {pct(r.confidence)}</Chip>
                      {canVerify ? (
                        <select className="rounded-md border border-ink-line bg-ink-800 px-2 py-1 text-[11px] text-white" value={r.verification_state} disabled={busy === `v-${r.id}`} onChange={(e) => verify('result', r.id, e.target.value)}>
                          {RESULT_STATES.map((s) => <option key={s} value={s}>{s}</option>)}
                        </select>
                      ) : <StatusChip status={r.verification_state} />}
                    </div>
                  </div>
                  <p className="mt-2 text-[12px] leading-relaxed text-muted">{r.snippet}</p>
                  <div className="mt-1.5 flex flex-wrap gap-1">{(r.indicators || []).map((i: string) => <span key={i} className="rounded border border-ink-line bg-ink-850 px-1.5 py-0.5 font-mono text-[10px] text-muted">{i}</span>)}</div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Candidates */}
      <div>
        <SectionHeader title="Lookalike domain candidates" subtitle="Generated from typo, homoglyph, insertion, deletion, hyphenation, TLD-swap and subdomain-brand variants, then enriched with DNS, RDAP, certificate, page-content and hosting signals." />
        {candidates.length === 0 ? <div className="card"><EmptyState icon={<Fingerprint size={20} />} title="No brand candidates stored" description="Brand candidate discovery runs during an investigation. Generate candidates from the primary domain and brand aliases, resolve them in DNS and enrich observed ones." /></div> : (
          <div className="grid gap-3 xl:grid-cols-2">
            {candidates.map((cand: any) => {
              const dns = cand.dns || {}; const rdap = cand.rdap || {}; const cert = cand.certificate || {}; const hosting = cand.hosting || {}; const proof = cand.screenshot_evidence || {}
              const open = expanded === cand.id
              return (
                <div key={cand.id} className={`card p-4 ${cand.state === 'Verified impersonation' ? 'border-brand-red/40' : cand.state === 'Corroborated' ? 'border-brand-orange/30' : ''}`}>
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="break-all font-mono text-[13px] font-semibold text-white">{cand.candidate_domain}</span>
                        <Chip tone={stateTone(cand.state) as any}>{cand.state}</Chip>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted">
                        {cand.matched_brand && <span>Matches brand <span className="text-[#d4d4d8]">{cand.matched_brand}</span></span>}
                        {proof.technique && <span>Technique: {String(proof.technique).replace(/_/g, ' ')}</span>}
                        <span>Detected {fmtDate(cand.detected_at, false)}</span>
                      </div>
                    </div>
                    <div className="text-right">
                      <div className="font-display text-[20px] font-bold leading-none text-brand-orange">{cand.similarity_score != null ? Math.round(Number(cand.similarity_score) * (Number(cand.similarity_score) <= 1 ? 100 : 1)) : '—'}{Number(cand.similarity_score) <= 1 ? '%' : ''}</div>
                      <div className="mt-1 text-[9.5px] font-semibold uppercase tracking-wider text-muted">Similarity</div>
                    </div>
                  </div>
                  <div className="mt-2.5 h-1.5 overflow-hidden rounded-full bg-ink-line/70"><div className="h-full rounded-full bg-gradient-to-r from-brand-orange to-brand-red" style={{ width: `${Math.min(100, (Number(cand.similarity_score) || 0) * (Number(cand.similarity_score) <= 1 ? 100 : 1))}%` }} /></div>
                  {(cand.indicators || []).length > 0 && <div className="mt-2.5 flex flex-wrap gap-1">{(cand.indicators || []).map((ind: string) => <span key={ind} className="rounded border border-ink-line bg-ink-900 px-1.5 py-0.5 text-[10px] text-muted">{ind.replace(/_/g, ' ')}</span>)}</div>}
                  <div className="mt-3 grid gap-1.5 text-[11.5px] sm:grid-cols-2">
                    <div><span className="text-muted">DNS A:</span> <span className="font-mono text-[11px]">{(dns.a || []).join(', ') || 'not resolving'}</span></div>
                    <div><span className="text-muted">Registrar:</span> {rdap.registrar || '—'}</div>
                    <div><span className="text-muted">Hosting:</span> {[hosting.org, hosting.country].filter(Boolean).join(', ') || '—'}</div>
                    <div><span className="text-muted">Certificate issuer:</span> {cert.issuer || '—'}</div>
                    <div className="sm:col-span-2"><span className="text-muted">Page title:</span> {cand.title || '—'}</div>
                  </div>
                  <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-ink-line/60 pt-3">
                    {cand.page_url && <ExtLink href={cand.page_url}>Open candidate page</ExtLink>}
                    <button className="text-[11.5px] text-muted hover:text-white" onClick={() => setExpanded(open ? null : cand.id)}>{open ? 'Hide details' : 'DNS, RDAP, certificate, hosting & evidence'}</button>
                    <div className="ml-auto">
                      {canVerify ? (
                        <select className="rounded-md border border-ink-line bg-ink-800 px-2 py-1 text-[11px] text-white" value={cand.state} disabled={busy === `v-${cand.id}`} onChange={(e) => verify('candidate', cand.id, e.target.value)} aria-label="Verification state">
                          {CAND_STATES.map((s) => <option key={s} value={s}>{s}</option>)}
                        </select>
                      ) : <span className="text-[10.5px] text-muted">Analyst verification only</span>}
                    </div>
                  </div>
                  {open && (
                    <div className="mt-3 grid gap-2 rounded-xl border border-ink-line bg-ink-900/60 p-3 text-[11px]">
                      {[['DNS', dns], ['RDAP', rdap], ['Certificate', cert], ['Hosting', hosting], ['Page & screenshot indicators', proof], ['Analyst notes', cand.notes]].map(([label, val]: any) => (
                        <div key={label}><div className="mb-0.5 text-[10px] font-semibold uppercase tracking-wider text-muted">{label}</div><pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words font-mono text-[10.5px] leading-relaxed text-[#c9c9d1]">{val ? (typeof val === 'string' ? val : JSON.stringify(val, null, 2)) : '—'}</pre></div>
                      ))}
                      <div className="text-[10px] text-muted">Source: {cand.source || '—'} · Confidence {pct(cand.confidence)} · First seen {fmtDate(cand.first_seen, false)} · Last seen {fmtDate(cand.last_seen, false)}</div>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </div>

      {/* Logo matches */}
      <div>
        <SectionHeader title="Logo misuse matches" subtitle="Perceptual-hash comparison between uploaded official logos and images found on the surface web or on public candidate pages. Analyst verification is required before any counterfeit classification." />
        {matches.length === 0 ? <div className="card"><EmptyState icon={<Camera size={20} />} title="No logo similarity matches" description={logos.length === 0 ? 'Upload an official logo first, then scan resolved candidate pages.' : 'No image similarity match (≥ 80%) is stored. Scan runs only against discovered brand candidate pages and never stores SVG images.'} /></div> : (
          <div className="grid gap-3 lg:grid-cols-2">
            {matches.map((m: any) => {
              const logo = logos.find((l: any) => l.id === m.logo_id)
              return (
                <div key={m.id} className={`card p-4 ${m.state === 'Verified' ? 'border-brand-red/40' : ''}`}>
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="flex items-center gap-2"><Camera size={15} className="text-brand-orange" /><span className="text-[12.5px] font-semibold text-white">Visual match · {pct(m.similarity)} similar</span><Chip tone={stateTone(m.state) as any}>{m.state}</Chip>{m.evidence?.official_host ? <Chip tone="muted">Official site copy</Chip> : m.candidate_id ? <Chip tone="orange">Lookalike page</Chip> : <Chip tone="blue">Third-party page</Chip>}</div>
                    <span className="text-[11px] text-muted">{m.hamming_distance != null ? `${m.hamming_distance}/64 bits different` : ''}</span>
                  </div>
                  <div className="mt-3 grid grid-cols-2 gap-3">
                    <div className="rounded-xl border border-ink-line bg-ink-900/60 p-2.5"><div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted">Official logo</div><div className="flex h-28 items-center justify-center overflow-hidden rounded-lg bg-[repeating-conic-gradient(#1f1f1f_0%_25%,#151515_0%_50%)] bg-[length:14px_14px]">{logo ? <img src={logo.image_url} alt="Official logo" className="max-h-full max-w-full object-contain" /> : <span className="text-[11px] text-muted">Logo removed</span>}</div></div>
                    <div className="rounded-xl border border-ink-line bg-ink-900/60 p-2.5"><div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted">Suspected image</div><div className="flex h-28 items-center justify-center overflow-hidden rounded-lg bg-ink-950"><img src={m.image_url} alt="Suspected match" className="max-h-full max-w-full object-contain" onError={(e) => { (e.target as HTMLImageElement).style.display = 'none' }} /></div></div>
                  </div>
                  <div className="mt-3 space-y-1 text-[11.5px]">
                    <div><span className="text-muted">Found on:</span> {m.source_url ? <ExtLink href={m.source_url}>{truncate(m.source_url, 60)}</ExtLink> : '—'}</div>
                    <div className="break-all"><span className="text-muted">Image URL:</span> <span className="font-mono text-[10.5px]">{truncate(m.image_url || '', 90)}</span></div>
                    <div className="text-[10.5px] text-muted">Detected {fmtDate(m.detected_at)} · {m.detection_source}</div>
                  </div>
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-ink-line/60 pt-3">
                    <span className="text-[10.5px] text-muted">Evidence stored encrypted with original image bytes.</span>
                    {canVerify ? (
                      <select className="rounded-md border border-ink-line bg-ink-800 px-2 py-1 text-[11px] text-white" value={m.state} disabled={busy === `v-${m.id}`} onChange={(e) => verify('logo', m.id, e.target.value)}>
                        {LOGO_STATES.map((s) => <option key={s} value={s}>{s}</option>)}
                      </select>
                    ) : <StatusChip status={m.state} />}
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>
      <div className="flex items-start gap-2 px-1 text-[11px] leading-relaxed text-muted"><Globe2 size={13} className="mt-0.5 shrink-0" /> DWI never guarantees complete replica discovery. Candidate generation prioritises precision; absence of a candidate does not prove no impersonation exists.</div>
    </div>
  )
}

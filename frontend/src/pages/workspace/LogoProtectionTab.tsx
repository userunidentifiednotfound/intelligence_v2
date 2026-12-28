import { useState } from 'react'
import { AlertTriangle, Camera, CheckCircle2, Globe2, Image as ImageIcon, Search, ShieldAlert } from 'lucide-react'
import { errorText, patch, post } from '../../lib/api'
import { Chip, EmptyState, ExtLink, Note, SectionHeader, Spinner, StatCard } from '../../components/ui'
import { fmtDate, num, pct, truncate } from '../../lib/format'
import { useAuth } from '../../context/AuthContext'
import { useToast } from '../../context/ToastContext'

const LOGO_STATES = ['Candidate', 'Observed', 'Corroborated', 'Verified', 'Rejected']

function refTone(ref: string) {
  if (ref === 'lookalike_domain') return 'red'
  if (ref === 'official_domain') return 'blue'
  return 'orange'
}

function refLabel(ref: string) {
  if (ref === 'lookalike_domain') return 'Lookalike domain'
  if (ref === 'official_domain') return 'Official site'
  return 'Third-party page'
}

function stateTone(state: string) {
  if (state === 'Verified' || state === 'Corroborated') return 'red'
  if (state === 'Rejected') return 'muted'
  if (state === 'Observed') return 'blue'
  return 'orange'
}

export function LogoProtectionTab({ companyId, data, onRefresh }: { companyId: string; data: any; onRefresh: () => Promise<void> | void }) {
  const { can } = useAuth()
  const { toast } = useToast()
  const [busy, setBusy] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [errors, setErrors] = useState<string[]>([])
  const logos = data.logos || []
  const matches = data.matches || []
  const counts = data.counts || {}
  const job = data.job
  const jobsMeta = job?.source_meta || {}
  const canManage = can('brand.manage')
  const canVerify = can('brand.verify')
  const logoById = new Map<string, any>(logos.map((l: any) => [l.id, l]))

  const fetchLogo = async () => {
    setBusy('fetch-logo'); setInfo(null); setErrors([])
    try {
      await post(`/api/companies/${companyId}/brand/logos/fetch`)
      await onRefresh(); toast('Official logo fetched from the company website.', 'success')
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const searchWeb = async () => {
    setBusy('web'); setInfo(null); setErrors([])
    try {
      const res = await post<any>(`/api/companies/${companyId}/brand/logo-web-search`)
      await onRefresh()
      setInfo(`Checked ${res.images_scanned ?? 0} public image(s) and found ${res.matches?.length || 0} logo match(es). Similarity is not proof of counterfeiting; review each match.`)
      if (res.errors?.length) setErrors(res.errors)
      toast('Web logo search finished.', 'success')
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  const verify = async (id: string, state: string) => {
    setBusy(`v-${id}`)
    try {
      await patch(`/api/logo-matches/${id}`, { state })
      await onRefresh(); toast(`State set to ${state}.`, 'success')
    } catch (e) { toast(errorText(e), 'error') } finally { setBusy(null) }
  }

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatCard label="Official logos" value={num(counts.official_logos || 0)} icon={<ImageIcon size={15} />} hint="Reference logos used for matching" />
        <StatCard label="Lookalike-domain matches" value={num(counts.lookalike_matches || 0)} icon={<Camera size={15} />} accent={(counts.lookalike_matches || 0) > 0} hint="Images found on suspected lookalike sites" />
        <StatCard label="Corroborated matches" value={num(counts.corroborated || 0)} icon={<AlertTriangle size={15} />} accent={(counts.corroborated || 0) > 0} hint="Strong matches that still need review" />
        <StatCard label="Images checked" value={num(counts.images_checked || 0)} icon={<ShieldAlert size={15} />} hint={`${num(counts.matches || 0)} total match(es)`} />
      </div>

      {job?.status === 'failed' ? (
        <Note tone="danger">Logo protection failed: {job.error || 'The collector did not complete.'} Retry the collector from Investigations.</Note>
      ) : job?.status === 'partial' || job?.status === 'not_configured' ? (
        <Note tone="warn">{job.error || 'The logo protection collector did not complete all checks.'} {job?.status === 'not_configured' ? '' : 'Some web sources may be missing.'}</Note>
      ) : null}

      {errors.length > 0 && <Note tone="warn">{errors.slice(0, 5).map((e, i) => <div key={i}>· {e}</div>)}</Note>}
      {info && <Note tone="ok">{info}</Note>}

      <Note tone="info">
        {data.note}
        {job?.completed_at ? ` Last run on ${fmtDate(job.completed_at)}.` : ''}
        {job?.status === 'completed' || job?.status === 'partial'
          ? ` The collector searched ${num(jobsMeta.queries || 0)} image quer${jobsMeta.queries === 1 ? 'y' : 'ies'}, checked ${num(jobsMeta.images_checked || 0)} image(s) and stored ${num(jobsMeta.new_matches || 0)} new match(es).`
          : ''}
      </Note>

      <section>
        <SectionHeader
          title="Official company logo"
          subtitle="DWI finds the official logo automatically during an investigation from the company website or public image search. Uploaded logos are used as reference too. Each logo gets a 64-bit perceptual hash."
          actions={canManage ? (
            <div className="flex flex-wrap items-center gap-2">
              <button className="btn-ghost text-xs" onClick={fetchLogo} disabled={busy === 'fetch-logo'}>
                {busy === 'fetch-logo' ? <Spinner size={13} /> : <Globe2 size={13} />} Fetch logo from website
              </button>
              <button className="btn-ghost text-xs" onClick={searchWeb} disabled={busy === 'web' || logos.length === 0}>
                {busy === 'web' ? <Spinner size={13} /> : <Search size={13} />} Search web for fake logos
              </button>
            </div>
          ) : undefined}
        />
        {logos.length === 0 ? (
          <div className="card">
            <EmptyState
              icon={<ImageIcon size={20} />}
              title="No official logo found yet"
              description="The collector could not find a usable logo on the company website. Upload an official logo in Brand Intelligence, or fetch it manually, then run the logo search again."
            />
          </div>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {logos.map((l: any) => (
              <div key={l.id} className="card flex items-center gap-4 p-4">
                <div className="flex h-24 w-28 shrink-0 items-center justify-center overflow-hidden rounded-xl border border-ink-line bg-white p-2">
                  <img src={l.image_url} alt={l.filename} className="max-h-full max-w-full object-contain" />
                </div>
                <div className="min-w-0">
                  <div className="truncate text-[12.5px] font-semibold text-white">{l.filename}</div>
                  <div className="mt-1 text-[11px] text-muted">{l.width && l.height ? `${l.width}×${l.height} · ` : ''}{l.content_type}</div>
                  <div className="mt-1 truncate font-mono text-[10px] text-muted" title={l.phash}>{l.phash || ''}</div>
                  <div className="mt-1.5"><Chip tone="blue">Official reference</Chip></div>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <section>
        <SectionHeader
          title="Fake and lookalike logos found on the web"
          subtitle="Public images from official hosts, suspected lookalike domains and third-party pages are compared with the official logo. The collector also scans lookalike candidate pages for logo images. Similarity is not proof of fraud — review each match."
        />
        {matches.length === 0 ? (
          <div className="card">
            <EmptyState
              icon={<Camera size={20} />}
              title="No logo similarity matches stored"
              description={logos.length === 0
                ? 'Add an official logo first. The collector compares public images with the official logo by perceptual hash.'
                : 'No public image reached the 70% similarity threshold yet. The collector runs with each new investigation. You can also run the web logo search above.'}
            />
          </div>
        ) : (
          <div className="grid gap-3 xl:grid-cols-2">
            {matches.map((m: any) => {
              const logo = logoById.get(m.logo_id)
              return (
                <div key={m.id} className={`card p-4 ${m.reference_type === 'lookalike_domain' ? 'border-brand-red/30' : m.state === 'Verified' ? 'border-brand-red/40' : ''}`}>
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Camera size={14} className="text-brand-orange" />
                      <span className="text-[12.5px] font-semibold text-white">Visual match · {pct(m.similarity)}</span>
                      <Chip tone={refTone(m.reference_type) as any}>{refLabel(m.reference_type)}</Chip>
                      <Chip tone={stateTone(m.state) as any}>{m.state}</Chip>
                      {m.state === 'Verified' && <Chip tone="red"><CheckCircle2 size={10} /> confirmed</Chip>}
                    </div>
                    <span className="text-[11px] text-muted">{m.hamming_distance != null ? `${m.hamming_distance}/64 bits different` : ''}</span>
                  </div>

                  <div className="mt-3 grid grid-cols-2 gap-3">
                    <div className="rounded-xl border border-ink-line bg-ink-900/60 p-2.5">
                      <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted">Official logo</div>
                      <div className="flex h-28 items-center justify-center overflow-hidden rounded-lg bg-white p-2">
                        {logo
                          ? <img src={logo.image_url} alt="Official logo" className="max-h-full max-w-full object-contain" />
                          : <span className="text-[11px] text-muted">Logo removed</span>}
                      </div>
                      {logo && <div className="mt-1.5 truncate text-[10px] text-muted">{logo.filename}</div>}
                    </div>
                    <div className="rounded-xl border border-ink-line bg-ink-900/60 p-2.5">
                      <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted">Image found on the web</div>
                      <div className="flex h-28 items-center justify-center overflow-hidden rounded-lg bg-ink-950">
                        <img
                          src={m.image_url}
                          alt="Suspected logo"
                          className="max-h-full max-w-full object-contain"
                          onError={(e) => { (e.target as HTMLImageElement).style.display = 'none' }}
                        />
                      </div>
                      {m.width && m.height && <div className="mt-1.5 text-[10px] text-muted">{m.width}×{m.height}</div>}
                    </div>
                  </div>

                  <div className="mt-3 space-y-1 text-[11.5px]">
                    <div>
                      <span className="text-muted">Found on:</span>{' '}
                      {m.source_url ? <ExtLink href={m.source_url}>{truncate(m.source_url, 64)}</ExtLink> : '—'}
                    </div>
                    <div className="break-all">
                      <span className="text-muted">Image URL:</span> <span className="font-mono text-[10.5px]">{truncate(m.original_image_url || m.image_url || '', 90)}</span>
                      {m.original_image_url && <> · <ExtLink href={m.original_image_url}>Open image</ExtLink></>}
                    </div>
                    {m.page_title && <div className="line-clamp-2"><span className="text-muted">Page title:</span> {m.page_title}</div>}
                    {m.candidate_domain && (
                      <div>
                        <span className="text-muted">Lookalike candidate:</span>{' '}
                        <span className="font-mono text-[#ffb27a]">{m.candidate_domain}</span>
                        {m.candidate_state ? ` (${m.candidate_state})` : ''}
                      </div>
                    )}
                    {m.page_host && !m.candidate_domain && <div><span className="text-muted">Page host:</span> <span className="font-mono">{m.page_host}</span></div>}
                    <div className="text-[10.5px] text-muted">Detected {fmtDate(m.detected_at)} · {m.search_source || m.detection_source}</div>
                  </div>

                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-ink-line/60 pt-3">
                    <span className="text-[10.5px] text-muted">Original image bytes stored as encrypted evidence.</span>
                    {canVerify ? (
                      <select
                        className="rounded-md border border-ink-line bg-ink-800 px-2 py-1 text-[11px] text-white"
                        value={m.state}
                        disabled={busy === `v-${m.id}`}
                        onChange={(e) => verify(m.id, e.target.value)}
                        aria-label="Verification state"
                      >
                        {LOGO_STATES.map((s) => <option key={s} value={s}>{s}</option>)}
                      </select>
                    ) : <Chip tone={stateTone(m.state) as any}>{m.state}</Chip>}
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </section>

      <div className="flex items-start gap-2 px-1 text-[11px] leading-relaxed text-muted">
        <Globe2 size={13} className="mt-0.5 shrink-0" /> DWI never guarantees complete fake-logo discovery. Public image search indexes are not exhaustive, and a visual match is not proof of fraud until an analyst reviews the source and evidence.
      </div>
    </div>
  )
}

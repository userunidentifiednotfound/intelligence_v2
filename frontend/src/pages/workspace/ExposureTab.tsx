import { ReactNode } from 'react'
import { AlertTriangle, Camera, FileText, Globe2, Image as ImageIcon, Search, ShieldAlert } from 'lucide-react'
import { Chip, EmptyState, ExtLink, Note, SectionHeader, StatCard, TableWrap } from '../../components/ui'
import { fmtDate, num, pct, truncate } from '../../lib/format'

function Empty({ title, description, icon }: { title: string; description?: string; icon?: ReactNode }) {
  return <div className="card"><EmptyState title={title} description={description} icon={icon} /></div>
}

function refTone(ref: string) {
  if (ref === 'lookalike_domain') return 'red'
  if (ref === 'official_domain') return 'blue'
  return 'orange'
}

function refLabel(ref: string) {
  if (ref === 'lookalike_domain') return 'Lookalike domain'
  if (ref === 'official_domain') return 'Official host'
  return 'Third-party reference'
}

export function ExposureTab({ data }: { data: any }) {
  const docs = data.documents || []
  const images = data.images || []
  const counts = data.counts || {}
  const job = data.job
  const summary = data.summary
  const searxng = data.searxng || {}
  const errors: string[] = summary?.errors || []
  const unresponsive: string[] = summary?.unresponsive_engines || []
  const notConfigured = !searxng.configured || job?.status === 'not_configured'
  const summaryNote = summary
    ? `Last run checked ${summary.queries?.documents ?? 0} document queries and ${summary.queries?.images ?? 0} image queries${job?.completed_at ? ' on ' + fmtDate(job.completed_at) : ''}.`
    : ''

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatCard label="Public documents" value={num(counts.documents || 0)} icon={<FileText size={15} />} hint="PDFs, office files, spreadsheets, docs pages" />
        <StatCard label="Image references" value={num(counts.images || 0)} icon={<ImageIcon size={15} />} hint="Official, lookalike and third-party pages" />
        <StatCard label="Sensitive-tagged documents" value={num(counts.sensitive_documents || 0)} icon={<ShieldAlert size={15} />} accent={(counts.sensitive_documents || 0) > 0} hint="Name or snippet has sensitivity terms" />
        <StatCard label="Lookalike-domain images" value={num(counts.lookalike_images || 0)} icon={<Camera size={15} />} accent={(counts.lookalike_images || 0) > 0} hint={`${num(counts.logo_matches || 0)} logo hash match(es)`} />
      </div>

      {notConfigured ? (
        <Note tone="warn">
          {searxng.enabled === false
            ? 'SearXNG public exposure search is disabled in Settings → Integrations.'
            : 'SearXNG is not configured. Set the SearXNG base URL in Settings → Integrations (provider searxng) or set DWI_SEARXNG_URL on the server. The collector cannot find public documents or images until an endpoint is configured.'}
        </Note>
      ) : job?.status === 'failed' ? (
        <Note tone="danger">Public exposure search failed: {job.error || 'The collector did not complete.'} Retry the collector from Investigations.</Note>
      ) : !job ? (
        <Note tone="info">This investigation has no public exposure job. Start a new investigation to run SearXNG document and image search.</Note>
      ) : null}

      <Note tone="info">
        {data.note} {summaryNote}
      </Note>

      {(errors.length > 0 || unresponsive.length > 0) && (
        <Note tone="warn">
          {errors.length > 0 && <div>{errors.length} query/{errors.length === 1 ? 'query' : 'queries'} failed: {errors.slice(0, 3).join('; ')}</div>}
          {unresponsive.length > 0 && <div>Search engines that did not answer: {unresponsive.slice(0, 6).join(', ')}</div>}
        </Note>
      )}

      <div>
        <SectionHeader
          title="Public documents & exposed files"
          subtitle="Documents indexed by search engines on the company domain, resolved subdomains, or pages that mention the domain. DWI stores metadata and search snippets only — files are never downloaded or opened. Sensitivity labels come from filename or snippet keywords and need analyst review."
        />
        {docs.length === 0 ? (
          <Empty
            icon={<FileText size={20} />}
            title="No publicly indexed documents found"
            description={notConfigured
              ? 'Configure SearXNG to search for public documents.'
              : job?.status === 'completed'
                ? 'SearXNG queries returned no documents for the domain and its resolved subdomains at collection time. Search indexes are not exhaustive, and unindexed files cannot be found this way.'
                : 'Run the public exposure collector to search for publicly indexed documents.'}
          />
        ) : (
          <TableWrap>
            <thead><tr><th>Document</th><th>Type</th><th>Host</th><th>Sensitivity</th><th>Search source</th><th>Severity</th></tr></thead>
            <tbody>
              {docs.map((doc: any) => (
                <tr key={doc.id}>
                  <td className="max-w-[430px]">
                    <div className="flex items-start gap-2">
                      <FileText size={13} className="mt-0.5 shrink-0 text-brand-orange" />
                      <div className="min-w-0">
                        <ExtLink href={doc.url}>{truncate(doc.title || doc.url, 70)}</ExtLink>
                        <div className="mt-0.5 break-all font-mono text-[10.5px] text-muted">{truncate(doc.url, 110)}</div>
                        {doc.snippet && <div className="mt-1 line-clamp-2 text-[11px] text-muted">{doc.snippet}</div>}
                      </div>
                    </div>
                  </td>
                  <td><Chip tone="muted">{String(doc.file_type || 'document').toUpperCase()}</Chip></td>
                  <td className="font-mono text-[11px] text-muted">{doc.hostname || '—'}</td>
                  <td>
                    {(doc.sensitivity_flags || []).length > 0 ? (
                      <div className="flex flex-wrap gap-1">
                        {(doc.sensitivity_flags || []).slice(0, 4).map((flag: string) => <span key={flag} className="chip border-amber-500/25 bg-amber-500/5 text-[10px] text-amber-200">{flag}</span>)}
                      </div>
                    ) : <span className="text-muted">—</span>}
                  </td>
                  <td className="max-w-[200px] text-[11px] text-muted">
                    <div>{doc.engine || 'SearXNG'}</div>
                    <div className="mt-0.5 line-clamp-1 font-mono text-[10px]" title={doc.query}>{doc.query}</div>
                  </td>
                  <td><span className={`chip ${doc.severity === 'medium' ? 'border-amber-500/30 bg-amber-500/10 text-amber-300' : 'border-ink-line bg-ink-800/60 text-muted'}`}>{doc.severity || 'info'}</span></td>
                </tr>
              ))}
            </tbody>
          </TableWrap>
        )}
      </div>

      <div>
        <SectionHeader
          title="Public image references & possible brand misuse"
          subtitle="Images found through SearXNG image search, grouped by where they are hosted: official company hosts, lookalike candidate domains, or third-party pages that mention the brand. Uploaded official logos are compared by 64-bit perceptual hash. Similarity is never proof of counterfeiting."
        />
        {images.length === 0 ? (
          <Empty
            icon={<ImageIcon size={20} />}
            title="No public image references found"
            description={notConfigured
              ? 'Configure SearXNG to search for public brand images.'
              : job?.status === 'completed'
                ? 'SearXNG image queries returned no images tied to the company hosts, lookalike candidate domains or brand name at collection time.'
                : 'Run the public exposure collector to search for public brand images.'}
          />
        ) : (
          <div className="grid gap-3 lg:grid-cols-2 xl:grid-cols-3">
            {images.map((img: any) => (
              <div key={img.id} className={`card flex flex-col overflow-hidden ${img.reference_type === 'lookalike_domain' ? 'border-brand-red/30' : ''}`}>
                <div className="flex h-40 items-center justify-center overflow-hidden border-b border-ink-line/60 bg-ink-950">
                  <img
                    src={img.thumbnail_url || img.image_url}
                    alt={img.title || 'Public image reference'}
                    loading="lazy"
                    referrerPolicy="no-referrer"
                    className="max-h-full max-w-full object-contain"
                    onError={(e) => { (e.target as HTMLImageElement).style.display = 'none' }}
                  />
                </div>
                <div className="flex flex-1 flex-col gap-2 p-3.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Chip tone={refTone(img.reference_type) as any}>{refLabel(img.reference_type)}</Chip>
                    {img.severity === 'medium' && <Chip tone="red"><AlertTriangle size={10} /> review</Chip>}
                    {(img.logo_matches || []).map((m: any, i: number) => (
                      <Chip key={i} tone="orange">pHash {pct(m.similarity)} · {m.state}</Chip>
                    ))}
                  </div>
                  <div className="text-[12px] font-medium leading-snug text-white">{img.title || 'Untitled page'}</div>
                  <div className="text-[10.5px] text-muted">
                    Image host <span className="font-mono">{img.image_host || '—'}</span> · page host <span className="font-mono">{img.page_host || '—'}</span>
                  </div>
                  {img.candidate_domain && (
                    <div className="text-[10.5px] text-muted">Lookalike candidate: <span className="font-mono text-[#ffb27a]">{img.candidate_domain}</span> ({img.candidate_state || 'Candidate'})</div>
                  )}
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
                    {img.source_page_url && <ExtLink href={img.source_page_url}>Open page</ExtLink>}
                    {img.image_url && <ExtLink href={img.image_url}>Open image</ExtLink>}
                  </div>
                  <div className="mt-auto flex items-center justify-between gap-2 border-t border-ink-line/60 pt-2 text-[10px] text-muted">
                    <span className="truncate" title={img.query}>{img.engine || 'SearXNG'}</span>
                    <span className="flex shrink-0 items-center gap-1"><Search size={10} /> {img.query ? truncate(img.query, 24) : 'image search'}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="flex items-start gap-2 px-1 text-[11px] leading-relaxed text-muted">
        <Globe2 size={13} className="mt-0.5 shrink-0" /> Public exposure search is passive: it queries the configured SearXNG endpoint and stores result metadata. It does not crawl target hosts, bypass access controls, or guarantee that all exposed files and images are found.
      </div>
    </div>
  )
}

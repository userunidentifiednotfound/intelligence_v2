import { ReactNode, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertTriangle, BookOpen, Boxes, CheckCircle2, Code2, Database, ExternalLink, FileKey2, FileWarning, Filter, Globe, KeyRound, Link2, MapPin, Network, Radar, Search, Server, ShieldAlert, ShieldCheck, UserRound } from 'lucide-react'
import { Chip, EmptyState, ExtLink, Note, SectionHeader, StatCard, StatusChip, TableWrap } from '../../components/ui'
import { evidenceText, fmtDate, num, pct, severityColor, truncate } from '../../lib/format'

function Empty({ title, description, icon }: { title: string; description?: string; icon?: ReactNode }) {
  return <div className="card"><EmptyState title={title} description={description} icon={icon} /></div>
}

function TagList({ items, max = 6 }: { items?: string[] | null; max?: number }) {
  const list = items || []
  if (!list.length) return <span className="text-muted">—</span>
  return (
    <div className="flex flex-wrap gap-1">
      {list.slice(0, max).map((x, i) => <span key={i} className="rounded border border-ink-line bg-ink-900 px-1.5 py-0.5 font-mono text-[10.5px] text-[#d4d4d8]">{x}</span>)}
      {list.length > max && <span className="text-[10.5px] text-muted">+{list.length - max}</span>}
    </div>
  )
}

// ---------------------------------------------------------------- Domains
export function DomainsTab({ data }: { data: any }) {
  const [q, setQ] = useState('')
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'inactive'>('all')
  const subs = useMemo(() => {
    const term = q.trim().toLowerCase()
    return (data.subdomains || []).filter((s: any) => {
      if (statusFilter === 'active' && s.resolution_status !== 'resolved') return false
      if (statusFilter === 'inactive' && s.resolution_status === 'resolved') return false
      return !term || s.subdomain.toLowerCase().includes(term) || (s.ip_addresses || []).join(' ').includes(term)
    })
  }, [data.subdomains, q, statusFilter])
  const activeCount = (data.subdomains || []).filter((s: any) => s.resolution_status === 'resolved').length
  const inactiveCount = (data.subdomains || []).length - activeCount
  const cds = data.company_domains || []
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
        <StatCard label="Registered domains" value={num((data.domains || []).length)} icon={<Globe size={15} />} />
        <StatCard label="Subdomains discovered" value={num((data.subdomains || []).length)} icon={<Network size={15} />} hint={`${num(data.counts?.resolved_subdomains)} resolve in DNS`} />
        <StatCard label="Primary domain records" value={num(cds.length)} icon={<Database size={15} />} />
      </div>
      <div>
        <SectionHeader title="Primary domain & registration" subtitle="User-supplied primary domain plus stored RDAP registration data. Redacted registry fields are shown as unavailable." />
        <TableWrap>
          <thead><tr><th>Domain</th><th>Role</th><th>Source</th><th>Registrar</th><th>Registered</th><th>Expires</th><th>Registrant</th><th>Nameservers</th></tr></thead>
          <tbody>
            {cds.length === 0 ? <tr><td colSpan={8} className="text-center text-muted">No domain records.</td></tr> : cds.map((d: any) => {
              const r = d.rdap || {}
              return (
                <tr key={d.id}>
                  <td className="font-mono text-[12px] text-white">{d.domain}</td>
                  <td>{d.is_primary ? <Chip tone="orange">Primary</Chip> : <Chip>Additional</Chip>}</td>
                  <td className="text-[11.5px] text-muted">{d.source}</td>
                  <td>{r.registrar || <span className="text-muted">Not available</span>}</td>
                  <td className="text-[11.5px]">{r.registration_date || '—'}</td>
                  <td className="text-[11.5px]">{r.expiration_date || '—'}</td>
                  <td className="max-w-[160px] text-[11.5px]">{r.registrant_org || (r.registrant_redacted === false ? 'Not disclosed' : 'Redacted / unavailable')}</td>
                  <td><TagList items={r.nameservers} max={3} /></td>
                </tr>
              )
            })}
          </tbody>
        </TableWrap>
      </div>
      <div>
        <SectionHeader title="Subdomains" subtitle="Discovered candidates are separated from verified live assets. Resolution, HTTP status and classification come from stored collector output." actions={
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex flex-wrap gap-1.5">
              <button className={`chip ${statusFilter === 'all' ? 'border-brand-orange/50 bg-brand-orange/10 text-brand-orange' : 'border-ink-line bg-ink-900 text-muted hover:text-white'}`} onClick={() => setStatusFilter('all')}>All ({(data.subdomains || []).length})</button>
              <button className={`chip ${statusFilter === 'active' ? 'border-brand-orange/50 bg-brand-orange/10 text-brand-orange' : 'border-ink-line bg-ink-900 text-muted hover:text-white'}`} onClick={() => setStatusFilter('active')}>Active ({activeCount})</button>
              <button className={`chip ${statusFilter === 'inactive' ? 'border-brand-orange/50 bg-brand-orange/10 text-brand-orange' : 'border-ink-line bg-ink-900 text-muted hover:text-white'}`} onClick={() => setStatusFilter('inactive')}>Inactive ({inactiveCount})</button>
            </div>
            <div className="relative w-64"><Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" /><input className="input py-2 pl-9 text-[12px]" placeholder="Filter subdomains or IPs…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
          </div>
        } />
        {subs.length === 0 ? <Empty title={(data.subdomains || []).length === 0 ? 'No subdomains stored' : 'No subdomains in this filter'} description={(data.subdomains || []).length === 0 ? 'Subdomain discovery runs during an investigation using Certificate Transparency, HackerTarget, DNS brute force, optional Subfinder/Amass and DNS resolution.' : 'Try a different active/inactive filter or search term.'} /> : (
          <TableWrap>
            <thead><tr><th>Subdomain</th><th>Resolution</th><th>IP addresses</th><th>HTTP</th><th>Classification</th><th>Confidence</th><th>Verification</th><th>Sources</th><th>Last seen</th></tr></thead>
            <tbody>
              {subs.map((s: any) => (
                <tr key={s.id}>
                  <td className="font-mono text-[12px] text-white">{s.subdomain}</td>
                  <td><StatusChip status={s.resolution_status} /></td>
                  <td><TagList items={s.ip_addresses} max={3} /></td>
                  <td className="font-mono text-[11.5px]">{s.http_status ?? '—'}</td>
                  <td className="text-[12px]">{s.classification || '—'}</td>
                  <td className="text-[11.5px]">{pct(s.confidence)}</td>
                  <td><Chip tone={s.verification_state === 'Observed' ? 'blue' : 'muted'}>{s.verification_state}</Chip></td>
                  <td className="text-[11px] text-muted">{(Array.isArray(s.source) ? s.source : s.source ? [s.source] : []).join(', ') || '—'}</td>
                  <td className="text-[11px] text-muted">{fmtDate(s.last_seen, false)}</td>
                </tr>
              ))}
            </tbody>
          </TableWrap>
        )}
      </div>
    </div>
  )
}

// ---------------------------------------------------------------- Infrastructure
export function InfrastructureTab({ data, onEvidence }: { data: any; onEvidence: (id: string) => void }) {
  const ips = data.ip_addresses || []
  const services = data.web_services || []
  const ports = data.open_ports || []
  const secHeaders = ['strict-transport-security', 'content-security-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy']
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatCard label="IP addresses" value={num(ips.length)} icon={<Server size={15} />} />
        <StatCard label="Web services" value={num(services.length)} icon={<Globe size={15} />} />
        <StatCard label="Open ports" value={num(ports.length)} icon={<Radar size={15} />} hint="Authorized scans only" />
        <StatCard label="Shared infrastructure" value={num(ips.filter((i: any) => i.shared_infrastructure).length)} icon={<Network size={15} />} hint="Not company-exclusive" />
      </div>
      <Note tone="info">IP geolocation is approximate. Shared hosting and cloud ranges are flagged and are not treated as company-owned infrastructure.</Note>
      <div>
        <SectionHeader title="IP & hosting intelligence" subtitle="ASN, network prefix, hosting organization, reverse DNS and geolocation from RDAP, DNS and connected enrichment providers." />
        {ips.length === 0 ? <Empty title="No IP intelligence stored" description="IP intelligence is collected from DNS resolution and RDAP lookups." /> : (
          <TableWrap>
            <thead><tr><th>IP address</th><th>Reverse DNS</th><th>ASN</th><th>Network prefix</th><th>Organization</th><th>Location</th><th>Shared?</th><th>Sources</th></tr></thead>
            <tbody>
              {ips.map((i: any) => (
                <tr key={i.id}>
                  <td className="font-mono text-[12px] text-white">{i.ip}</td>
                  <td className="font-mono text-[11px] text-muted">{i.reverse_dns || '—'}</td>
                  <td className="font-mono text-[11.5px]">{i.asn || '—'}</td>
                  <td className="font-mono text-[11px]">{i.network_prefix || '—'}</td>
                  <td className="text-[12px]">{i.org_name || i.isp || '—'}{i.isp && i.org_name && i.isp !== i.org_name && <div className="text-[10.5px] text-muted">{i.isp}</div>}</td>
                  <td className="text-[11.5px]">{[i.city, i.country].filter(Boolean).join(', ') || '—'}</td>
                  <td>{i.shared_infrastructure ? <Chip tone="orange">Shared / cloud</Chip> : <Chip tone="muted">Dedicated or unknown</Chip>}</td>
                  <td className="text-[11px] text-muted">{(i.sources || []).join(', ') || '—'}</td>
                </tr>
              ))}
            </tbody>
          </TableWrap>
        )}
      </div>
      <div>
        <SectionHeader title="Web services & security configuration" subtitle="Controlled HTTP/HTTPS probes only. Missing security headers are hardening gaps, not evidence of compromise." />
        {services.length === 0 ? <Empty title="No web status records" description="Active web probing runs only when an investigation is authorized for active scope. Passive scope does not send requests to company hosts." /> : (
          <div className="grid gap-3 lg:grid-cols-2">
            {services.map((s: any) => {
              const sh = s.security_headers || {}
              const missing = secHeaders.filter((h) => !(h in sh) || !sh[h]).filter((h) => s.scheme === 'https' || h !== 'strict-transport-security')
              const tls = s.tls || {}
              return (
                <div key={s.id} className="card p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate font-mono text-[12.5px] font-semibold text-white">{s.url}</div>
                      <div className="mt-0.5 truncate text-[11.5px] text-muted">{s.title || 'No page title'}</div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <span className={`chip ${s.status_code && s.status_code < 400 ? 'border-emerald-500/25 bg-emerald-500/5 text-emerald-300' : 'border-brand-red/25 bg-brand-red/5 text-[#ff9a9e]'}`}>{s.status_code ?? 'ERR'}</span>
                      <span className={`chip ${s.scheme === 'https' && tls.valid ? 'border-emerald-500/25 bg-emerald-500/5 text-emerald-300' : 'border-amber-500/25 bg-amber-500/5 text-amber-200'}`}>{s.scheme?.toUpperCase()} · TLS {tls.valid ? 'valid' : tls.expired ? 'expired' : tls.error || 'n/a'}</span>
                    </div>
                  </div>
                  <div className="mt-3 grid gap-2 text-[11.5px] sm:grid-cols-2">
                    <div><span className="text-muted">Final URL:</span> <span className="break-all font-mono text-[11px]">{s.final_url || s.url}</span></div>
                    <div><span className="text-muted">Server:</span> {s.server || 'not disclosed'}</div>
                    <div><span className="text-muted">IP:</span> <span className="font-mono">{s.ip_address || '—'}</span></div>
                    <div><span className="text-muted">Observed:</span> {fmtDate(s.observed_at)}</div>
                  </div>
                  {(s.redirect_chain || []).length > 1 && <div className="mt-2 text-[11px] text-muted"><span className="text-muted">Redirects:</span> <span className="break-all">{s.redirect_chain.join(' → ')}</span></div>}
                  <div className="mt-3">
                    <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted">Security headers</div>
                    <div className="flex flex-wrap gap-1.5">
                      {secHeaders.map((h) => {
                        const present = !!sh[h]
                        return <span key={h} title={present ? (typeof sh[h] === 'string' ? sh[h] : 'Present') : 'Missing'} className={`chip ${present ? 'border-emerald-500/25 bg-emerald-500/5 text-emerald-300/90' : 'border-[#ffb14d]/25 bg-[#FF6A00]/5 text-[#ffbd7a]'}`}>{present ? <CheckCircle2 size={10} /> : <AlertTriangle size={10} />} {h.replace('strict-transport-security', 'HSTS').replace('content-security-policy', 'CSP').replace('x-frame-options', 'X-Frame-Options').replace('x-content-type-options', 'X-Content-Type-Options').replace('referrer-policy', 'Referrer-Policy').replace('permissions-policy', 'Permissions-Policy')}</span>
                      })}
                    </div>
                    {missing.length > 0 && <div className="mt-1.5 text-[10.5px] text-muted">{missing.length} header{missing.length > 1 ? 's' : ''} missing or not reported. Validate manually before remediation.</div>}
                  </div>
                  {s.evidence_id && <button className="btn-subtle mt-2 px-2 text-[11px]" onClick={() => onEvidence(s.evidence_id)}><Database size={11} /> View probe evidence</button>}
                </div>
              )
            })}
          </div>
        )}
      </div>
      <div>
        <SectionHeader title="Ports & services" subtitle="Bounded, rate-limited TCP checks against the primary domain and resolved in-scope hosts, only after explicit active authorization. No service exploitation or banner grabbing beyond protocol banners." />
        {ports.length === 0 ? <Empty title="No open ports stored" description="No authorized active port scan has run, or no configured ports answered." /> : (
          <TableWrap>
            <thead><tr><th>IP</th><th>Port</th><th>Protocol</th><th>State</th><th>Service</th><th>Banner</th><th>Observed</th></tr></thead>
            <tbody>
              {ports.map((p: any) => (
                <tr key={p.id}><td className="font-mono text-[12px] text-white">{p.ip}</td><td className="font-mono text-[12px]">{p.port}</td><td className="uppercase text-[11px] text-muted">{p.protocol}</td><td><StatusChip status={p.state || 'open'} /></td><td>{p.service || 'unknown'}</td><td className="max-w-[260px] font-mono text-[11px] text-muted break-words">{truncate(p.banner || '—', 90)}</td><td className="text-[11px] text-muted">{fmtDate(p.observed_at)}</td></tr>
              ))}
            </tbody>
          </TableWrap>
        )}
      </div>
    </div>
  )
}

// ---------------------------------------------------------------- DNS
export function DnsTab({ data }: { data: any }) {
  const [type, setType] = useState('')
  const records = data.records || []
  const types = Object.keys(data.counts || {})
  const filtered = type ? records.filter((r: any) => r.record_type === type) : records
  const colorFor = (t: string) => t === 'A' || t === 'AAAA' ? 'blue' : t === 'MX' || t === 'TXT' ? 'orange' : t === 'CAA' ? 'green' : 'muted'
  return (
    <div className="space-y-4">
      <SectionHeader title="DNS intelligence" subtitle="Stored records with TTL, resolver, source and observation time. Values are shown as returned; TXT records may include verification tokens." />
      <div className="flex flex-wrap gap-1.5">
        <button className={`chip ${type === '' ? 'border-brand-orange/50 bg-brand-orange/10 text-brand-orange' : 'border-ink-line bg-ink-900 text-muted hover:text-white'}`} onClick={() => setType('')}>All ({records.length})</button>
        {types.map((t) => <button key={t} className={`chip ${type === t ? 'border-brand-orange/50 bg-brand-orange/10 text-brand-orange' : 'border-ink-line bg-ink-900 text-muted hover:text-white'}`} onClick={() => setType(t)}>{t} ({data.counts[t]})</button>)}
      </div>
      {filtered.length === 0 ? <Empty title="No DNS records stored" description="DNS intelligence runs in every investigation using DNS over HTTPS." /> : (
        <TableWrap>
          <thead><tr><th>Type</th><th>Name</th><th>Value</th><th>TTL</th><th>Resolver</th><th>Source</th><th>Observed</th></tr></thead>
          <tbody>
            {filtered.map((r: any) => (
              <tr key={r.id}>
                <td><Chip tone={colorFor(r.record_type) as any}>{r.record_type}</Chip></td>
                <td className="font-mono text-[11.5px] text-muted">{r.domain}</td>
                <td className="max-w-[520px] break-all font-mono text-[11.5px] text-[#e4e4e7]">{r.value}</td>
                <td className="font-mono text-[11.5px]">{r.ttl ?? '—'}</td>
                <td className="text-[11px] text-muted">{r.resolver || '—'}</td>
                <td className="text-[11px] text-muted">{r.source || '—'}</td>
                <td className="text-[11px] text-muted">{fmtDate(r.observed_at)}</td>
              </tr>
            ))}
          </tbody>
        </TableWrap>
      )}
      <Note>DNS observations are point-in-time. Cloud, CDN and shared-host addresses do not imply exclusive company ownership.</Note>
    </div>
  )
}

// ---------------------------------------------------------------- Certificates
export function CertificatesTab({ data }: { data: any }) {
  const certs = data.certificates || []
  const now = Date.now()
  const enriched = certs.map((c: any) => {
    const exp = c.not_after ? new Date(c.not_after).getTime() : null
    const days = exp !== null ? Math.floor((exp - now) / 86400000) : null
    return { ...c, days }
  })
  const expired = enriched.filter((c: any) => c.days !== null && c.days < 0).length
  const soon = enriched.filter((c: any) => c.days !== null && c.days >= 0 && c.days <= 30).length
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatCard label="Certificate records" value={num(certs.length)} icon={<ShieldCheck size={15} />} />
        <StatCard label="Expiring ≤ 30 days" value={num(soon)} icon={<AlertTriangle size={15} />} />
        <StatCard label="Expired" value={num(expired)} icon={<ShieldAlert size={15} />} accent={expired > 0} />
        <StatCard label="Unique issuers" value={num(new Set(enriched.map((c: any) => c.issuer).filter(Boolean)).size)} icon={<FileKey2 size={15} />} />
      </div>
      <SectionHeader title="Certificate intelligence" subtitle="Certificates from Certificate Transparency (CertSpotter with crt.sh fallback) and authorized TLS inspection. SAN entries help discover additional domains." />
      {enriched.length === 0 ? <Empty title="No certificates stored" description="Certificate Transparency collection runs in passive scope. If the job failed, retry it from the investigation; if it returned no certificates, none were publicly logged for this domain at collection time." /> : (
        <TableWrap>
          <thead><tr><th>Subject</th><th>Issuer</th><th>SAN</th><th>Valid from</th><th>Valid until</th><th>Days left</th><th>Status</th><th>Source</th></tr></thead>
          <tbody>
            {enriched.map((c: any) => (
              <tr key={c.id}>
                <td className="max-w-[200px] font-mono text-[11.5px] text-white break-words">{c.subject || '—'}<div className="mt-0.5 text-[10px] text-muted">{c.fingerprint_sha256 ? c.fingerprint_sha256.slice(0, 16) + '…' : ''}</div></td>
                <td className="max-w-[180px] text-[11.5px] break-words">{c.issuer || '—'}</td>
                <td className="max-w-[240px]"><TagList items={c.san} max={4} /></td>
                <td className="whitespace-nowrap text-[11px]">{fmtDate(c.not_before, false)}</td>
                <td className="whitespace-nowrap text-[11px]">{fmtDate(c.not_after, false)}</td>
                <td><span className={`chip ${c.days === null ? 'border-ink-line bg-ink-800 text-muted' : c.days < 0 ? 'border-brand-red/35 bg-brand-red/10 text-[#ff6b72]' : c.days <= 30 ? 'border-amber-500/30 bg-amber-500/10 text-amber-300' : 'border-emerald-500/25 bg-emerald-500/5 text-emerald-300'}`}>{c.days === null ? '—' : c.days < 0 ? `expired ${Math.abs(c.days)}d` : `${c.days}d`}</span></td>
                <td><Chip>{c.status || 'observed'}</Chip></td>
                <td className="text-[11px] text-muted">{c.source || '—'}</td>
              </tr>
            ))}
          </tbody>
        </TableWrap>
      )}
    </div>
  )
}

// ---------------------------------------------------------------- Technology
export function TechnologyTab({ data }: { data: any }) {
  const techs = data.technologies || []
  const [q, setQ] = useState('')
  const filtered = techs.filter((t: any) => !q.trim() || `${t.name} ${t.vendor || ''} ${t.hostname} ${t.category || ''}`.toLowerCase().includes(q.trim().toLowerCase()))
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatCard label="Technology detections" value={num(data.counts?.total || 0)} icon={<Boxes size={15} />} />
        <StatCard label="Version observed" value={num(data.counts?.versioned || 0)} icon={<Search size={15} />} />
        <StatCard label="With verified CPE" value={num(data.counts?.with_cpe || 0)} icon={<ShieldCheck size={15} />} />
        <StatCard label="Without version" value={num((data.counts?.total || 0) - (data.counts?.versioned || 0))} icon={<AlertTriangle size={15} />} hint="No CVE correlation possible" />
      </div>
      <SectionHeader title="Technology stack" subtitle="Fingerprints from response headers, HTML, cookies, script paths, TLS certificate metadata and observable artifacts. A detection is not proof of a vulnerable version." actions={
        <div className="relative w-64"><Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" /><input className="input py-2 pl-9 text-[12px]" placeholder="Filter technologies…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
      } />
      {filtered.length === 0 ? <Empty title={techs.length === 0 ? 'No technologies stored' : 'No matches'} description={techs.length === 0 ? 'Technology detection runs in active scope because it probes HTTP responses on in-scope hosts. Authorize an active investigation to collect it.' : 'Try a different filter.'} /> : (
        <TableWrap>
          <thead><tr><th>Technology</th><th>Vendor</th><th>Version</th><th>Category</th><th>Hostname</th><th>CPE</th><th>Confidence</th><th>Evidence</th></tr></thead>
          <tbody>
            {filtered.map((t: any) => (
              <tr key={t.id}>
                <td className="font-semibold text-white">{t.name}</td>
                <td>{t.vendor || '—'}</td>
                <td>{t.version ? <span className="font-mono text-[11.5px] text-[#ffb27a]">{t.version}</span> : <span className="text-muted">not observed</span>}</td>
                <td>{t.category || '—'}</td>
                <td className="font-mono text-[11.5px] text-muted">{t.hostname}</td>
                <td className="font-mono text-[10.5px]">{t.cpe || '—'}</td>
                <td>{pct(t.confidence)}</td>
                <td className="max-w-[240px] text-[11px] text-muted">{evidenceText(t.evidence) || '—'}</td>
              </tr>
            ))}
          </tbody>
        </TableWrap>
      )}
    </div>
  )
}

// ---------------------------------------------------------------- Tech Intel
export function TechIntelTab({ data, onTree }: { data: any; onTree: () => void }) {
  const techs = data.technologies || []
  const s = data.summary || {}
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        <StatCard label="Technologies" value={num(s.technologies || 0)} icon={<Boxes size={15} />} hint={`${num(s.versioned || 0)} versioned`} />
        <StatCard label="With CPE" value={num(s.with_cpe || 0)} icon={<ShieldCheck size={15} />} hint={`${num(s.without_cpe || 0)} without CPE`} />
        <StatCard label="CVE matches" value={num(s.cve_matches || 0)} icon={<ShieldAlert size={15} />} hint={`${num(s.unique_cves || 0)} unique CVEs`} />
        <StatCard label="CISA KEV matches" value={num(s.kev || 0)} icon={<AlertTriangle size={15} />} accent={(s.kev || 0) > 0} />
        <div className="card flex flex-col justify-center p-4"><div className="text-[11px] font-semibold uppercase tracking-wider text-muted">Explore visually</div><button className="btn-ghost mt-2 text-xs" onClick={onTree}><Network size={13} /> Open CVE tree</button></div>
      </div>
      <Note tone="info">{data.note || 'CVE correlation requires both an observed version and a verified CPE mapping. Product detection alone does not imply a vulnerability.'}</Note>
      <SectionHeader title="Technology intelligence correlation" subtitle="Each detected product is mapped to a CPE, matched against NVD with version-aware queries and joined with CISA KEV metadata." />
      {techs.length === 0 ? <Empty title="No technology intelligence yet" description="Technology detection and CVE correlation require an active-scope investigation with reachable web services." /> : (
        <div className="space-y-2.5">
          {techs.map((t: any) => (
            <details key={t.id} className="card group" open={t.cve_count > 0}>
              <summary className="flex cursor-pointer list-none flex-wrap items-center gap-2.5 px-4 py-3.5">
                <Boxes size={15} className="text-brand-orange" />
                <span className="text-[13px] font-semibold text-white">{t.name} <span className="font-mono text-[12px] text-[#ffb27a]">{t.version || '(no version)'}</span></span>
                <span className="font-mono text-[11px] text-muted">{t.hostname}</span>
                {t.cpe ? <Chip tone="blue">{t.cpe}</Chip> : <Chip>no CPE</Chip>}
                <span className="ml-auto flex flex-wrap items-center gap-1.5">
                  <span className={`chip ${t.cve_count > 0 ? 'border-brand-red/30 bg-brand-red/8 text-[#ff8f95]' : 'border-ink-line bg-ink-800/60 text-muted'}`}>{t.cve_count} CVE{t.cve_count === 1 ? '' : 's'}</span>
                  {t.kev_count > 0 && <span className="chip border-brand-red/35 bg-brand-red/10 text-[#ff6b72]">{t.kev_count} KEV</span>}
                  {t.cve_count > 0 && <span className="chip border-ink-line bg-ink-900 text-muted">max CVSS {t.max_cvss ?? '—'}</span>}
                </span>
              </summary>
              <div className="border-t border-ink-line/60 bg-ink-900/40 px-4 py-3">
                <div className="mb-2 text-[11.5px] text-muted">Evidence: {evidenceText(t.evidence) || '—'} · Confidence {pct(t.confidence)}</div>
                {t.cve_count === 0 ? (
                  <div className="text-[12px] text-muted">{t.version ? (t.cpe ? 'No version-aware NVD matches were found for this CPE and version.' : 'No verified CPE mapping is available for this product; CVE correlation was skipped.') : 'No version was observed, so CVE correlation cannot be performed.'}</div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="table-base">
                      <thead><tr><th>CVE</th><th>Title</th><th>CVSS</th><th>Severity</th><th>KEV</th><th>CWE</th><th>Risk</th><th>Validation</th></tr></thead>
                      <tbody>
                        {(t.cves || []).map((c: any) => (
                          <tr key={c.id}>
                            <td className="font-mono text-[11.5px] text-[#ffb27a]"><a className="hover:underline" href={`https://nvd.nist.gov/vuln/detail/${c.cve_id}`} target="_blank" rel="noopener noreferrer">{c.cve_id}</a></td>
                            <td className="max-w-[320px] text-[12px]">{c.title}</td>
                            <td className="font-mono text-[12px]">{c.cvss_score ?? '—'}</td>
                            <td><span className={`chip ${severityColor(c.severity)}`}>{c.severity}</span></td>
                            <td>{c.kev ? <Chip tone="red">KEV{c.kev_ransomware ? ' · ransomware' : ''}</Chip> : <span className="text-muted">No</span>}</td>
                            <td className="text-[11px] text-muted">{(c.cwe || []).join(', ') || '—'}</td>
                            <td className="font-mono text-[12px]">{c.risk_score ?? '—'}</td>
                            <td><Chip>{c.validation_state}</Chip></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </details>
          ))}
        </div>
      )}
    </div>
  )
}

// ---------------------------------------------------------------- Repositories
export function RepositoriesTab({ data, companyId }: { data: any; companyId: string }) {
  const repos = data.repositories || []
  const findings = data.code_findings || []
  const secrets = data.secret_indicators || []
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatCard label="Repositories" value={num(data.counts?.repositories || 0)} icon={<BookOpen size={15} />} />
        <StatCard label="Official-org candidates" value={num(data.counts?.official_candidates || 0)} icon={<ShieldCheck size={15} />} />
        <StatCard label="Code findings" value={num(data.counts?.code_findings || 0)} icon={<Code2 size={15} />} />
        <StatCard label="Masked secret indicators" value={num(data.counts?.secret_indicators || 0)} icon={<KeyRound size={15} />} accent={(data.counts?.secret_indicators || 0) > 0} />
      </div>
      {data.code_search && !data.code_search.available && (
        <Note tone="warn">{data.code_search.reason} <Link to="/intelligence?tab=code" className="link">Open Code Leak Intelligence</Link> to review domain references in repository contents and masked secret indicators.</Note>
      )}
      <SectionHeader title="Public repositories" subtitle="Discovered through official GitHub and GitLab APIs using the company name, official organization identity and domain references. Ownership and visibility come from provider metadata." />
      {repos.length === 0 ? <Empty title="No public repositories found" description="Repository discovery runs in passive scope using public GitHub and GitLab APIs. It may return none for companies without public code." /> : (
        <div className="grid gap-3 lg:grid-cols-2">
          {repos.map((r: any) => {
            const meta = r.meta || {}
            return (
              <div key={r.id} className="card p-4">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <ExtLink href={r.html_url}>{(r.full_name || '').split('/').slice(-1)[0]}</ExtLink>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-muted">{r.full_name}</div>
                  </div>
                  <div className="flex shrink-0 flex-wrap justify-end gap-1">
                    <Chip tone={r.provider === 'github' ? 'muted' : 'orange'}>{r.provider}</Chip>
                    {meta.official_identity_candidate && <Chip tone="green">Official candidate</Chip>}
                  </div>
                </div>
                <p className="mt-2 line-clamp-2 min-h-[32px] text-[12px] leading-relaxed text-muted">{r.description || 'No description.'}</p>
                <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted">
                  {r.language && <span><span className="text-[#d4d4d8]">{r.language}</span></span>}
                  {r.visibility && <span>{r.visibility}</span>}
                  {r.last_pushed_at && <span>Pushed {fmtDate(r.last_pushed_at, false)}</span>}
                  {r.default_branch && <span>branch <span className="font-mono">{r.default_branch}</span></span>}
                </div>
                {(r.domain_references || []).length > 0 && <div className="mt-2.5"><div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-muted">Domain references</div><TagList items={r.domain_references} max={4} /></div>}
                {meta.matched_by && <div className="mt-2 text-[10.5px] text-muted">Matched by: {Array.isArray(meta.matched_by) ? meta.matched_by.join(', ') : String(meta.matched_by)}</div>}
              </div>
            )
          })}
        </div>
      )}
      {(findings.length > 0 || secrets.length > 0) && (
        <div className="space-y-4">
          <SectionHeader title="Code leak findings" subtitle="Domain references and masked secret indicators from authorized public repository scanning. Secret values are never stored or displayed." />
          {findings.length > 0 && (
            <TableWrap>
              <thead><tr><th>Type</th><th>Repository & file</th><th>Title</th><th>Confidence</th><th>Verification</th><th>Observed</th></tr></thead>
              <tbody>
                {findings.map((f: any) => (
                  <tr key={f.id}>
                    <td><Chip tone="orange">{f.finding_type}</Chip></td>
                    <td className="max-w-[300px]"><div className="font-mono text-[11.5px] text-white">{f.repository_full_name}</div><div className="font-mono text-[10.5px] text-muted break-all">{f.file_path || '—'}</div>{f.html_url && <ExtLink href={f.html_url}>Open source file</ExtLink>}</td>
                    <td className="max-w-[280px] text-[12px]">{f.title}{f.summary && <div className="mt-0.5 text-[11px] text-muted line-clamp-2">{f.summary}</div>}</td>
                    <td>{pct(f.confidence)}</td>
                    <td><Chip>{f.verification_state}</Chip></td>
                    <td className="text-[11px] text-muted">{fmtDate(f.observed_at)}</td>
                  </tr>
                ))}
              </tbody>
            </TableWrap>
          )}
          {secrets.length > 0 && (
            <div className="space-y-2">
              <div className="text-[12.5px] font-semibold text-white">Masked secret indicators</div>
              {secrets.map((s: any) => (
                <div key={s.id} className="card flex flex-wrap items-start gap-3 p-3.5">
                  <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-brand-red/25 bg-brand-red/8 text-brand-red"><FileWarning size={15} /></div>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2"><span className="text-[12.5px] font-semibold text-white">{s.secret_type}</span><span className="font-mono text-[11.5px] text-[#ffb27a]">{s.masked_value}</span><Chip>{s.detection_source}</Chip><Chip>confidence {pct(s.confidence)}</Chip></div>
                    <div className="mt-1 font-mono text-[11px] text-muted break-all">{s.file_path || '—'}{s.commit_sha ? ` @ ${s.commit_sha.slice(0, 10)}` : ''}</div>
                    {s.remediation && <div className="mt-1.5 text-[11.5px] leading-relaxed text-muted"><span className="font-semibold text-[#d4d4d8]">Remediation:</span> {s.remediation}</div>}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

// ---------------------------------------------------------------- Vulnerabilities
export function VulnerabilitiesTab({ data }: { data: any }) {
  const s = data.summary || {}
  const [filter, setFilter] = useState<'all' | 'kev' | 'critical' | 'high'>('all')
  const all = data.vulnerabilities || []
  const list = useMemo(() => {
    if (filter === 'kev') return all.filter((v: any) => v.kev)
    if (filter === 'critical') return all.filter((v: any) => v.severity === 'critical')
    if (filter === 'high') return all.filter((v: any) => v.severity === 'critical' || v.severity === 'high')
    return all
  }, [all, filter])
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatCard label="Version-matched CVEs" value={num(s.total || 0)} icon={<ShieldAlert size={15} />} hint={`${num(s.unique_cves || 0)} unique CVE IDs`} />
        <StatCard label="In CISA KEV" value={num(s.kev || 0)} icon={<AlertTriangle size={15} />} accent={(s.kev || 0) > 0} hint="Known exploited" />
        <StatCard label="Max CVSS" value={s.max_cvss ? Number(s.max_cvss).toFixed(1) : '—'} icon={<Radar size={15} />} />
        <div className="card p-4"><div className="text-[11px] font-semibold uppercase tracking-wider text-muted">Severity mix</div><div className="mt-2 flex flex-wrap gap-1.5">{['critical', 'high', 'medium', 'low', 'unknown'].map((k) => <span key={k} className={`chip ${severityColor(k)}`}>{k} {num(s.severity?.[k] || 0)}</span>)}</div></div>
      </div>
      <Note tone="warn">{data.note || 'Version-aware CPE matches are corroborated product/version matches, not exploit tests.'}</Note>
      <SectionHeader title="Vulnerability correlation" subtitle="Every row links an observed technology and version to an NVD CPE match, CVSS, CISA KEV status, CWE and evidence." actions={
        <div className="flex flex-wrap gap-1.5">
          {([['all', 'All'], ['kev', 'KEV only'], ['high', 'High + critical'], ['critical', 'Critical']] as const).map(([k, l]) => <button key={k} className={`chip ${filter === k ? 'border-brand-orange/50 bg-brand-orange/10 text-brand-orange' : 'border-ink-line bg-ink-900 text-muted hover:text-white'}`} onClick={() => setFilter(k)}>{l}</button>)}
        </div>
      } />
      {all.length === 0 ? <Empty title="No version-correlated CVE matches" description="This means no observation met all requirements: reachable web service, detected product version and verified CPE mapping, and an NVD match. It does not prove the assets are free of vulnerabilities." /> : list.length === 0 ? <Empty title="No vulnerabilities in this filter" /> : (
        <TableWrap>
          <thead><tr><th>CVE</th><th>Product / version</th><th>Host</th><th>CVSS</th><th>Severity</th><th>KEV</th><th>Exploit metadata</th><th>Confidence</th><th>Validation</th><th>Risk</th><th>Source</th></tr></thead>
          <tbody>
            {list.map((v: any) => (
              <tr key={v.id}>
                <td><a className="font-mono text-[11.5px] text-[#ffb27a] hover:underline" href={`https://nvd.nist.gov/vuln/detail/${v.cve_id}`} target="_blank" rel="noopener noreferrer">{v.cve_id}</a><div className="mt-0.5 max-w-[240px] text-[11px] text-muted line-clamp-2">{v.title}</div></td>
                <td className="text-[12px]"><span className="font-medium text-white">{v.product}</span><div className="font-mono text-[11px] text-muted">{v.version}</div><div className="font-mono text-[10px] text-muted">{v.cpe}</div></td>
                <td className="font-mono text-[11.5px] text-muted">{v.hostname}</td>
                <td className="font-mono text-[12.5px] font-semibold">{v.cvss_score ?? '—'}</td>
                <td><span className={`chip ${severityColor(v.severity)}`}>{v.severity}</span></td>
                <td>{v.kev ? <Chip tone="red">KEV{v.kev_ransomware ? ' · ransom' : ''}</Chip> : <span className="text-muted">No</span>}</td>
                <td className="text-[11px] text-muted">{v.exploit_available ? 'Exploit referenced' : 'No known exploit reference'}{v.kev_due_date && <div>Due {v.kev_due_date}</div>}</td>
                <td>{pct(v.confidence)}</td>
                <td><Chip tone="orange">{v.validation_state}</Chip></td>
                <td className="font-mono text-[12px] text-white">{v.risk_score ?? '—'}</td>
                <td className="text-[10.5px] text-muted">{v.source}</td>
              </tr>
            ))}
          </tbody>
        </TableWrap>
      )}
      <div className="flex items-start gap-2 text-[11px] leading-relaxed text-muted"><ShieldCheck size={13} className="mt-0.5 shrink-0" /> Validation state reflects CPE/version correlation only. Vendor backports and configuration differences can change real exposure — confirm with the asset owner before remediation or reporting.</div>
    </div>
  )
}

// ---------------------------------------------------------------- URLs
export function UrlsTab({ data }: { data: any }) {
  const urls = data.urls || []
  const kinds = Object.keys(data.counts || {})
  return (
    <div className="space-y-4">
      <SectionHeader title="URLs, sitemap & public endpoints" subtitle="Public URLs from robots.txt, sitemap.xml, homepage links and JavaScript references. The crawler stays within authorized hosts and blocks internal addresses, metadata services and unsafe redirects." />
      <div className="flex flex-wrap gap-1.5">{kinds.length === 0 ? <Chip>no URLs</Chip> : kinds.map((k) => <Chip key={k} tone="muted">{k} ({data.counts[k]})</Chip>)}</div>
      {urls.length === 0 ? <Empty title="No URLs or sitemap entries stored" description="Controlled crawling runs in active scope. The crawler respects scope boundaries and skips restricted paths." /> : (
        <TableWrap>
          <thead><tr><th>URL</th><th>Kind</th><th>Status</th><th>Hostname</th><th>Source</th><th>First seen</th><th>Last observed</th></tr></thead>
          <tbody>
            {urls.map((u: any) => (
              <tr key={u.id}>
                <td className="max-w-[460px] break-all font-mono text-[11.5px] text-[#e4e4e7]">{u.url}</td>
                <td><Chip tone={u.kind === 'robots' || u.kind === 'sitemap' ? 'blue' : 'muted'}>{u.kind}</Chip></td>
                <td className="font-mono text-[11.5px]">{u.status_code ?? '—'}</td>
                <td className="font-mono text-[11px] text-muted">{u.hostname}</td>
                <td className="text-[11px] text-muted">{u.source}</td>
                <td className="text-[11px] text-muted">{fmtDate(u.first_seen, false)}</td>
                <td className="text-[11px] text-muted">{fmtDate(u.observed_at)}</td>
              </tr>
            ))}
          </tbody>
        </TableWrap>
      )}
    </div>
  )
}

// ---------------------------------------------------------------- Stakeholders
export function StakeholdersTab({ data }: { data: any }) {
  const items = data.stakeholders || []
  const links = data.official_links || []
  return (
    <div className="space-y-5">
      <SectionHeader title="Company stakeholders & public references" subtitle="Only lawfully accessible public organizational information (for example Wikidata leadership statements and links published on the official website). No sensitive personal characteristics are inferred." />
      {links.length > 0 && (
        <div>
          <div className="mb-2 text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">Official links found on the primary website</div>
          <div className="flex flex-wrap gap-2">
            {links.map((l: any, i: number) => (
              <a key={i} href={l.url || l.href} target="_blank" rel="noopener noreferrer" className="card-soft inline-flex max-w-full items-center gap-2 px-3 py-2 text-[12px] text-[#d4d4d8] hover:border-brand-orange/40">
                <Link2 size={13} className="shrink-0 text-brand-orange" /><span className="truncate">{l.label || l.text || l.url || l.href}</span><ExternalLink size={11} className="shrink-0 text-muted" />
              </a>
            ))}
          </div>
        </div>
      )}
      {items.length === 0 ? <Empty title="No stakeholder references stored" icon={<UserRound size={20} />} description="The stakeholder collector links public leadership references from Wikidata and official-website team/leadership pages. If none were found the list stays empty — DWI does not guess people." /> : (
        <TableWrap>
          <thead><tr><th>Name</th><th>Role / title</th><th>Organization</th><th>Source</th><th>Reference</th><th>Confidence</th><th>Verification</th></tr></thead>
          <tbody>
            {items.map((s: any) => (
              <tr key={s.id}>
                <td className="font-semibold text-white">{s.name}</td>
                <td>{s.title || '—'}</td>
                <td>{s.role || '—'}</td>
                <td className="text-[11.5px] text-muted">{s.source}</td>
                <td className="max-w-[260px]">{s.source_url ? <ExtLink href={s.source_url}>{truncate(s.source_url, 45)}</ExtLink> : '—'}</td>
                <td>{pct(s.confidence)}</td>
                <td><Chip>{s.verification_state}</Chip></td>
              </tr>
            ))}
          </tbody>
        </TableWrap>
      )}
      <Note>Stakeholder references support brand-protection and impersonation review. They are not an employee directory and should not be used for social engineering or profiling.</Note>
    </div>
  )
}

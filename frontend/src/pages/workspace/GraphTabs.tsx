import { useMemo, useState } from 'react'
import { geoNaturalEarth1, geoPath } from 'd3-geo'
import { feature } from 'topojson-client'
import worldData from 'world-atlas/countries-110m.json'
import {
  Boxes, ChevronDown, ChevronRight, Globe, Globe2, Info, Layers, Link2,
  MapPin, Network, Search, Server, ShieldAlert,
} from 'lucide-react'
import { Chip, EmptyState, Note, SectionHeader } from '../../components/ui'
import { fmtDate, num, truncate } from '../../lib/format'

// ------------------------------------------------------------------ Asset map
const TYPE_INFO: Record<string, { label: string; one: string; what: string; color: string }> = {
  domain: { label: 'Company domains', one: 'Main website address', what: 'This is the main address of the company website.', color: '#FF6A00' },
  subdomain: { label: 'Subdomains', one: 'Extra website address', what: 'A subdomain is a part of the company website with its own address.', color: '#ffb27a' },
  hostname: { label: 'Host names', one: 'Name of a computer', what: 'A host name is a name for a computer or service on the internet.', color: '#ffb27a' },
  ip: { label: 'IP addresses', one: 'Server address', what: 'An IP address is a number that shows where a server lives on the internet.', color: '#7cc7ff' },
  asn: { label: 'Networks (ASN)', one: 'Network owner', what: 'An ASN is a group of internet addresses that one network controls.', color: '#a78bfa' },
  organization: { label: 'Organizations', one: 'Network company', what: 'This is the company that owns or runs a network.', color: '#a78bfa' },
  dns: { label: 'DNS records', one: 'Address book entry', what: 'DNS records tell the internet where mail and web traffic should go.', color: '#38bdf8' },
  certificate: { label: 'Security certificates', one: 'Website ID card', what: 'A certificate proves a website is genuine. It helps keep the connection secure.', color: '#34d399' },
  web_service: { label: 'Web apps and pages', one: 'Live website service', what: 'This is a website or web app that answers when someone opens it.', color: '#2dd4bf' },
  technology: { label: 'Software and tools', one: 'How the site is built', what: 'This is software used to build or run a website, such as WordPress or nginx.', color: '#e879f9' },
  cve: { label: 'Known weaknesses (CVE)', one: 'Software weakness', what: 'A CVE is a known weakness in software. It does not prove the site is broken.', color: '#E31B23' },
  repository: { label: 'Public code', one: 'Code folder', what: 'This is a public code folder from or linked to the company.', color: '#facc15' },
  brand_candidate: { label: 'Possible brand copies', one: 'Similar domain name', what: 'This domain name looks like the company brand. A person must check it.', color: '#fb7185' },
  open_port: { label: 'Open ports', one: 'Network door', what: 'An open port is a network door that accepts connections on a server.', color: '#94a3b8' },
  url: { label: 'Web addresses', one: 'Page or file link', what: 'This is a page or file address found on the website.', color: '#94a3b8' },
}

const TYPE_ORDER = Object.keys(TYPE_INFO)

const LAYERS: { title: string; desc: string; types: string[]; icon: any }[] = [
  { title: '1. Start with the company websites', desc: 'The main addresses that belong to the company.', types: ['domain', 'dns'], icon: Globe },
  { title: '2. Parts of the websites', desc: 'Subdomains are extra addresses under the main website.', types: ['subdomain', 'hostname'], icon: Network },
  { title: '3. Servers and security', desc: 'The computers, networks and ID cards that run the websites.', types: ['ip', 'asn', 'organization', 'certificate', 'web_service', 'open_port'], icon: Server },
  { title: '4. Software and other findings', desc: 'The tools used to build the sites, known weaknesses, public code and lookalike names.', types: ['technology', 'cve', 'repository', 'brand_candidate', 'url'], icon: Boxes },
]

const REL_VERB: Record<string, string> = {
  resolves_to: 'points to',
  has_subdomain: 'has subdomain',
  certificate_covers: 'covers',
  announced_by: 'is announced by',
  serves: 'serves',
  runs_technology: 'runs',
  matched_cve: 'has known weakness',
  exposes_url: 'shows page',
  uses_nameserver: 'uses name server',
  uses_mail_server: 'uses mail server',
  lookalike_of: 'looks like',
}

function typeInfo(type: string) {
  return TYPE_INFO[type] || { label: type.replace(/_/g, ' '), one: 'Asset', what: 'A stored asset in this workspace.', color: '#a1a1aa' }
}

function verbFor(rel: string) {
  return REL_VERB[rel] || rel.replace(/_/g, ' ')
}

export function AssetGraphTab({ data }: { data: any }) {
  const nodes: any[] = data.nodes || []
  const edges: any[] = data.edges || []
  const [typeFilter, setTypeFilter] = useState<string | null>(null)
  const [q, setQ] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [showAll, setShowAll] = useState(false)

  const degree = useMemo(() => {
    const d: Record<string, number> = {}
    edges.forEach((e) => { d[e.source] = (d[e.source] || 0) + 1; d[e.target] = (d[e.target] || 0) + 1 })
    return d
  }, [edges])

  const nodeById = useMemo(() => {
    const m: Record<string, any> = {}
    nodes.forEach((n) => { m[n.id] = n })
    return m
  }, [nodes])

  const byType = useMemo(() => {
    const m: Record<string, any[]> = {}
    nodes.forEach((n) => { (m[n.type] ||= []).push(n) })
    Object.values(m).forEach((list) => list.sort((a, b) => String(a.label).localeCompare(String(b.label))))
    return m
  }, [nodes])

  const orderedTypeKeys = useMemo(() => {
    const present = Object.keys(byType)
    return [...TYPE_ORDER.filter((t) => present.includes(t)), ...present.filter((t) => !TYPE_ORDER.includes(t))]
  }, [byType])

  const lastLayerTypes = useMemo(() => {
    const known = new Set(LAYERS.flatMap((l) => l.types))
    return [...LAYERS[LAYERS.length - 1].types, ...orderedTypeKeys.filter((t) => !known.has(t))]
  }, [orderedTypeKeys])

  const selected = selectedId ? nodeById[selectedId] : null
  const selectedLinks = useMemo(() => {
    if (!selectedId) return []
    return edges.filter((e) => e.source === selectedId || e.target === selectedId)
  }, [edges, selectedId])

  const filtered = useMemo(() => {
    const term = q.trim().toLowerCase()
    return nodes.filter((n) => {
      if (typeFilter && n.type !== typeFilter) return false
      return !term || String(n.label || '').toLowerCase().includes(term) || typeInfo(n.type).label.toLowerCase().includes(term)
    }).sort((a, b) => {
      const ta = TYPE_ORDER.indexOf(a.type)
      const tb = TYPE_ORDER.indexOf(b.type)
      return (ta === -1 ? 99 : ta) - (tb === -1 ? 99 : tb) || String(a.label).localeCompare(String(b.label))
    })
  }, [nodes, typeFilter, q])

  const pick = (id: string) => setSelectedId(id)
  const filterByType = (type: string) => {
    setTypeFilter((old) => (old === type ? null : type))
    setShowAll(false)
  }

  if (nodes.length === 0 || edges.length === 0) {
    return (
      <div className="space-y-4">
        <SectionHeader title="Asset map" subtitle="A simple map of what belongs to this company and how the parts connect." />
        <div className="card"><EmptyState icon={<Network size={20} />} title="No asset links yet" description="The asset map is built from stored links between domains, servers, certificates, software and findings. Run an investigation and let the correlation collector finish." /></div>
      </div>
    )
  }

  const mainDomain = nodes.find((n) => n.type === 'domain') || nodes[0]

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Asset map"
        subtitle="A simple map of what belongs to this company and how the parts connect. Click any box, type or name to see its links in plain words."
        actions={<div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted"><Chip>{num(nodes.length)} assets</Chip><Chip>{num(edges.length)} links</Chip></div>}
      />

      <Note tone="info">Read the map from top to bottom. Each box is one group of assets. Each link in this map comes from stored evidence. No links are invented.</Note>

      {/* Layered map */}
      <div className="space-y-2">
        {LAYERS.map((layer, idx) => {
          const types = idx === LAYERS.length - 1 ? lastLayerTypes : layer.types
          const present = types.filter((t) => (byType[t] || []).length > 0)
          const total = present.reduce((n, t) => n + (byType[t] || []).length, 0)
          const LayerIcon = layer.icon
          return (
            <div key={layer.title}>
              <div className="card p-4">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="flex items-start gap-3">
                    <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-ink-line bg-ink-900 text-brand-orange"><LayerIcon size={18} /></div>
                    <div>
                      <div className="font-display text-[14px] font-bold text-white">{layer.title}</div>
                      <div className="mt-0.5 text-[12px] text-muted">{layer.desc}</div>
                    </div>
                  </div>
                  <Chip>{num(total)} {total === 1 ? 'asset' : 'assets'}</Chip>
                </div>
                {present.length === 0 ? (
                  <div className="mt-3 rounded-lg border border-dashed border-ink-line px-3 py-3 text-[12px] text-muted">Nothing stored in this step yet.</div>
                ) : (
                  <div className="mt-3 grid gap-2.5 sm:grid-cols-2 xl:grid-cols-3">
                    {present.map((type) => {
                      const info = typeInfo(type)
                      const list = byType[type] || []
                      const active = typeFilter === type
                      return (
                        <div key={type} className={`rounded-xl border p-3 transition ${active ? 'border-brand-orange/50 bg-brand-orange/5' : 'border-ink-line bg-ink-900/50'}`}>
                          <button type="button" onClick={() => filterByType(type)} className="flex w-full items-start justify-between gap-2 text-left" title="Show only this type in the list below">
                            <div className="flex items-start gap-2">
                              <span className="mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: info.color }} />
                              <div>
                                <div className="text-[12.5px] font-semibold text-white">{info.label}</div>
                                <div className="text-[10.5px] text-muted">{info.what}</div>
                              </div>
                            </div>
                            <span className="shrink-0 rounded-md border border-ink-line bg-ink-900 px-1.5 py-0.5 font-mono text-[11px] text-[#e4e4e7]">{num(list.length)}</span>
                          </button>
                          <div className="mt-2 flex flex-wrap gap-1">
                            {list.slice(0, 4).map((n: any) => (
                              <button
                                key={n.id}
                                type="button"
                                onClick={() => pick(n.id)}
                                className={`max-w-full truncate rounded-md border px-1.5 py-0.5 font-mono text-[10.5px] transition ${selectedId === n.id ? 'border-brand-orange/60 bg-brand-orange/15 text-brand-orange' : 'border-ink-line bg-ink-900 text-[#d4d4d8] hover:border-brand-orange/40 hover:text-white'}`}
                              >
                                {truncate(String(n.label), 30)}
                              </button>
                            ))}
                            {list.length > 4 && (
                              <button type="button" onClick={() => { filterByType(type); }} className="rounded-md px-1 text-[10.5px] text-muted hover:text-white">
                                +{list.length - 4} more
                              </button>
                            )}
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
              {idx < LAYERS.length - 1 && (
                <div className="flex justify-center py-1 text-muted" aria-hidden="true"><ChevronDown size={16} /></div>
              )}
            </div>
          )
        })}
      </div>

      {/* Asset list + detail */}
      <div className="grid gap-4 xl:grid-cols-5">
        <section className="card overflow-hidden xl:col-span-2">
          <div className="border-b border-ink-line px-4 py-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[13px] font-semibold text-white"><Search size={14} className="text-brand-orange" /> All assets</div>
              {typeFilter && <button type="button" onClick={() => setTypeFilter(null)} className="text-[11px] font-semibold text-brand-orange hover:underline">Clear type filter</button>}
            </div>
            <div className="relative mt-2">
              <Search size={13} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
              <input className="input py-2 pl-8 text-[12px]" placeholder="Search by name…" value={q} onChange={(e) => { setQ(e.target.value); setShowAll(false) }} />
            </div>
            {typeFilter && <div className="mt-2 text-[11px] text-muted">Showing only: <span className="text-[#d4d4d8]">{typeInfo(typeFilter).label}</span></div>}
          </div>
          {filtered.length === 0 ? (
            <div className="px-4 py-8 text-center text-[12px] text-muted">No assets match this search or type filter.</div>
          ) : (
            <div className="max-h-[560px] divide-y divide-ink-line/50 overflow-y-auto">
              {filtered.slice(0, showAll ? filtered.length : 60).map((n) => {
                const info = typeInfo(n.type)
                const active = selectedId === n.id
                return (
                  <button
                    key={n.id}
                    type="button"
                    onClick={() => pick(n.id)}
                    className={`flex w-full items-center gap-2.5 px-4 py-2.5 text-left transition ${active ? 'bg-brand-orange/10' : 'hover:bg-ink-850/70'}`}
                  >
                    <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: info.color }} />
                    <span className="min-w-0 flex-1">
                      <span className={`block truncate font-mono text-[11.5px] ${active ? 'text-brand-orange' : 'text-[#e4e4e7]'}`}>{String(n.label)}</span>
                      <span className="text-[10.5px] text-muted">{info.one}</span>
                    </span>
                    <span className="shrink-0 text-[10.5px] text-muted">{degree[n.id] || 0} link{(degree[n.id] || 0) === 1 ? '' : 's'}</span>
                  </button>
                )
              })}
              {filtered.length > 60 && !showAll && (
                <div className="p-3 text-center">
                  <button type="button" className="btn-ghost text-[11.5px]" onClick={() => setShowAll(true)}>Show all {num(filtered.length)} assets</button>
                </div>
              )}
            </div>
          )}
        </section>

        <section className="card p-4 xl:col-span-3">
          {!selected ? (
            <div className="flex h-full min-h-[300px] flex-col items-center justify-center text-center">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-ink-line bg-ink-900 text-brand-orange"><Link2 size={19} /></div>
              <div className="mt-3 font-display text-[15px] font-bold text-white">Pick an asset to see its links</div>
              <p className="mt-1 max-w-sm text-[12px] leading-relaxed text-muted">Click a name in the map or in the list. This panel will show what the asset is and how it connects to the rest of the company.</p>
              <button type="button" className="btn-primary mt-3 text-xs" onClick={() => pick(mainDomain.id)}><Globe size={13} /> Start with {truncate(String(mainDomain.label), 28)}</button>
            </div>
          ) : (
            <div>
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-muted">{typeInfo(selected.type).label}</div>
                  <div className="mt-0.5 break-all font-mono text-[13px] font-semibold text-white">{String(selected.label)}</div>
                </div>
                <span className="inline-flex items-center gap-1.5 rounded-md border border-ink-line bg-ink-900 px-2 py-1 text-[10.5px] text-[#d4d4d8]">
                  <span className="h-2.5 w-2.5 rounded-full" style={{ background: typeInfo(selected.type).color }} />
                  {typeInfo(selected.type).one}
                </span>
              </div>
              <p className="mt-2 rounded-lg border border-ink-line bg-ink-900/60 p-3 text-[12px] leading-relaxed text-[#d4d4d8]">{typeInfo(selected.type).what}</p>

              <div className="mt-4 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-[12.5px] font-semibold text-white"><Link2 size={14} className="text-brand-orange" /> What it connects to</div>
                <Chip>{num(selectedLinks.length)} link{selectedLinks.length === 1 ? '' : 's'}</Chip>
              </div>
              {selectedLinks.length === 0 ? (
                <div className="mt-2 rounded-lg border border-dashed border-ink-line px-3 py-4 text-[12px] text-muted">No links were stored for this asset.</div>
              ) : (
                <div className="mt-2 max-h-[430px] space-y-2 overflow-y-auto pr-1">
                  {selectedLinks.map((e) => {
                    const src = nodeById[e.source]
                    const tgt = nodeById[e.target]
                    const srcSelected = e.source === selected.id
                    const otherId = srcSelected ? e.target : e.source
                    return (
                      <button
                        key={e.id}
                        type="button"
                        onClick={() => pick(otherId)}
                        className="w-full rounded-xl border border-ink-line bg-ink-900/50 p-2.5 text-left transition hover:border-brand-orange/40 hover:bg-ink-850/70"
                        title="Open this asset"
                      >
                        <div className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
                          <span className={`rounded-md px-1.5 py-0.5 font-mono text-[10.5px] ${srcSelected ? 'bg-brand-orange/15 text-brand-orange' : 'bg-ink-800 text-[#d4d4d8]'}`}>{truncate(String(src?.label || e.source), 34)}</span>
                          <span className="inline-flex items-center gap-1 text-[10.5px] font-semibold uppercase tracking-wide text-muted"><ChevronRight size={12} /> {verbFor(e.relationship)} <ChevronRight size={12} /></span>
                          <span className={`rounded-md px-1.5 py-0.5 font-mono text-[10.5px] ${!srcSelected ? 'bg-brand-orange/15 text-brand-orange' : 'bg-ink-800 text-[#d4d4d8]'}`}>{truncate(String(tgt?.label || e.target), 34)}</span>
                        </div>
                        <div className="mt-1.5 text-[11px] leading-relaxed text-muted">
                          In simple words: <span className="text-[#d4d4d8]">{truncate(String(src?.label || e.source), 40)} {verbFor(e.relationship)} {truncate(String(tgt?.label || e.target), 40)}.</span>
                        </div>
                      </button>
                    )
                  })}
                </div>
              )}
              <div className="mt-3 flex items-start gap-2 text-[11px] leading-relaxed text-muted">
                <Info size={13} className="mt-0.5 shrink-0" />
                A link means the two assets were seen together in stored evidence. It does not prove that one company owns the other.
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  )
}

// ------------------------------------------------------------------ Threat map
export function ThreatMapTab({ data }: { data: any }) {
  const events: any[] = data.events || []
  const infra: any[] = data.infrastructure || []
  const [selected, setSelected] = useState<{ kind: 'infra' | 'event'; item: any } | null>(null)

  const W = 960, H = 470
  const { paths, project } = useMemo(() => {
    const topology = worldData as any
    const countries: any = feature(topology, topology.objects.countries)
    const projection = geoNaturalEarth1().fitExtent([[8, 8], [W - 8, H - 8]], countries)
    const pathGen = geoPath(projection)
    return { paths: countries.features.map((f: any) => ({ id: f.id, d: pathGen(f) || '' })), project: (lon: number, lat: number) => projection([lon, lat]) as [number, number] | null }
  }, [])

  const locatedEvents = events.filter((e) => e.latitude != null && e.longitude != null)
  const unlocated = events.filter((e) => e.latitude == null || e.longitude == null)

  const eventColor = (sev: string) => sev === 'critical' ? '#E31B23' : sev === 'high' ? '#FF6A00' : sev === 'medium' ? '#f5c451' : '#7cc7ff'

  return (
    <div className="space-y-4">
      <SectionHeader title="Threat map" subtitle="Stored company infrastructure locations and geolocatable intelligence events. No live or simulated threat activity is shown." />
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="card flex items-center gap-3 p-3.5"><div className="flex h-9 w-9 items-center justify-center rounded-lg border border-ink-line bg-ink-900 text-sky-300"><Globe2 size={16} /></div><div><div className="font-display text-[20px] font-bold leading-none">{num(infra.length)}</div><div className="mt-1 text-[10px] font-semibold uppercase tracking-wider text-muted">Located infrastructure</div></div></div>
        <div className="card flex items-center gap-3 p-3.5"><div className="flex h-9 w-9 items-center justify-center rounded-lg border border-ink-line bg-ink-900 text-brand-red"><ShieldAlert size={16} /></div><div><div className="font-display text-[20px] font-bold leading-none">{num(events.length)}</div><div className="mt-1 text-[10px] font-semibold uppercase tracking-wider text-muted">Stored events</div></div></div>
        <div className="card flex items-center gap-3 p-3.5"><div className="flex h-9 w-9 items-center justify-center rounded-lg border border-ink-line bg-ink-900 text-brand-orange"><MapPin size={16} /></div><div><div className="font-display text-[20px] font-bold leading-none">{num(locatedEvents.length)}</div><div className="mt-1 text-[10px] font-semibold uppercase tracking-wider text-muted">Geolocated events</div></div></div>
        <div className="card flex items-center gap-3 p-3.5"><div className="flex h-9 w-9 items-center justify-center rounded-lg border border-ink-line bg-ink-900 text-muted"><Info size={16} /></div><div><div className="font-display text-[20px] font-bold leading-none">{num(unlocated.length)}</div><div className="mt-1 text-[10px] font-semibold uppercase tracking-wider text-muted">Without location</div></div></div>
      </div>

      <div className="grid gap-4 xl:grid-cols-4">
        <div className="card relative overflow-hidden xl:col-span-3">
          <div className="overflow-x-auto">
            <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full min-w-[680px]" role="img" aria-label="World map with company infrastructure and stored threat events">
              <rect width={W} height={H} fill="#0b0b0c" />
              <g>
                {paths.map((p: any) => <path key={p.id} d={p.d} fill="#1a1a1d" stroke="#2b2b30" strokeWidth="0.5" />)}
              </g>
              {/* Infrastructure markers */}
              {infra.map((i, idx) => {
                if (i.longitude == null || i.latitude == null) return null
                const xy = project(Number(i.longitude), Number(i.latitude)); if (!xy) return null
                const isSel = selected?.kind === 'infra' && selected.item.ip === i.ip
                return (
                  <g key={`infra-${i.ip}-${idx}`} transform={`translate(${xy[0]},${xy[1]})`} className="cursor-pointer" onClick={() => setSelected({ kind: 'infra', item: i })}>
                    {isSel && <circle r="15" fill="#FF6A00" fillOpacity="0.16" />}
                    <circle r={isSel ? 6 : 4.5} fill="#FF6A00" stroke="#090909" strokeWidth="1.5" />
                  </g>
                )
              })}
              {/* Located events */}
              {locatedEvents.map((ev) => {
                const xy = project(Number(ev.longitude), Number(ev.latitude)); if (!xy) return null
                const isSel = selected?.kind === 'event' && selected.item.id === ev.id
                const color = eventColor(ev.severity)
                const offset = events.indexOf(ev) * 14
                const mx = Math.min(W - 8, Math.max(8, xy[0] + (offset % 3) * 7 - 7)); const my = Math.min(H - 8, Math.max(8, xy[1] + (offset % 2) * 7 - 3))
                return (
                  <g key={ev.id} transform={`translate(${mx},${my})`} className="cursor-pointer" onClick={() => setSelected({ kind: 'event', item: ev })}>
                    {isSel && <circle r="17" fill={color} fillOpacity="0.2" />}
                    <path d="M0 -8 L8 7 L-8 7 Z" fill={color} stroke="#090909" strokeWidth="1.5" />
                  </g>
                )
              })}
            </svg>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-ink-line/70 px-4 py-3 text-[11px] text-muted">
            <span className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-full bg-brand-orange" /> Company infrastructure observation (approximate)</span>
            <span className="inline-flex items-center gap-1.5"><span className="inline-block h-0 w-0 border-x-[4px] border-b-[7px] border-x-transparent border-b-brand-red" /> Stored threat event (colored by severity)</span>
            <span className="ml-auto">Natural Earth projection · approximate coordinates</span>
          </div>
          {(locatedEvents.length === 0 && infra.length === 0) && <div className="pointer-events-none absolute inset-0 flex items-center justify-center"><div className="rounded-xl border border-ink-line bg-ink-900/90 px-4 py-3 text-center text-[12px] text-muted">No geolocatable infrastructure or events yet. The map shows no fabricated activity.</div></div>}
        </div>

        <div className="card flex max-h-[560px] flex-col p-4">
          {selected ? (
            <div className="min-h-0 flex-1 overflow-y-auto">
              <div className="flex items-center gap-2">
                <div className={`flex h-8 w-8 items-center justify-center rounded-lg border ${selected.kind === 'infra' ? 'border-brand-orange/30 bg-brand-orange/10 text-brand-orange' : 'border-brand-red/30 bg-brand-red/10 text-brand-red'}`}>{selected.kind === 'infra' ? <MapPin size={15} /> : <ShieldAlert size={15} />}</div>
                <div><div className="font-display text-[14px] font-bold">{selected.kind === 'infra' ? 'Infrastructure location' : 'Threat event'}</div><div className="text-[10.5px] text-muted">Stored record, not live activity</div></div>
              </div>
              {selected.kind === 'infra' ? (
                <div className="mt-3 space-y-2 text-[12px]">
                  <div className="font-mono text-[13px] font-semibold text-white">{selected.item.ip}</div>
                  <div className="text-muted">{[selected.item.city, selected.item.country].filter(Boolean).join(', ') || 'Location approximate'}</div>
                  <div className="rounded-lg border border-ink-line bg-ink-900/60 p-3 text-[11.5px] leading-relaxed text-[#d4d4d8]">
                    <div>ASN: <span className="font-mono">{selected.item.asn || '—'}</span></div>
                    <div>Organization: {selected.item.org || '—'}</div>
                    {selected.item.shared_infrastructure && <div className="mt-1 text-[#ffbd7a]">Shared / cloud infrastructure — not company-exclusive.</div>}
                    <div className="mt-1 text-muted">Sources: {(selected.item.sources || []).join(', ') || '—'}</div>
                  </div>
                  <Note tone="info">IP geolocation is approximate hosting location. It is not an attacker location.</Note>
                </div>
              ) : (
                <div className="mt-3 space-y-2 text-[12px]">
                  <div className="flex flex-wrap items-center gap-1.5"><span className={`chip ${selected.item.severity === 'critical' || selected.item.severity === 'high' ? 'border-brand-red/30 bg-brand-red/8 text-[#ff8f95]' : 'border-amber-500/25 bg-amber-500/8 text-amber-200'}`}>{selected.item.severity}</span><Chip>{String(selected.item.event_type).replace(/_/g, ' ')}</Chip></div>
                  <div className="font-semibold leading-snug text-white">{selected.item.title}</div>
                  <p className="text-[12px] leading-relaxed text-muted">{selected.item.description}</p>
                  <div className="rounded-lg border border-ink-line bg-ink-900/60 p-3 text-[11.5px] text-muted">
                    <div>Source: <span className="text-[#d4d4d8]">{selected.item.source || '—'}</span></div>
                    <div>Occurred: {fmtDate(selected.item.occurred_at)}</div>
                    <div>Coordinates: {Number(selected.item.latitude).toFixed(2)}, {Number(selected.item.longitude).toFixed(2)}</div>
                    <div className="mt-1">{selected.item.latitude != null ? 'Event location is derived from stored metadata and is approximate.' : 'This event has no reliable location metadata; it is listed without a map marker.'}</div>
                  </div>
                </div>
              )}
              <button className="btn-subtle mt-3 px-1 text-[11px]" onClick={() => setSelected(null)}>Clear selection</button>
            </div>
          ) : (
            <div className="min-h-0 flex-1 overflow-y-auto">
              <div className="mb-2 text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">Stored events ({events.length})</div>
              {events.length === 0 ? <p className="text-[12px] leading-relaxed text-muted">No threat events are stored. Events appear from real findings such as corroborated brand impersonation, Dark Web ingestion and correlated exposures.</p> : (
                <div className="space-y-1.5">
                  {events.slice(0, 60).map((ev) => (
                    <button key={ev.id} onClick={() => setSelected({ kind: 'event', item: ev })} className="flex w-full items-start gap-2 rounded-lg border border-transparent px-2 py-2 text-left transition hover:border-ink-line hover:bg-ink-850">
                      <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full" style={{ background: eventColor(ev.severity) }} />
                      <div className="min-w-0"><div className="line-clamp-2 text-[12px] text-[#e4e4e7]">{ev.title}</div><div className="mt-0.5 text-[10.5px] text-muted">{ev.severity} · {fmtDate(ev.occurred_at, false)}{ev.latitude == null ? ' · no location' : ' · located'}</div></div>
                    </button>
                  ))}
                </div>
              )}
              {infra.length > 0 && (
                <>
                  <div className="mb-2 mt-4 text-[11px] font-semibold uppercase tracking-[0.12em] text-muted">Located infrastructure ({infra.length})</div>
                  <div className="space-y-1.5">
                    {infra.slice(0, 30).map((i, idx) => (
                      <button key={`${i.ip}-${idx}`} onClick={() => setSelected({ kind: 'infra', item: i })} className="flex w-full items-center gap-2 rounded-lg border border-transparent px-2 py-2 text-left transition hover:border-ink-line hover:bg-ink-850">
                        <span className="h-2 w-2 shrink-0 rounded-full bg-brand-orange" />
                        <div className="min-w-0"><div className="font-mono text-[11.5px] text-[#e4e4e7]">{i.ip}</div><div className="truncate text-[10.5px] text-muted">{[i.city, i.country, i.org].filter(Boolean).join(' · ') || '—'}</div></div>
                      </button>
                    ))}
                  </div>
                </>
              )}
            </div>
          )}
        </div>
      </div>
      <Note tone="info">{data.notice}</Note>
    </div>
  )
}

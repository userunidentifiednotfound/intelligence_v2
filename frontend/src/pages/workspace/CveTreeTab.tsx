import { useMemo, useState } from 'react'
import { Boxes, ChevronDown, ChevronRight, Cpu, FileSearch, Globe, Layers, ShieldAlert, ShieldCheck } from 'lucide-react'
import { Chip, EmptyState, Note, SectionHeader } from '../../components/ui'
import { evidenceText, pct, severityColor } from '../../lib/format'

interface Sel { host: any; tech: any; cve: any }

export function CveTreeTab({ data }: { data: any }) {
  const hosts: any[] = data.hosts || []
  const [openHosts, setOpenHosts] = useState<Record<string, boolean>>(() => ({ [hosts[0]?.hostname]: true }))
  const [openTech, setOpenTech] = useState<Record<string, boolean>>(() => {
    const h = hosts[0]
    const t = h?.technologies?.find((x: any) => x.cve_count > 0) || h?.technologies?.[0]
    return t ? { [t.id]: true } : {}
  })
  const [sel, setSel] = useState<Sel | null>(null)

  const totals = useMemo(() => {
    const techs = hosts.reduce((n, h) => n + (h.technologies?.length || 0), 0)
    const cves = hosts.reduce((n, h) => n + (h.cve_count || 0), 0)
    const hostKeys = new Set(hosts.map((h) => h.hostname))
    const seenCve = new Set<string>()
    hosts.forEach((h) => h.technologies?.forEach((t: any) => t.cves?.forEach((c: any) => seenCve.add(c.id))))
    return { hosts: hostKeys.size, techs, cves, uniqueCves: seenCve.size }
  }, [hosts])

  const toggleHost = (h: string) => setOpenHosts((p) => ({ ...p, [h]: !p[h] }))
  const toggleTech = (id: string) => setOpenTech((p) => ({ ...p, [id]: !p[id] }))

  if (hosts.length === 0) {
    return (
      <div className="space-y-4">
        <SectionHeader title="CVE Tree" subtitle="Follow the evidence chain from asset to detected technology, product and version, CPE match, CVE, CVSS/KEV, evidence and risk." />
        <div className="card"><EmptyState icon={<Layers size={20} />} title="No technology nodes yet" description="The CVE tree is built from detected technologies on observed hosts. Technology detection requires an active-scope investigation with reachable HTTP services." /></div>
        <Note tone="info">{data.note}</Note>
      </div>
    )
  }

  return (
    <div className="space-y-4">
      <SectionHeader title="CVE Tree" subtitle="Asset → Detected technology → Product/version → CPE match → CVE → CVSS/KEV → Evidence → Risk. Empty CVE lists mean no version-aware match was found, not that the asset is safe." />
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {[['Hosts', totals.hosts, Globe], ['Technologies', totals.techs, Cpu], ['CVE matches', totals.cves, ShieldAlert], ['Unique CVEs', totals.uniqueCves, ShieldCheck]].map(([label, value, Icon]: any) => (
          <div key={label} className="card flex items-center gap-3 p-3.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-ink-line bg-ink-900 text-brand-orange"><Icon size={16} /></div>
            <div><div className="font-display text-[20px] font-bold leading-none">{value}</div><div className="mt-1 text-[10px] font-semibold uppercase tracking-wider text-muted">{label}</div></div>
          </div>
        ))}
      </div>

      <div className="grid gap-4 xl:grid-cols-5">
        {/* Tree */}
        <div className="card overflow-hidden xl:col-span-3">
          <div className="flex items-center justify-between border-b border-ink-line px-4 py-3">
            <div className="flex items-center gap-2 text-[13px] font-semibold text-white"><Layers size={15} className="text-brand-orange" /> {data.root?.company} <span className="font-mono text-[11.5px] text-muted">({data.root?.label})</span></div>
            <span className="text-[11px] text-muted">Root risk {data.root?.risk ?? '—'}</span>
          </div>
          <div className="max-h-[640px] overflow-auto p-3">
            {/* Root */}
            <div className="mb-2 flex items-center gap-2 px-2 text-[12.5px] font-semibold text-white"><Globe size={15} className="text-brand-orange" /> Primary domain <span className="font-mono text-[11.5px] text-muted">{data.root?.label}</span></div>
            <div className="ml-3 space-y-2 border-l border-ink-line pl-3">
              {hosts.map((h) => (
                <div key={h.hostname}>
                  <button className="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left transition hover:bg-ink-800/60" onClick={() => toggleHost(h.hostname)}>
                    {openHosts[h.hostname] ? <ChevronDown size={14} className="text-muted" /> : <ChevronRight size={14} className="text-muted" />}
                    <Cpu size={14} className="text-sky-300" />
                    <span className="font-mono text-[12px] text-white">{h.hostname}</span>
                    <span className="ml-auto flex items-center gap-1.5">
                      <span className="chip border-ink-line bg-ink-900 text-muted">{h.technologies.length} tech</span>
                      <span className={`chip ${h.cve_count > 0 ? 'border-brand-red/30 bg-brand-red/8 text-[#ff8f95]' : 'border-ink-line bg-ink-900 text-muted'}`}>{h.cve_count} CVE</span>
                    </span>
                  </button>
                  {openHosts[h.hostname] && (
                    <div className="ml-5 mt-1 space-y-1 border-l border-ink-line pl-3">
                      {h.technologies.map((t: any) => (
                        <div key={t.id}>
                          <button className="flex w-full flex-wrap items-center gap-2 rounded-lg px-2 py-1.5 text-left transition hover:bg-ink-800/60" onClick={() => { toggleTech(t.id); if (t.cve_count === 0) setSel({ host: h, tech: t, cve: null }) }}>
                            {openTech[t.id] ? <ChevronDown size={13} className="text-muted" /> : <ChevronRight size={13} className="text-muted" />}
                            <Boxes size={13} className="text-brand-orange" />
                            <span className="text-[12px] font-medium text-white">{t.name}</span>
                            <span className="font-mono text-[11px] text-muted">{t.version || '(version not observed)'}</span>
                            {t.cpe && <span className="font-mono text-[10px] text-muted">{t.cpe}</span>}
                            <span className="ml-auto">
                              {t.cve_count > 0 ? <span className="chip border-brand-red/30 bg-brand-red/8 text-[#ff8f95]">{t.cve_count} CVE</span> : <span className="chip border-ink-line bg-ink-900 text-muted">no CPE match</span>}
                            </span>
                          </button>
                          {openTech[t.id] && (
                            <div className="ml-5 mt-1 space-y-1 border-l border-ink-line pl-3">
                              {t.cves.length === 0 ? (
                                <div className="px-2 py-1 text-[11.5px] text-muted">{!t.version ? 'Version not observed — CVE correlation skipped.' : !t.cpe ? 'No verified CPE mapping — CVE correlation skipped.' : 'No version-aware NVD matches.'}</div>
                              ) : t.cves.map((c: any) => (
                                <button key={c.id} onClick={() => setSel({ host: h, tech: t, cve: c })} className={`flex w-full flex-wrap items-center gap-2 rounded-lg border px-2.5 py-1.5 text-left transition ${sel?.cve?.id === c.id ? 'border-brand-orange/50 bg-brand-orange/8' : 'border-transparent hover:border-ink-line hover:bg-ink-800/50'}`}>
                                  <span className="font-mono text-[11.5px] text-[#ffb27a]">{c.cve_id}</span>
                                  <span className={`chip ${severityColor(c.severity)}`}>{c.severity} {c.cvss_score ?? ''}</span>
                                  {c.kev && <span className="chip border-brand-red/35 bg-brand-red/10 text-[#ff6b72]">KEV</span>}
                                  <span className="ml-auto font-mono text-[11px] text-muted">risk {c.risk_score ?? '—'}</span>
                                </button>
                              ))}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Detail */}
        <div className="card p-4 xl:col-span-2">
          {!sel ? (
            <div className="flex h-full min-h-[260px] flex-col items-center justify-center text-center">
              <FileSearch size={22} className="text-muted" />
              <div className="mt-3 text-[13px] font-semibold text-white">Select a CVE or technology node</div>
              <p className="mt-1 max-w-xs text-[12px] leading-relaxed text-muted">Inspect the complete evidence chain, CVSS, KEV status, CWE and validation state.</p>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-display text-[15px] font-bold text-white">{sel.cve ? sel.cve.cve_id : `${sel.tech.name} ${sel.tech.version || ''}`}</span>
                {sel.cve ? <span className={`chip ${severityColor(sel.cve.severity)}`}>{sel.cve.severity}</span> : <Chip>technology node</Chip>}
                {sel.cve?.kev && <Chip tone="red">CISA KEV{sel.cve.kev_ransomware ? ' · known ransomware use' : ''}</Chip>}
              </div>
              {sel.cve?.title && <p className="text-[12.5px] leading-relaxed text-[#d4d4d8]">{sel.cve.title}</p>}

              <div className="space-y-1.5 rounded-xl border border-ink-line bg-ink-900/60 p-3.5 text-[11.5px]">
                {[
                  ['1 · Asset', `${sel.host.hostname}`],
                  ['2 · Detected technology', `${sel.tech.name}${sel.tech.vendor ? ` (${sel.tech.vendor})` : ''} · ${sel.tech.category || 'uncategorized'}`],
                  ['3 · Product & version', `${sel.tech.name} ${sel.tech.version || '— not observed'}`],
                  ['4 · CPE match', sel.tech.cpe || 'no verified CPE'],
                  ['5 · CVE', sel.cve ? sel.cve.cve_id : 'no version-aware CVE match'],
                  ['6 · CVSS / KEV', sel.cve ? `${sel.cve.cvss_score ?? 'n/a'} (${sel.cve.severity})${sel.cve.cvss_vector ? ` · ${sel.cve.cvss_vector}` : ''}${sel.cve.kev ? ' · in CISA KEV' + (sel.cve.kev_due_date ? ` (due ${sel.cve.kev_due_date})` : '') : ' · not in KEV'}` : '—'],
                  ['7 · Evidence', evidenceText(sel.cve?.evidence) || evidenceText(sel.tech?.evidence) || '—'],
                  ['8 · Risk', sel.cve ? `${sel.cve.risk_score ?? '—'} (confidence ${pct(sel.cve.confidence)}, validation ${sel.cve.validation_state})` : `technology max risk ${sel.tech.max_risk ?? 0}`],
                ].map(([k, v]) => (
                  <div key={k} className="flex gap-3 border-b border-ink-line/50 pb-1.5 last:border-0 last:pb-0"><div className="w-36 shrink-0 text-[10px] font-semibold uppercase tracking-wider text-muted">{k}</div><div className="min-w-0 flex-1 break-words text-[#e4e4e7]">{v}</div></div>
                ))}
              </div>

              {sel.cve && (
                <>
                  <div className="grid grid-cols-2 gap-2 text-[11.5px]">
                    <div className="rounded-lg border border-ink-line bg-ink-900/50 p-2.5"><div className="text-[10px] uppercase tracking-wider text-muted">CWE</div><div className="mt-1 break-words">{(sel.cve.cwe || []).join(', ') || 'Not listed'}</div></div>
                    <div className="rounded-lg border border-ink-line bg-ink-900/50 p-2.5"><div className="text-[10px] uppercase tracking-wider text-muted">Exploit metadata</div><div className="mt-1">{sel.cve.exploit_available ? 'Exploit referenced in source metadata' : 'No known exploit reference'}</div></div>
                    <div className="rounded-lg border border-ink-line bg-ink-900/50 p-2.5"><div className="text-[10px] uppercase tracking-wider text-muted">Source</div><div className="mt-1">{sel.cve.source}</div></div>
                    <div className="rounded-lg border border-ink-line bg-ink-900/50 p-2.5"><div className="text-[10px] uppercase tracking-wider text-muted">Confidence</div><div className="mt-1">{pct(sel.cve.confidence)}</div></div>
                  </div>
                  <a href={`https://nvd.nist.gov/vuln/detail/${sel.cve.cve_id}`} target="_blank" rel="noopener noreferrer" className="btn-ghost w-full text-xs">Open NVD record</a>
                </>
              )}
              <Note tone="info">A CPE/version match is corroborated matching, not exploit testing. Confirm running builds and vendor backports before treating exposure as confirmed.</Note>
            </div>
          )}
        </div>
      </div>
      <Note tone="info">{data.note}</Note>
    </div>
  )
}

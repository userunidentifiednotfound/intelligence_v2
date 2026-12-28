import { ReactNode } from 'react'

function inline(text: string, keyBase: string): ReactNode[] {
  const nodes: ReactNode[] = []
  // Tokenize inline markdown: **bold**, `code`, [label](url), *italic*
  const regex = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\((?:https?:\/\/|\/)[^)]+\))/g
  let last = 0
  let m: RegExpExecArray | null
  let i = 0
  while ((m = regex.exec(text)) !== null) {
    if (m.index > last) nodes.push(text.slice(last, m.index))
    const tok = m[0]
    if (tok.startsWith('**')) nodes.push(<strong key={`${keyBase}-${i++}`}>{tok.slice(2, -2)}</strong>)
    else if (tok.startsWith('`')) nodes.push(<code key={`${keyBase}-${i++}`}>{tok.slice(1, -1)}</code>)
    else {
      const mm = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(tok)
      if (mm) nodes.push(<a key={`${keyBase}-${i++}`} href={mm[2]} target="_blank" rel="noopener noreferrer">{mm[1]}</a>)
    }
    last = m.index + tok.length
  }
  if (last < text.length) nodes.push(text.slice(last))
  return nodes
}

type ChartRow = { label: string; value: number; max: number | null; color: string }

const CHART_PALETTE = ['#7C5CE6', '#38BDF8', '#34D399', '#F5C451', '#FF6A00', '#FB7185', '#2DD4BF', '#C084FC', '#94A3B8', '#FACC15']

function parseChart(lines: string[]): { title: string; rows: ChartRow[] } {
  const title = lines.length && !lines[0].includes('|') ? lines[0].trim() : ''
  const raw = lines.slice(title ? 1 : 0)
  const rows = raw.map((line, idx) => {
    const parts = line.split('|').map((p) => p.trim())
    if (parts.length < 2) return null
    const value = Number(parts[1])
    if (!isFinite(value)) return null
    const max = parts[2] ? Number(parts[2]) : null
    let color = CHART_PALETTE[idx % CHART_PALETTE.length]
    if (parts[3] && /^#?[0-9a-fA-F]{6}$/.test(parts[3])) color = parts[3].startsWith('#') ? parts[3] : `#${parts[3]}`
    return { label: parts[0], value: Math.max(0, value), max: max && isFinite(max) && max > 0 ? max : null, color }
  }).filter(Boolean) as ChartRow[]
  return { title, rows }
}

function fmtNum(value: number): string {
  return Number.isInteger(value) ? String(value) : value.toFixed(2)
}

function ChartFrame({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="my-3 max-w-2xl rounded-xl border border-ink-line bg-ink-900/60 p-4">
      {title && <div className="mb-3 text-[12.5px] font-semibold text-white">{title}</div>}
      {children}
    </div>
  )
}

function BarsChart({ title, rows }: { title: string; rows: ChartRow[] }) {
  const fallback = Math.max(1, ...rows.map((r) => r.value))
  return (
    <ChartFrame title={title}>
      <div className="space-y-2">
        {rows.map((r, i) => {
          const pct = Math.max(0, Math.min(100, (r.value / (r.max || fallback)) * 100))
          return (
            <div key={i}>
              <div className="mb-1 flex items-center justify-between gap-3 text-[11.5px]">
                <span className="text-[#d4d4d8]">{r.label}</span>
                <span className="font-mono text-[11px] text-muted">{fmtNum(r.value)}{r.max && r.max !== 100 ? ` / ${r.max}` : ''}</span>
              </div>
              <div className="h-2.5 overflow-hidden rounded-full bg-ink-800">
                <div className="h-full rounded-full transition-all" style={{ width: `${pct}%`, background: r.color }} />
              </div>
            </div>
          )
        })}
      </div>
    </ChartFrame>
  )
}

function ColumnsChart({ title, rows }: { title: string; rows: ChartRow[] }) {
  const maxValue = Math.max(1, ...rows.map((r) => r.max || r.value))
  const barArea = 112
  return (
    <ChartFrame title={title}>
      <div className="overflow-x-auto pb-1">
        <div className="flex items-stretch gap-2" style={{ minWidth: Math.max(rows.length * 58, 260) }}>
          {rows.map((r, i) => {
            const pct = Math.max(0, Math.min(100, (r.value / maxValue) * 100))
            return (
              <div key={i} className="flex min-w-[52px] flex-1 flex-col items-center">
                <div className="flex w-full flex-col items-center justify-end" style={{ height: barArea + 18 }}>
                  <span className="mb-1 font-mono text-[10.5px] text-muted">{fmtNum(r.value)}</span>
                  <div className="w-full max-w-[46px] rounded-t-md" style={{ height: Math.max(3, (pct / 100) * barArea), background: r.color }} />
                </div>
                <div className="mt-1.5 w-full border-t border-ink-line pt-1.5 text-center text-[10px] leading-tight text-[#d4d4d8] break-words">{r.label}</div>
              </div>
            )
          })}
        </div>
      </div>
    </ChartFrame>
  )
}

function DonutChart({ title, rows }: { title: string; rows: ChartRow[] }) {
  const total = rows.reduce((s, r) => s + r.value, 0)
  const radius = 54
  const circumference = 2 * Math.PI * radius
  let offset = 0
  return (
    <ChartFrame title={title}>
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center">
        <div className="relative h-[150px] w-[150px] shrink-0 self-center">
          <svg viewBox="0 0 140 140" className="h-full w-full -rotate-90">
            <circle cx="70" cy="70" r={radius} fill="none" stroke="#1B1B1B" strokeWidth="18" />
            {total > 0 && rows.filter((r) => r.value > 0).map((r, i) => {
              const len = (r.value / total) * circumference
              const dashOffset = -offset
              offset += len
              return (
                <circle key={i} cx="70" cy="70" r={radius} fill="none" stroke={r.color} strokeWidth="18"
                  strokeDasharray={`${len} ${circumference - len}`} strokeDashoffset={dashOffset} />
              )
            })}
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center">
            <span className="font-display text-[24px] font-bold leading-none text-white">{fmtNum(total)}</span>
            <span className="mt-1 text-[9.5px] uppercase tracking-[0.14em] text-muted">total</span>
          </div>
        </div>
        <div className="min-w-0 flex-1 space-y-2">
          {rows.map((r, i) => (
            <div key={i} className="flex items-center gap-2 text-[11.5px]">
              <span className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{ background: r.color }} />
              <span className="min-w-0 flex-1 truncate text-[#d4d4d8]" title={r.label}>{r.label}</span>
              <span className="shrink-0 font-mono text-[10.5px] text-muted">{fmtNum(r.value)}{total > 0 ? ` (${Math.round((r.value / total) * 100)}%)` : ''}</span>
            </div>
          ))}
        </div>
      </div>
    </ChartFrame>
  )
}

function GaugeChart({ title, rows }: { title: string; rows: ChartRow[] }) {
  const row = rows[0]
  const max = row.max || 100
  const pct = Math.max(0, Math.min(1, row.value / max))
  const radius = 78
  const arcLength = Math.PI * radius
  const path = 'M 22 100 A 78 78 0 0 1 178 100'
  return (
    <ChartFrame title={title}>
      <div className="flex justify-center">
        <svg viewBox="0 0 200 138" className="h-auto w-full max-w-[360px]">
          <path d={path} fill="none" stroke="#1B1B1B" strokeWidth="16" strokeLinecap="round" />
          <path d={path} fill="none" stroke={row.color} strokeWidth="16" strokeLinecap="round"
            strokeDasharray={`${arcLength * pct} ${arcLength}`} />
          <text x="100" y="88" textAnchor="middle" fill="#ffffff" style={{ fontSize: 34, fontWeight: 800 }}>{fmtNum(row.value)}</text>
          <text x="100" y="111" textAnchor="middle" fill="#A1A1AA" style={{ fontSize: 11 }}>{row.label}</text>
          <text x="22" y="131" textAnchor="middle" fill="#71717A" style={{ fontSize: 10 }}>0</text>
          <text x="178" y="131" textAnchor="middle" fill="#71717A" style={{ fontSize: 10 }}>{fmtNum(max)}</text>
        </svg>
      </div>
    </ChartFrame>
  )
}

function RadarChart({ title, rows }: { title: string; rows: ChartRow[] }) {
  const n = rows.length
  const cx = 180
  const cy = 128
  const radius = 88
  const angle = (i: number) => -Math.PI / 2 + (2 * Math.PI * i) / n
  const point = (i: number, frac: number): [number, number] => [cx + radius * frac * Math.cos(angle(i)), cy + radius * frac * Math.sin(angle(i))]
  const fallbackMax = Math.max(1, ...rows.map((r) => r.value))
  const color = rows[0].color
  const dataPts = rows.map((r, i) => point(i, Math.max(0, Math.min(1, r.value / (r.max || fallbackMax)))))
  const points = dataPts.map((p) => p.join(',')).join(' ')
  return (
    <ChartFrame title={title}>
      <div className="flex flex-col items-center gap-2">
        <svg viewBox="0 0 360 256" className="h-auto w-full max-w-[420px]">
          {[0.25, 0.5, 0.75, 1].map((f) => (
            <polygon key={f} points={rows.map((_, i) => point(i, f).join(',')).join(' ')} fill="none"
              stroke={f === 1 ? '#3f3f46' : '#27272a'} strokeWidth={1} />
          ))}
          {rows.map((_, i) => {
            const [x, y] = point(i, 1)
            return <line key={i} x1={cx} y1={cy} x2={x} y2={y} stroke="#27272a" strokeWidth={1} />
          })}
          <polygon points={points} fill={color} fillOpacity={0.22} stroke={color} strokeWidth={2} strokeLinejoin="round" />
          {dataPts.map(([x, y], i) => <circle key={i} cx={x} cy={y} r={3} fill={color} />)}
        </svg>
        <div className="grid w-full grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-2">
          {rows.map((r, i) => (
            <div key={i} className="flex items-center justify-between gap-2 text-[11px]">
              <span className="min-w-0 truncate text-[#d4d4d8]" title={r.label}>{r.label}</span>
              <span className="shrink-0 font-mono text-[10.5px] text-muted">{fmtNum(r.value)}{r.max ? ` / ${fmtNum(r.max)}` : ''}</span>
            </div>
          ))}
        </div>
      </div>
    </ChartFrame>
  )
}

function StackedChart({ title, rows }: { title: string; rows: ChartRow[] }) {
  const total = rows.reduce((s, r) => s + r.value, 0)
  if (total <= 0) return null
  return (
    <ChartFrame title={title}>
      <div className="flex h-4 w-full overflow-hidden rounded-full bg-ink-800">
        {rows.filter((r) => r.value > 0).map((r, i) => (
          <div key={i} className="h-full first:rounded-l-full last:rounded-r-full" style={{ width: `${(r.value / total) * 100}%`, background: r.color }} title={`${r.label}: ${fmtNum(r.value)}`} />
        ))}
      </div>
      <div className="mt-3 grid grid-cols-1 gap-x-5 gap-y-2 sm:grid-cols-2">
        {rows.map((r, i) => (
          <div key={i} className="flex items-center gap-2 text-[11.5px]">
            <span className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{ background: r.color }} />
            <span className="min-w-0 flex-1 truncate text-[#d4d4d8]" title={r.label}>{r.label}</span>
            <span className="shrink-0 font-mono text-[10.5px] text-muted">{fmtNum(r.value)} ({Math.round((r.value / total) * 100)}%)</span>
          </div>
        ))}
      </div>
    </ChartFrame>
  )
}

function ChartBlock({ kind, lines }: { kind: string; lines: string[] }) {
  const { title, rows } = parseChart(lines)
  if (rows.length === 0) return null
  if (kind === 'columns') return <ColumnsChart title={title} rows={rows} />
  if (kind === 'donut') return <DonutChart title={title} rows={rows} />
  if (kind === 'gauge') return <GaugeChart title={title} rows={rows} />
  if (kind === 'radar') return rows.length >= 3 ? <RadarChart title={title} rows={rows} /> : <BarsChart title={title} rows={rows} />
  if (kind === 'stacked') return <StackedChart title={title} rows={rows} />
  return <BarsChart title={title} rows={rows} />
}

const CHART_LANGS = ['bars', 'columns', 'donut', 'gauge', 'radar', 'stacked']

export function MarkdownLite({ content }: { content: string }) {
  const lines = (content || '').replace(/\r\n/g, '\n').split('\n')
  const out: ReactNode[] = []
  let i = 0
  let k = 0
  while (i < lines.length) {
    const line = lines[i]
    if (!line.trim()) { i++; continue }
    if (line.startsWith('```')) {
      const lang = line.slice(3).trim().toLowerCase()
      const buf: string[] = []
      i++
      while (i < lines.length && !lines[i].startsWith('```')) { buf.push(lines[i]); i++ }
      i++
      if (CHART_LANGS.includes(lang)) {
        const block = <ChartBlock key={k++} kind={lang} lines={buf} />
        if (block) out.push(block)
      } else {
        out.push(<pre key={k++} className="my-3 overflow-x-auto rounded-lg border border-ink-line bg-ink-950 p-3 font-mono text-[11.5px] leading-relaxed text-[#d4d4d8]"><code>{buf.join('\n')}</code></pre>)
      }
      continue
    }
    const h = /^(#{1,3})\s+(.*)$/.exec(line)
    if (h) {
      const level = h[1].length
      const text = h[2].replace(/\*\*/g, '')
      if (level === 1) out.push(<h1 key={k++}>{text}</h1>)
      else if (level === 2) out.push(<h2 key={k++}>{text}</h2>)
      else out.push(<h3 key={k++}>{text}</h3>)
      i++
      continue
    }
    if (line.startsWith('>')) {
      const buf: string[] = []
      while (i < lines.length && lines[i].startsWith('>')) { buf.push(lines[i].replace(/^>\s?/, '')); i++ }
      out.push(<blockquote key={k++}>{inline(buf.join(' '), `q${k}`)}</blockquote>)
      continue
    }
    if (/^\s*[-*]\s+/.test(line)) {
      const items: string[] = []
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) { items.push(lines[i].replace(/^\s*[-*]\s+/, '')); i++ }
      out.push(<ul key={k++}>{items.map((it, idx) => <li key={idx}>{inline(it, `u${k}-${idx}`)}</li>)}</ul>)
      continue
    }
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = []
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) { items.push(lines[i].replace(/^\s*\d+\.\s+/, '')); i++ }
      out.push(<ol key={k++}>{items.map((it, idx) => <li key={idx}>{inline(it, `o${k}-${idx}`)}</li>)}</ol>)
      continue
    }
    if (line.trim().startsWith('|') && i + 1 < lines.length && /^\s*\|?[\s:|-]+\|/.test(lines[i + 1])) {
      const header = line.split('|').slice(1, -1).map((x) => x.trim())
      i += 2
      const rowsData: string[][] = []
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        rowsData.push(lines[i].split('|').slice(1, -1).map((x) => x.trim()))
        i++
      }
      out.push(
        <div key={k++} className="my-3 overflow-x-auto rounded-lg border border-ink-line">
          <table>
            <thead><tr>{header.map((h, idx) => <th key={idx}>{inline(h, `th${k}-${idx}`)}</th>)}</tr></thead>
            <tbody>{rowsData.map((r, ri) => <tr key={ri}>{r.map((c, ci) => <td key={ci}>{inline(c.replace(/\\\|/g, '|'), `td${k}-${ri}-${ci}`)}</td>)}</tr>)}</tbody>
          </table>
        </div>,
      )
      continue
    }
    // paragraph
    const buf: string[] = [line]
    i++
    while (i < lines.length && lines[i].trim() && !/^(#{1,3}\s|>|\s*[-*]\s|\s*\d+\.\s|```|\|)/.test(lines[i])) { buf.push(lines[i]); i++ }
    out.push(<p key={k++}>{inline(buf.join(' ').replace(/\\\|/g, '|'), `p${k}`)}</p>)
  }
  return <div className="prose-dwi">{out}</div>
}

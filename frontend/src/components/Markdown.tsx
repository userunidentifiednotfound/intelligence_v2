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

function BarsBlock({ lines }: { lines: string[] }) {
  const title = lines.length && !lines[0].includes('|') ? lines[0].trim() : ''
  const raw = lines.slice(title ? 1 : 0)
  const rows = raw.map((line) => {
    const parts = line.split('|').map((p) => p.trim())
    if (parts.length < 2) return null
    const value = Number(parts[1])
    if (!isFinite(value)) return null
    const max = parts[2] ? Number(parts[2]) : null
    const color = parts[3] && /^#?[0-9a-fA-F]{6}$/.test(parts[3]) ? (parts[3].startsWith('#') ? parts[3] : `#${parts[3]}`) : '#FF6A00'
    return { label: parts[0], value, max: max && isFinite(max) && max > 0 ? max : null, color }
  }).filter(Boolean) as { label: string; value: number; max: number | null; color: string }[]
  if (rows.length === 0) return null
  const fallback = Math.max(1, ...rows.map((r) => r.value))
  return (
    <div className="my-3 max-w-xl rounded-xl border border-ink-line bg-ink-900/60 p-4">
      {title && <div className="mb-3 text-[12.5px] font-semibold text-white">{title}</div>}
      <div className="space-y-2">
        {rows.map((r, i) => {
          const pct = Math.max(0, Math.min(100, (r.value / (r.max || fallback)) * 100))
          return (
            <div key={i}>
              <div className="mb-1 flex items-center justify-between gap-3 text-[11.5px]">
                <span className="text-[#d4d4d8]">{r.label}</span>
                <span className="font-mono text-[11px] text-muted">{Number.isInteger(r.value) ? r.value : r.value.toFixed(2)}{r.max && r.max !== 100 ? ` / ${r.max}` : ''}</span>
              </div>
              <div className="h-2.5 overflow-hidden rounded-full bg-ink-800">
                <div className="h-full rounded-full transition-all" style={{ width: `${pct}%`, background: r.color }} />
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}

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
      if (lang === 'bars') {
        const block = <BarsBlock key={k++} lines={buf} />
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

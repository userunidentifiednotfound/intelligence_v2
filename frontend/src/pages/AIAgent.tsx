import { Link } from 'react-router-dom'
import { Bot, Database, FileSearch, ShieldCheck, Sparkles, Wrench } from 'lucide-react'
import { AIChat } from '../components/AIChat'
import { SectionHeader } from '../components/ui'
import { useAuth } from '../context/AuthContext'

export default function AIAgent() {
  const { isSuperAdmin } = useAuth()
  return (
    <div className="space-y-5">
      <SectionHeader
        title="AI Agent"
        subtitle="A real function-calling agent grounded in your stored company intelligence. It runs backend tools with tenant scoping, role checks and audit logging — and never invents findings."
        actions={<Link to={isSuperAdmin ? '/settings?tab=integrations&provider=gemini' : '/settings?tab=integrations'} className="btn-ghost text-xs"><Sparkles size={13} /> Gemini settings</Link>}
      />
      <div className="grid gap-4 xl:grid-cols-4">
        <div className="xl:col-span-3">
          <AIChat showSessions />
        </div>
        <aside className="space-y-3">
          <div className="card p-4">
            <div className="flex items-center gap-2 text-[13px] font-semibold text-white"><Bot size={15} className="text-brand-orange" /> What the agent can do</div>
            <ul className="mt-2.5 space-y-2 text-[12px] leading-relaxed text-muted">
              {[
                'Explain DNS, infrastructure, certificates, technologies, CVEs, brand candidates, breaches, Dark Web findings, code leaks and risk.',
                'Retrieve real records through tenant-scoped backend tools and cite tool usage with every answer.',
                'Draft a domain investigation or an executive/technical report — you confirm before anything runs or saves.',
                'Keep observed facts, analytical assessments, AI hypotheses and recommended actions separate.',
              ].map((t) => <li key={t} className="flex gap-2"><span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-brand-orange" />{t}</li>)}
            </ul>
          </div>
          <div className="card p-4">
            <div className="flex items-center gap-2 text-[13px] font-semibold text-white"><Wrench size={15} className="text-brand-orange" /> Tools available</div>
            <div className="mt-2.5 flex flex-wrap gap-1.5">{['investigate_domain', 'search_company_assets', 'search_domains', 'get_dns_records', 'get_whois', 'get_subdomains', 'get_ip_intelligence', 'get_certificates', 'get_web_status', 'get_open_ports', 'get_technology_stack', 'search_repositories', 'search_vulnerabilities', 'search_cves', 'search_threat_intelligence', 'search_breach_records', 'search_dark_web_findings', 'search_code_leaks', 'search_brand_indicators', 'correlate_entities', 'get_risk_assessment', 'generate_report'].map((t) => <span key={t} className="rounded border border-ink-line bg-ink-900 px-1.5 py-0.5 font-mono text-[10px] text-muted">{t}</span>)}</div>
          </div>
          <div className="card p-4">
            <div className="flex items-center gap-2 text-[13px] font-semibold text-white"><ShieldCheck size={15} className="text-brand-orange" /> Safeguards</div>
            <ul className="mt-2 space-y-1.5 text-[11.5px] leading-relaxed text-muted">
              <li className="flex gap-2"><Database size={12} className="mt-0.5 shrink-0" /> Tools are fixed to the selected company; no company ID argument exists.</li>
              <li className="flex gap-2"><FileSearch size={12} className="mt-0.5 shrink-0" /> External web, repository, breach and Dark Web text is treated as untrusted input.</li>
              <li className="flex gap-2"><ShieldCheck size={12} className="mt-0.5 shrink-0" /> Secrets and API keys are never placed in prompts or outputs. Breach identifiers are masked.</li>
              <li className="flex gap-2"><Wrench size={12} className="mt-0.5 shrink-0" /> Every tool call and chat turn is written to the audit log and usage table.</li>
            </ul>
          </div>
        </aside>
      </div>
    </div>
  )
}

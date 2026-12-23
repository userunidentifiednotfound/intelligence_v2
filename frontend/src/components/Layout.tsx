import { ReactNode, useState } from 'react'
import { NavLink, useLocation, useNavigate } from 'react-router-dom'
import { Building2, ChevronDown, Crosshair, LayoutGrid, LogOut, Menu, Radar, Settings, Shield, Sparkles, X } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { useAIPanel } from '../context/AIPanelContext'
import { ROLE_LABEL } from '../lib/format'
import { AIPanel } from './AIPanel'

const NAV = [
  { to: '/', label: 'Investigate', icon: Crosshair, end: true },
  { to: '/companies', label: 'Companies', icon: Building2 },
  { to: '/intelligence', label: 'Intelligence', icon: Radar },
  { to: '/ai', label: 'AI Agent', icon: Sparkles },
  { to: '/settings', label: 'Settings', icon: Settings },
]

function BrandMark({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-2.5">
      <div className="relative flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-brand-red to-brand-deep shadow-[0_6px_18px_-6px_rgba(227,27,35,0.8)]">
        <Shield size={18} className="text-white" strokeWidth={2.2} />
        <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-brand-orange ring-2 ring-ink-950" />
      </div>
      {!compact && (
        <div className="leading-none">
          <div className="font-display text-[19px] font-extrabold tracking-tight text-white">DWI</div>
          <div className="mt-0.5 text-[8.5px] font-semibold uppercase tracking-[0.2em] text-muted">Dark Web Intelligence</div>
        </div>
      )}
    </div>
  )
}

export function Layout({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth()
  const { setOpen: setAIOpen, open: aiOpen } = useAIPanel()
  const [mobileNav, setMobileNav] = useState(false)
  const [menuOpen, setMenuOpen] = useState(false)
  const location = useLocation()
  const navigate = useNavigate()

  const doLogout = async () => {
    await logout()
    navigate('/login')
  }

  const sidebar = (
    <div className="flex h-full flex-col">
      <div className="flex items-center justify-between px-5 pb-5 pt-6">
        <NavLink to="/" onClick={() => setMobileNav(false)}><BrandMark /></NavLink>
        <button className="text-muted lg:hidden" onClick={() => setMobileNav(false)}><X size={18} /></button>
      </div>
      <div className="px-3">
        <div className="mb-2 px-2 text-[9.5px] font-semibold uppercase tracking-[0.18em] text-[#5f5f68]">Workspace</div>
        <nav className="space-y-1">
          {NAV.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              onClick={() => setMobileNav(false)}
              className={({ isActive }) => `group relative flex items-center gap-3 rounded-lg px-3 py-2.5 text-[13.5px] font-medium transition ${isActive ? 'bg-ink-800 text-white' : 'text-muted hover:bg-ink-850 hover:text-white'}`}
            >
              {({ isActive }) => (
                <>
                  {isActive && <span className="absolute left-0 top-1/2 h-5 w-[2.5px] -translate-y-1/2 rounded-r bg-brand-orange" />}
                  <item.icon size={16.5} className={isActive ? 'text-brand-orange' : 'text-[#71717a] group-hover:text-white'} />
                  {item.label}
                  {item.label === 'AI Agent' && <span className="ml-auto rounded border border-brand-orange/30 bg-brand-orange/10 px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider text-brand-orange">New</span>}
                </>
              )}
            </NavLink>
          ))}
        </nav>
      </div>
      <div className="mx-5 mt-6 rounded-xl border border-ink-line/70 bg-gradient-to-b from-ink-850 to-ink-900 p-3.5">
        <div className="flex items-center gap-2 text-[11px] font-semibold text-white"><LayoutGrid size={13} className="text-brand-orange" /> One workflow</div>
        <p className="mt-1.5 text-[11.5px] leading-relaxed text-muted">Enter a domain, investigate, correlate, understand and respond — from one company workspace.</p>
      </div>
      <div className="mt-auto border-t border-ink-line/70 p-3">
        {user && (
          <div className="flex items-center gap-2.5 rounded-lg px-2 py-2">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-ink-800 text-[12px] font-bold text-brand-orange ring-1 ring-ink-line">{(user.display_name || user.username).slice(0, 2).toUpperCase()}</div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-[12.5px] font-semibold text-white">{user.display_name}</div>
              <div className="truncate text-[10.5px] text-muted">{ROLE_LABEL[user.role] || user.role} · {user.tenant.name}</div>
            </div>
            <button onClick={doLogout} className="rounded-md p-1.5 text-muted hover:bg-ink-800 hover:text-white" title="Sign out"><LogOut size={15} /></button>
          </div>
        )}
      </div>
    </div>
  )

  return (
    <div className="min-h-screen">
      {/* Desktop sidebar */}
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-[216px] border-r border-ink-line/70 bg-ink-900/80 backdrop-blur-xl lg:block">{sidebar}</aside>

      {/* Mobile sidebar */}
      {mobileNav && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div className="absolute inset-0 bg-black/70 backdrop-blur-sm" onClick={() => setMobileNav(false)} />
          <aside className="absolute inset-y-0 left-0 w-[264px] border-r border-ink-line bg-ink-900 shadow-panel animate-fade-up">{sidebar}</aside>
        </div>
      )}

      <div className="lg:pl-[216px]">
        {/* Top bar */}
        <header className="sticky top-0 z-20 flex h-[58px] items-center gap-3 border-b border-ink-line/60 bg-ink-950/80 px-4 backdrop-blur-xl sm:px-6">
          <button className="rounded-lg p-2 text-muted hover:bg-ink-800 hover:text-white lg:hidden" onClick={() => setMobileNav(true)} aria-label="Open navigation"><Menu size={19} /></button>
          <div className="hidden min-w-0 items-center gap-2 text-[12px] text-muted md:flex">
            <span className="text-[#71717a]">DWI</span>
            <span className="text-[#3f3f46]">/</span>
            <span className="truncate text-[#d4d4d8]">{user?.tenant.name}</span>
          </div>
          <div className="ml-auto flex items-center gap-2">
            <button
              onClick={() => setAIOpen(!aiOpen)}
              className={`inline-flex items-center gap-2 rounded-lg border px-3 py-2 text-[12.5px] font-semibold transition ${aiOpen ? 'border-brand-orange/60 bg-brand-orange/10 text-brand-orange' : 'border-ink-line bg-ink-850 text-white hover:border-brand-orange/40'}`}
            >
              <Sparkles size={14} className="text-brand-orange" /> <span className="hidden sm:inline">AI Assistant</span>
            </button>
            <div className="relative">
              <button className="flex items-center gap-2 rounded-lg border border-ink-line bg-ink-850 py-1.5 pl-1.5 pr-2.5" onClick={() => setMenuOpen((v) => !v)}>
                <span className="flex h-7 w-7 items-center justify-center rounded-md bg-ink-800 text-[11px] font-bold text-brand-orange">{(user?.display_name || 'U').slice(0, 2).toUpperCase()}</span>
                <ChevronDown size={13} className="text-muted" />
              </button>
              {menuOpen && (
                <>
                  <div className="fixed inset-0 z-10" onClick={() => setMenuOpen(false)} />
                  <div className="absolute right-0 z-20 mt-2 w-64 rounded-xl border border-ink-line bg-ink-900 p-3 shadow-panel animate-fade-up">
                    <div className="text-[13px] font-semibold text-white">{user?.display_name}</div>
                    <div className="text-[11.5px] text-muted">@{user?.username} · {ROLE_LABEL[user?.role || ''] || user?.role}</div>
                    <div className="mt-1 text-[11px] text-muted">{user?.email}</div>
                    <div className="my-2.5 h-px bg-ink-line" />
                    <button className="flex w-full items-center gap-2 rounded-lg px-2 py-2 text-left text-[12.5px] text-[#d4d4d8] hover:bg-ink-800" onClick={() => { setMenuOpen(false); navigate('/settings') }}><Settings size={14} /> Account & settings</button>
                    <button className="flex w-full items-center gap-2 rounded-lg px-2 py-2 text-left text-[12.5px] text-[#ff8f95] hover:bg-ink-800" onClick={doLogout}><LogOut size={14} /> Sign out</button>
                  </div>
                </>
              )}
            </div>
          </div>
        </header>

        <main key={location.pathname} className="animate-fade-up px-4 py-5 sm:px-6 lg:px-8 lg:py-7 max-w-[1560px] mx-auto">{children}</main>
      </div>

      <AIPanel />
      {!aiOpen && (
        <button onClick={() => setAIOpen(true)} className="fixed bottom-5 right-5 z-20 flex h-12 w-12 items-center justify-center rounded-full bg-gradient-to-br from-brand-red to-brand-deep text-white shadow-glow transition hover:scale-105 xl:hidden" aria-label="Open AI assistant">
          <Sparkles size={19} />
        </button>
      )}
    </div>
  )
}

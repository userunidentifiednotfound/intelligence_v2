import { X, Sparkles } from 'lucide-react'
import { useAIPanel } from '../context/AIPanelContext'
import { AIChat } from './AIChat'

export function AIPanel() {
  const { open, setOpen } = useAIPanel()
  return (
    <>
      {open && <div className="fixed inset-0 z-30 bg-black/50 backdrop-blur-[2px] xl:hidden" onClick={() => setOpen(false)} />}
      <aside className={`fixed right-0 top-0 z-40 flex h-full w-full flex-col border-l border-ink-line bg-ink-900 shadow-panel transition-transform duration-300 sm:w-[410px] ${open ? 'translate-x-0' : 'translate-x-full'}`} aria-hidden={!open}>
        <div className="flex items-center justify-between border-b border-ink-line px-4 py-3.5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-brand-red to-brand-deep text-white"><Sparkles size={15} /></div>
            <div>
              <div className="font-display text-[14px] font-bold leading-tight">DWI AI Agent</div>
              <div className="text-[10.5px] text-muted">Grounded in stored intelligence</div>
            </div>
          </div>
          <button className="rounded-lg p-1.5 text-muted hover:bg-ink-800 hover:text-white" onClick={() => setOpen(false)} aria-label="Close AI panel"><X size={18} /></button>
        </div>
        <AIChat compact onClose={() => setOpen(false)} />
      </aside>
    </>
  )
}

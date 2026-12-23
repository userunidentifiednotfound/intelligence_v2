import { createContext, useCallback, useContext, useMemo, useState, ReactNode } from 'react'
import { CheckCircle2, AlertTriangle, Info, X } from 'lucide-react'

type ToastKind = 'success' | 'error' | 'info'
interface ToastItem { id: number; kind: ToastKind; message: string }

const Ctx = createContext<{ toast: (message: string, kind?: ToastKind) => void }>({ toast: () => {} })

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([])

  const toast = useCallback((message: string, kind: ToastKind = 'info') => {
    const id = Date.now() + Math.random()
    setItems((prev) => [...prev.slice(-3), { id, kind, message }])
    window.setTimeout(() => setItems((prev) => prev.filter((x) => x.id !== id)), kind === 'error' ? 7000 : 4200)
  }, [])

  const value = useMemo(() => ({ toast }), [toast])

  return (
    <Ctx.Provider value={value}>
      {children}
      <div className="fixed bottom-5 right-5 z-[120] flex flex-col gap-2 max-w-[calc(100vw-2.5rem)] sm:max-w-sm">
        {items.map((t) => (
          <div key={t.id} className={`animate-fade-up flex items-start gap-2.5 rounded-xl border px-3.5 py-3 text-[13px] shadow-panel backdrop-blur-md ${t.kind === 'error' ? 'border-brand-red/45 bg-[#2a0d0f]/95 text-[#ffd7d9]' : t.kind === 'success' ? 'border-emerald-500/35 bg-[#0d211b]/95 text-emerald-100' : 'border-ink-line bg-ink-800/95 text-white'}`}>
            {t.kind === 'success' ? <CheckCircle2 size={16} className="mt-0.5 shrink-0 text-emerald-400" /> : t.kind === 'error' ? <AlertTriangle size={16} className="mt-0.5 shrink-0 text-brand-red" /> : <Info size={16} className="mt-0.5 shrink-0 text-brand-orange" />}
            <span className="leading-snug break-words">{t.message}</span>
            <button onClick={() => setItems((prev) => prev.filter((x) => x.id !== t.id))} className="ml-auto text-muted hover:text-white shrink-0"><X size={14} /></button>
          </div>
        ))}
      </div>
    </Ctx.Provider>
  )
}

export function useToast() {
  return useContext(Ctx)
}

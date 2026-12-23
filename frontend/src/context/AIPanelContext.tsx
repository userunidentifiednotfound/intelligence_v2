import { createContext, useContext, useMemo, useState, ReactNode } from 'react'

interface AIPanelState {
  open: boolean
  setOpen: (v: boolean) => void
  toggle: () => void
}

const Ctx = createContext<AIPanelState>({ open: false, setOpen: () => {}, toggle: () => {} })

export function AIPanelProvider({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false)
  const value = useMemo(() => ({ open, setOpen, toggle: () => setOpen((v) => !v) }), [open])
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function useAIPanel() {
  return useContext(Ctx)
}

import { createContext, useCallback, useContext, useEffect, useMemo, useState, ReactNode } from 'react'
import { api } from '../lib/api'
import { useAuth } from './AuthContext'

export interface CompanyLite {
  id: string
  name: string
  primary_domain: string
  tenant_name?: string
  counts?: Record<string, number>
  latest_investigation?: any
  logo?: { id: string; filename: string; content_type: string; width?: number; height?: number; image_url: string } | null
}

interface CompanyState {
  companies: CompanyLite[]
  loading: boolean
  activeCompanyId: string | null
  activeCompany: CompanyLite | null
  setActiveCompanyId: (id: string | null) => void
  refresh: () => Promise<CompanyLite[]>
}

const Ctx = createContext<CompanyState>(null as any)

export function CompanyProvider({ children }: { children: ReactNode }) {
  const { user, loading: authLoading } = useAuth()
  const [companies, setCompanies] = useState<CompanyLite[]>([])
  const [loading, setLoading] = useState(true)
  const [activeCompanyId, setActiveId] = useState<string | null>(() => localStorage.getItem('dwi.activeCompanyId'))

  const setActiveCompanyId = useCallback((id: string | null) => {
    setActiveId(id)
    if (id) localStorage.setItem('dwi.activeCompanyId', id)
    else localStorage.removeItem('dwi.activeCompanyId')
  }, [])

  const refresh = useCallback(async () => {
    try {
      const res = await api<{ companies: CompanyLite[] }>('/api/companies')
      setCompanies(res.companies)
      setActiveId((prev) => {
        if (prev && res.companies.some((c) => c.id === prev)) return prev
        const next = res.companies[0]?.id || null
        if (next) localStorage.setItem('dwi.activeCompanyId', next)
        return next
      })
      return res.companies
    } catch {
      return []
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (authLoading) return
    if (user) { setLoading(true); refresh() }
    else { setCompanies([]); setLoading(false) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user?.id, authLoading])

  const activeCompany = useMemo(() => companies.find((c) => c.id === activeCompanyId) || null, [companies, activeCompanyId])

  const value = useMemo(() => ({ companies, loading, activeCompanyId, activeCompany, setActiveCompanyId, refresh }), [companies, loading, activeCompanyId, activeCompany, setActiveCompanyId, refresh])
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function useCompanies() {
  return useContext(Ctx)
}

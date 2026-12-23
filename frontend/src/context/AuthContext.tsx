import { createContext, useCallback, useContext, useEffect, useMemo, useState, ReactNode } from 'react'
import { api, post } from '../lib/api'

export interface User {
  id: string
  username: string
  display_name: string
  email: string | null
  roles: string[]
  role: string
  permissions: string[]
  tenant: { id: string; name: string; slug: string }
  tenant_id: string
  memberships: { tenant_id: string; name: string; slug: string; is_primary: boolean }[]
  cross_tenant: boolean
  must_change_password: boolean
  mfa_enabled: boolean
}

interface AuthState {
  user: User | null
  loading: boolean
  login: (username: string, password: string) => Promise<User>
  logout: () => Promise<void>
  refresh: () => Promise<User | null>
  can: (perm: string) => boolean
  isSuperAdmin: boolean
  isAdmin: boolean
}

const Ctx = createContext<AuthState>(null as any)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)

  const refresh = useCallback(async () => {
    try {
      const res = await api<{ user: User }>('/api/auth/me')
      setUser(res.user)
      return res.user
    } catch {
      setUser(null)
      return null
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    refresh()
    const onUnauth = () => setUser(null)
    const onPwd = () => refresh()
    window.addEventListener('dwi:unauthorized', onUnauth)
    window.addEventListener('dwi:password-change-required', onPwd)
    window.addEventListener('dwi:user-updated', onPwd)
    return () => {
      window.removeEventListener('dwi:unauthorized', onUnauth)
      window.removeEventListener('dwi:password-change-required', onPwd)
      window.removeEventListener('dwi:user-updated', onPwd)
    }
  }, [refresh])

  const login = useCallback(async (username: string, password: string) => {
    const res = await post<{ user: User }>('/api/auth/login', { username, password })
    setUser(res.user)
    return res.user
  }, [])

  const logout = useCallback(async () => {
    try { await post('/api/auth/logout') } catch { /* ignore */ }
    setUser(null)
  }, [])

  const can = useCallback((perm: string) => !!user && (user.permissions.includes('*') || user.permissions.includes(perm)), [user])
  const value = useMemo<AuthState>(() => ({
    user, loading, login, logout, refresh, can,
    isSuperAdmin: !!user?.roles.includes('SUPER_ADMIN'),
    isAdmin: !!user && (user.roles.includes('SUPER_ADMIN') || user.roles.includes('COMPANY_ADMIN')),
  }), [user, loading, login, logout, refresh, can])

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function useAuth() {
  return useContext(Ctx)
}

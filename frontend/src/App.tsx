import { Component, ReactNode } from 'react'
import { BrowserRouter, Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom'
import { ShieldCheck } from 'lucide-react'
import { AuthProvider, useAuth } from './context/AuthContext'
import { ToastProvider } from './context/ToastContext'
import { CompanyProvider } from './context/CompanyContext'
import { AIPanelProvider } from './context/AIPanelContext'
import { Layout } from './components/Layout'
import Login from './pages/Login'
import ResetPassword from './pages/ResetPassword'
import ChangePassword from './pages/ChangePassword'
import Investigate from './pages/Investigate'
import InvestigationProgress from './pages/InvestigationProgress'
import Companies from './pages/Companies'
import CompanyWorkspace from './pages/CompanyWorkspace'
import Intelligence from './pages/Intelligence'
import AIAgent from './pages/AIAgent'
import Settings from './pages/Settings'

class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state: { error: Error | null } = { error: null }
  static getDerivedStateFromError(error: Error) { return { error } }
  render() {
    if (this.state.error) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-ink-950 p-6">
          <div className="card max-w-lg p-6">
            <div className="font-display text-lg font-bold text-white">This view could not be rendered</div>
            <p className="mt-2 text-[12.5px] leading-relaxed text-muted">An unexpected display error occurred while rendering this data. No action was taken on the server. Reload to try again, and report the message below if it repeats.</p>
            <pre className="mt-3 max-h-40 overflow-auto rounded-lg border border-ink-line bg-ink-950 p-3 font-mono text-[11px] text-[#ff9a9e]">{this.state.error.message}</pre>
            <button className="btn-primary mt-4 text-xs" onClick={() => window.location.reload()}>Reload application</button>
          </div>
        </div>
      )
    }
    return this.props.children
  }
}

function Splash() {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center gap-4">
      <div className="flex h-12 w-12 animate-pulse-soft items-center justify-center rounded-2xl bg-gradient-to-br from-brand-red to-brand-deep shadow-glow"><ShieldCheck size={22} className="text-white" /></div>
      <div className="font-display text-[13px] font-semibold tracking-[0.2em] text-muted">DWI · DARK WEB INTELLIGENCE</div>
    </div>
  )
}

function PublicOnly({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth()
  if (loading) return <Splash />
  if (user) return <Navigate to={user.must_change_password ? '/change-password' : '/'} replace />
  return <>{children}</>
}

function RequireUser({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth()
  const loc = useLocation()
  if (loading) return <Splash />
  if (!user) return <Navigate to="/login" state={{ from: loc.pathname + loc.search }} replace />
  return <>{children}</>
}

function ProtectedShell() {
  const { user, loading } = useAuth()
  const loc = useLocation()
  if (loading) return <Splash />
  if (!user) return <Navigate to="/login" state={{ from: loc.pathname + loc.search }} replace />
  if (user.must_change_password) return <Navigate to="/change-password" replace />
  return (
    <Layout>
      <Outlet />
    </Layout>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <ToastProvider>
          <CompanyProvider>
            <AIPanelProvider>
              <ErrorBoundary>
              <Routes>
                <Route path="/login" element={<PublicOnly><Login /></PublicOnly>} />
                <Route path="/reset-password" element={<ResetPassword />} />
                <Route path="/change-password" element={<RequireUser><ChangePassword /></RequireUser>} />
                <Route element={<ProtectedShell />}>
                  <Route path="/" element={<Investigate />} />
                  <Route path="/companies" element={<Companies />} />
                  <Route path="/companies/:id" element={<CompanyWorkspace />} />
                  <Route path="/investigations/:id" element={<InvestigationProgress />} />
                  <Route path="/intelligence" element={<Intelligence />} />
                  <Route path="/ai" element={<AIAgent />} />
                  <Route path="/settings" element={<Settings />} />
                </Route>
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
              </ErrorBoundary>
            </AIPanelProvider>
          </CompanyProvider>
        </ToastProvider>
      </AuthProvider>
    </BrowserRouter>
  )
}

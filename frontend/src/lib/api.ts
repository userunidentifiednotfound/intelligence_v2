export class ApiError extends Error {
  status: number
  detail: any
  headers: Headers
  constructor(status: number, detail: any, headers: Headers) {
    super(typeof detail === 'string' ? detail : detail?.message || 'Request failed.')
    this.status = status
    this.detail = detail
    this.headers = headers
  }
}

export function errorText(e: unknown): string {
  if (e instanceof ApiError) {
    const d = e.detail
    if (typeof d === 'string') return d
    if (Array.isArray(d)) {
      return d.map((x: any) => `${(x.loc || []).slice(1).join('.') || 'field'}: ${x.msg || 'invalid'}`).join('; ')
    }
    if (d?.message) return d.errors?.length ? `${d.message} ${d.errors.join(' ')}` : d.message
    return 'Request failed.'
  }
  if (e instanceof Error) return e.message
  return 'Something went wrong.'
}

export async function api<T = any>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {})
  if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  const res = await fetch(path, { ...options, headers, credentials: 'include' })
  if (res.status === 204) return undefined as T
  const ctype = res.headers.get('content-type') || ''
  let data: any = null
  if (ctype.includes('application/json')) {
    data = await res.json().catch(() => null)
  } else {
    data = await res.text().catch(() => '')
  }
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/api/auth/')) {
      window.dispatchEvent(new CustomEvent('dwi:unauthorized'))
    }
    if (res.status === 403 && res.headers.get('X-Password-Change-Required') === '1') {
      window.dispatchEvent(new CustomEvent('dwi:password-change-required'))
    }
    throw new ApiError(res.status, data?.detail ?? data ?? 'Request failed.', res.headers)
  }
  return data as T
}

export function post<T = any>(path: string, body?: any) {
  return api<T>(path, { method: 'POST', body: body === undefined ? undefined : JSON.stringify(body) })
}
export function put<T = any>(path: string, body?: any) {
  return api<T>(path, { method: 'PUT', body: JSON.stringify(body ?? {}) })
}
export function patch<T = any>(path: string, body?: any) {
  return api<T>(path, { method: 'PATCH', body: JSON.stringify(body ?? {}) })
}
export function del<T = any>(path: string) {
  return api<T>(path, { method: 'DELETE' })
}

const API_BASE = (import.meta.env.VITE_API_BASE || '').replace(/\/$/, '')

function formatApiError(value: unknown): string {
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  if (Array.isArray(value)) return value.map(formatApiError).filter(Boolean).join('; ')
  if (value && typeof value === 'object') {
    const item = value as Record<string, unknown>
    const message = item.msg ?? item.message ?? item.detail ?? item.error
    const location = Array.isArray(item.loc) ? item.loc.filter(part => part !== 'body').join('.') : ''
    if (message !== undefined) {
      const text = formatApiError(message)
      return location ? `${location}: ${text}` : text
    }
    try { return JSON.stringify(value) } catch { return 'Unknown API error' }
  }
  return ''
}

export function getApiToken() {
  return localStorage.getItem('asm_api_token') || ''
}

export function setApiToken(token: string) {
  localStorage.setItem('asm_api_token', token)
}

export async function api<T = any>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {})
  headers.set('Accept', 'application/json')
  if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  const token = getApiToken()
  if (token) headers.set('X-ASM-Token', token)
  const endpoint = `${API_BASE}${path}`
  let response: Response
  try {
    response = await fetch(endpoint, { ...options, headers })
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'network request failed'
    throw new Error(`ASM API tidak dapat dijangkau melalui ${endpoint}. Periksa container web, API, dan reverse proxy. (${detail})`)
  }
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`
    try {
      const payload = await response.json()
      message = formatApiError(payload.detail ?? payload.message) || message
    } catch { /* response was not JSON */ }
    throw new Error(message)
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

export function apiBase() { return API_BASE }

/** POST/GET returning a binary body (downloads). Resolves filename from Content-Disposition. */
export async function apiBlob(path: string, options: RequestInit = {}): Promise<{ blob: Blob; filename: string; headers: Headers }> {
  const headers = new Headers(options.headers || {})
  if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  const token = getApiToken()
  if (token) headers.set('X-ASM-Token', token)
  const response = await fetch(`${API_BASE}${path}`, { ...options, headers })
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`
    try { const payload = await response.json(); message = formatApiError(payload.detail ?? payload.message) || message } catch { /* not JSON */ }
    throw new Error(message)
  }
  const disposition = response.headers.get('Content-Disposition') || ''
  const match = /filename="?([^";]+)"?/i.exec(disposition)
  return { blob: await response.blob(), filename: match?.[1] || 'download.bin', headers: response.headers }
}

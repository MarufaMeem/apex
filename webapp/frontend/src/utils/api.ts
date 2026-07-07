import type { ApiResponse } from '@/types'

const BASE = '/api/v1'

function getToken(): string {
  return localStorage.getItem('acso-token') ?? ''
}

async function request<T>(
  path: string,
  options: RequestInit = {}
): Promise<ApiResponse<T>> {
  const res = await fetch(`${BASE}${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${getToken()}`,
      ...options.headers,
    },
  })
  return res.json() as Promise<ApiResponse<T>>
}

export const api = {
  get:    <T>(path: string) => request<T>(path, { method: 'GET' }),
  post:   <T>(path: string, body: unknown) =>
    request<T>(path, { method: 'POST', body: JSON.stringify(body) }),
  put:    <T>(path: string, body: unknown) =>
    request<T>(path, { method: 'PUT', body: JSON.stringify(body) }),
  delete: <T>(path: string) => request<T>(path, { method: 'DELETE' }),

  auth: {
    login: (email: string, password: string) =>
      api.post<{ user: unknown; token: { access_token: string } }>('/auth/login', { email, password }),
    logout: () => api.post('/auth/logout', {}),
    me: () => api.get('/auth/me'),
  },
  verification: {
    list: () => api.get('/verification/'),
    stats: () => api.get<Record<string, number>>('/verification/stats'),
    create: (data: unknown) => api.post('/verification/', data),
    process: (id: string) => api.post(`/verification/${id}/process`, {}),
  },
  credentials: {
    list: () => api.get('/credentials/'),
    create: (data: unknown) => api.post('/credentials/', data),
    revoke: (id: string) => api.post(`/credentials/${id}/revoke`, {}),
  },
  trust: {
    list: () => api.get('/trust/'),
    summary: () => api.get('/trust/summary'),
    get: (agentId: string) => api.get(`/trust/${agentId}`),
    mutate: (agentId: string, data: unknown) => api.post(`/trust/${agentId}/mutate`, data),
  },
  privacy: {
    budgets: () => api.get('/privacy/budgets'),
    budget: (subjectId: string) => api.get(`/privacy/budgets/${subjectId}`),
    sanitize: (data: unknown) => api.post('/privacy/sanitize', data),
    exposure: (subjectId: string) => api.get(`/privacy/exposure/${subjectId}`),
    apexDecisions: () => api.get('/privacy/apex/decisions'),
  },
  policies: {
    list: () => api.get('/policies/'),
    get: (id: string) => api.get(`/policies/${id}`),
    create: (data: unknown) => api.post('/policies/', data),
    update: (id: string, data: unknown) => api.put(`/policies/${id}`, data),
    evaluate: (id: string, data: unknown) => api.post(`/policies/${id}/evaluate`, data),
    delete: (id: string) => api.delete(`/policies/${id}`),
  },
  audit: {
    list: (params?: { limit?: number }) =>
      api.get(`/audit/${params?.limit ? `?limit=${params.limit}` : ''}`),
    stats: () => api.get('/audit/stats'),
    integrity: () => api.get('/audit/integrity'),
  },
  zkp: {
    statements: (task: string) => api.get(`/zkp/statements/${task}`),
    prove: (data: unknown) => api.post('/zkp/prove', data),
    verify: (data: unknown) => api.post('/zkp/verify', data),
    recent: () => api.get('/zkp/recent'),
  },
  sd: {
    disclose: (data: unknown) => api.post('/sd/disclose', data),
    recent: () => api.get('/sd/recent'),
  },
  system: {
    health: () => fetch('/api/v1/system/health').then(r => r.json()),
    config: () => api.get('/system/config'),
    status: () => api.get('/system/status'),
    experiments: () => api.get('/system/experiments'),
    benchmarks: () => api.get('/system/benchmarks'),
  },
}

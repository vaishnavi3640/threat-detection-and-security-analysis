import axios from 'axios'

const TOKEN_KEY = 'threatguard_token'
const rawBase = (import.meta.env.VITE_API_URL || '').trim().replace(/\/+$/, '')
const baseURL = rawBase ? (rawBase.endsWith('/api') ? rawBase : `${rawBase}/api`) : '/api'

const api = axios.create({
  baseURL,
  timeout: 120000,
  headers: { 'Content-Type': 'application/json' },
})

api.interceptors.request.use((config) => {
  const token = localStorage.getItem(TOKEN_KEY)
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

api.interceptors.response.use(
  (res) => res,
  (err) => {
    const status = err?.response?.status
    const url = err?.config?.url || ''
    if (status === 401 && !url.includes('/auth/login') && !url.includes('/auth/register')) {
      localStorage.removeItem(TOKEN_KEY)
      window.dispatchEvent(new Event('threatguard:unauthorized'))
    }
    return Promise.reject(err)
  }
)

export { TOKEN_KEY }

export default {
  health: () => api.get('/health'),
  register: (username, email, password) => api.post('/auth/register', { username, email, password }),
  login: (identifier, password) => api.post('/auth/login', { identifier, password }),
  me: () => api.get('/auth/me'),
  dashboard: () => api.get('/dashboard'),
  scan: (url) => api.post('/scan', { url }),
  getScan: (id) => api.get(`/scans/${id}`),
  listScans: () => api.get('/scans'),
  getFindings: (id, cat) => api.get(`/scans/${id}/findings`, { params: cat ? { category: cat } : {} }),
  aiExplain: (id) => api.post(`/scans/${id}/explain`),
  generateReport: (id) => api.post(`/scans/${id}/report`),
  downloadReport: (id) => api.get(`/scans/${id}/report/download`, { responseType: 'blob' }),
  getHistory: () => api.get('/history'),
  getReassessWebsites: () => api.get('/reassess/websites'),
  getReassessScans: (url) => api.post('/reassess', { url }),
  compareScans: (id1, id2) => api.post('/reassess', { scan_id_1: id1, scan_id_2: id2 }),
}

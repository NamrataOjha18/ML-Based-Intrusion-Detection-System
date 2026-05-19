import axios from 'axios'

// Use empty baseURL to make relative requests that go through Vite proxy
const API_BASE_URL = ''

// Debug: Log the API URL
console.log('🔗 API Base URL:', API_BASE_URL || 'Using Vite proxy')
console.log('🔗 Environment:', import.meta.env.MODE)

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 10000,
  headers: {
    'Content-Type': 'application/json',
  },
})

// Request interceptor for adding auth token
api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('token')
    if (token) {
      config.headers.Authorization = `Bearer ${token}`
    }
    return config
  },
  (error) => Promise.reject(error)
)

// Response interceptor for error handling
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token')
      window.location.href = '/login'
    }
    return Promise.reject(error)
  }
)

// API Services
export const alertsAPI = {
  getAll: (params) => api.get('/api/alerts', { params }),
  getById: (id) => api.get(`/api/alerts/${id}`),
  getExplanation: (id) => api.get(`/api/alerts/${id}/explain`),
  getStats: (hours = 24) => api.get('/api/alerts/stats/summary', { params: { hours } }),
  getLive: (limit = 10) => api.get(`/api/alerts?limit=${limit}`),
};

export const trafficAPI = {
  // Live traffic streaming
  getLiveStream: (limit = 1000, sessionId = null) => {
    const params = sessionId ? `?limit=${limit}&session_id=${sessionId}` : `?limit=${limit}`;
    return api.get(`/api/traffic/live/stream${params}`);
  },
  getStatistics: (hours = 1, sessionId = null) => {
    const params = sessionId ? `?session_id=${sessionId}` : `?hours=${hours}`;
    return api.get(`/api/traffic/statistics${params}`);
  },
  
  // Capture control (with session support)
  startCapture: (interfaceName = null, sessionId = null, sessionName = null) => {
    let params = [];
    if (interfaceName) params.push(`interface=${encodeURIComponent(interfaceName)}`);
    if (sessionId) params.push(`session_id=${sessionId}`);
    if (sessionName) params.push(`session_name=${encodeURIComponent(sessionName)}`);
    const queryString = params.length > 0 ? `?${params.join('&')}` : '';
    return api.post(`/api/traffic/capture/start${queryString}`);
  },
  stopCapture: () => api.post('/api/traffic/capture/stop'),
  getCaptureStatus: () => api.get('/api/traffic/capture/status'),
  
  // Interface management
  getInterfaces: () => api.get('/api/traffic/interfaces'),
  
  // ML detection toggle
  toggleML: (enabled) => api.post(`/api/traffic/ml/toggle?enabled=${enabled}`),
  getMLStatus: () => api.get('/api/traffic/ml/status'),
  
  // Session management
  createSession: (data) => api.post('/api/traffic/sessions', data),
  listSessions: (skip = 0, limit = 50) => api.get(`/api/traffic/sessions?skip=${skip}&limit=${limit}`),
  getSession: (sessionId) => api.get(`/api/traffic/sessions/${sessionId}`),
  deleteSession: (sessionId) => api.delete(`/api/traffic/sessions/${sessionId}`),
  getSessionPackets: (sessionId, skip = 0, limit = 1000, threatLevel = null) => {
    let params = `?skip=${skip}&limit=${limit}`;
    if (threatLevel) params += `&threat_level=${threatLevel}`;
    return api.get(`/api/traffic/sessions/${sessionId}/packets${params}`);
  },
  
  // Export functionality
  exportSessionCSV: (sessionId) => {
    return api.get(`/api/traffic/sessions/${sessionId}/export/csv`, {
      responseType: 'blob'
    });
  },
  exportSessionJSON: (sessionId) => {
    return api.get(`/api/traffic/sessions/${sessionId}/export/json`, {
      responseType: 'blob'
    });
  },
}

export const sensorsAPI = {
  getAll: () => api.get('/api/sensors'),
  getById: (id) => api.get(`/api/sensors/${id}`),
  getStatus: (id) => api.get(`/api/sensors/${id}/status`),
}

export const modelsAPI = {
  getAll: () => api.get('/api/models'),
  getById: (id) => api.get(`/api/models/${id}`),
  getMetrics: (id) => api.get(`/api/models/${id}/metrics`),
  train: (config) => api.post('/api/models/train', config),
  deploy: (id) => api.post(`/api/models/${id}/deploy`),
  stop: (id) => api.post(`/api/models/${id}/stop`),
  remove: (id) => api.delete(`/api/models/${id}`),
  consensusPredict: (trafficData) => api.post('/api/models/consensus/predict', trafficData),
  getEnsembles: () => api.get('/api/models/ensembles'),
  getCategories: () => api.get('/api/models/categories'),
  upload: (formData) => api.post('/api/models/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' }
  }),
  uploadDataset: (formData) => api.post('/api/models/datasets/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' }
  }),
  getDatasets: () => api.get('/api/models/datasets'),
}

export const rlAPI = {
  getPolicies: () => api.get('/api/rl/policies'),
  getPolicy: (id) => api.get(`/api/rl/policies/${id}`),
  simulate: (config) => api.post('/api/rl/simulate', config),
  deploy: (id) => api.post(`/api/rl/policies/${id}/deploy`),
}

export const flAPI = {
  getStatus: () => api.get('/api/fl/status'),
  startRound: (config) => api.post('/api/fl/start-round', config),
  getClients: () => api.get('/api/fl/clients'),
  getMetrics: () => api.get('/api/fl/metrics'),
}

export const threatResponseAPI = {
  getBlocked: () => api.get('/api/threat-response/blocked'),
  getStats: () => api.get('/api/threat-response/stats'),
  getHistory: (limit = 50) => api.get(`/api/threat-response/history?limit=${limit}`),
  getAttackTypes: () => api.get('/api/threat-response/attack-types'),
  getReputation: (ip) => api.get(`/api/threat-response/reputation/${ip}`),
  blockIP: (data) => api.post('/api/threat-response/block', data),
  unblockIP: (data) => api.post('/api/threat-response/unblock', data),
  isolateIP: (ip) => api.post(`/api/threat-response/isolate/${ip}`),
  addWhitelist: (data) => api.post('/api/threat-response/whitelist/add', data),
  removeWhitelist: (data) => api.post('/api/threat-response/whitelist/remove', data),
  cleanup: () => api.post('/api/threat-response/maintenance/cleanup'),
  clearAll: () => api.post('/api/threat-response/maintenance/clear-all'),
  detect: (data) => api.post('/api/threat-response/detect', data),
  detectBatch: (data) => api.post('/api/threat-response/detect/batch', data),
}

export default api

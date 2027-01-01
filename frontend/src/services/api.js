const API_BASE = import.meta.env.VITE_API_URL || '/api';

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
    ...options,
  });

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      if (err?.detail) message = typeof err.detail === 'string' ? err.detail : JSON.stringify(err.detail);
    } catch {
      // ignore non-JSON body
    }
    throw new Error(message);
  }
  return res.json();
}

export const api = {
  health: () => request('/health'),
  overview: () => request('/dashboard/overview'),
  scenarios: () => request('/scenarios'),
  devices: () => request('/devices'),
  deviceDetail: (id) => request(`/devices/${encodeURIComponent(id)}`),
  events: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/events${suffix}`);
  },
  ingestEvent: (payload) => request('/events/ingest', { method: 'POST', body: JSON.stringify(payload) }),
  simulate: (scenario, device_id = null) =>
    request('/simulate', { method: 'POST', body: JSON.stringify({ scenario, device_id }) }),
  threats: () => request('/threats'),
  mlMetrics: () => request('/ml/metrics'),
  incidents: (status = '') => request(`/incidents${status ? `?status=${encodeURIComponent(status)}` : ''}`),
  incidentDetail: (id) => request(`/incidents/${id}`),
  investigateIncident: (id) => request(`/incidents/${id}/investigate`, { method: 'POST' }),
  investigations: () => request('/investigations'),
  quarantine: (device_id, incident_id = null, release = false, reason = null) =>
    request('/response/quarantine', { method: 'POST', body: JSON.stringify({ device_id, incident_id, release, reason }) }),
  blockIp: (ip_address, incident_id = null, unblock = false, reason = null) =>
    request('/response/block-ip', { method: 'POST', body: JSON.stringify({ ip_address, incident_id, unblock, reason }) }),
  restrictSession: (device_id, incident_id = null, reason = null) =>
    request('/response/restrict-session', { method: 'POST', body: JSON.stringify({ device_id, incident_id, reason }) }),
  resolveIncident: (incident_id, status = 'resolved', note = null) =>
    request('/response/resolve-incident', { method: 'POST', body: JSON.stringify({ incident_id, status, note }) }),
  responseState: () => request('/response/state'),
  auditLogs: (limit = 60) => request(`/audit-logs?limit=${limit}`),
  uploadModel: async (file) => {
    const form = new FormData();
    form.append('file', file);
    const res = await fetch(`${API_BASE}/ml/upload`, { method: 'POST', body: form });
    if (!res.ok) {
      let message = `Upload failed (${res.status})`;
      try {
        const err = await res.json();
        if (err?.detail) message = typeof err.detail === 'string' ? err.detail : JSON.stringify(err.detail);
      } catch {
        // ignore
      }
      throw new Error(message);
    }
    return res.json();
  },
  getAgents: () => request('/config/agents'),
  updateAgent: (agentId, payload) =>
    request(`/config/agents/${encodeURIComponent(agentId)}`, { method: 'PUT', body: JSON.stringify(payload) }),
  getSettings: () => request('/config/settings'),
  updateSettings: (payload) =>
    request('/config/settings', { method: 'PUT', body: JSON.stringify(payload) }),
  evaluateTest: (scenario, device_id = null) =>
    request('/testing/evaluate', { method: 'POST', body: JSON.stringify({ scenario, device_id }) }),
};

export function formatTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function formatDateTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return `${d.toLocaleDateString([], { month: 'short', day: 'numeric' })} ${d.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
  })}`;
}

export function formatBytesMB(mb) {
  if (mb == null) return '—';
  const num = Number(mb);
  if (num >= 1024) return `${(num / 1024).toFixed(2)} GB`;
  return `${num.toFixed(1)} MB`;
}

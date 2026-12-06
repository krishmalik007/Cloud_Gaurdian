import API from './api';

export const dashboardService = {
  getSummary: async (provider = null) => {
    const params = provider ? `?provider=${encodeURIComponent(provider)}` : '';
    const response = await API.get(`/dashboard/summary${params}`);
    return response.data;
  },

  getProviderStats: async () => {
    const response = await API.get('/dashboard/provider-stats');
    return response.data;
  },

  getRiskDistribution: async (provider = null) => {
    const params = provider ? `?provider=${encodeURIComponent(provider)}` : '';
    const response = await API.get(`/dashboard/risk-distribution${params}`);
    return response.data;
  },

  getRecentIncidents: async (limit = 10, provider = null) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (provider) qs.append('provider', provider);
    const response = await API.get(`/dashboard/recent-incidents?${qs.toString()}`);
    return response.data;
  },

  getServiceStats: async (provider = null) => {
    const params = provider ? `?provider=${encodeURIComponent(provider)}` : '';
    const response = await API.get(`/dashboard/service-stats${params}`);
    return response.data;
  },

  getThreatCategories: async (provider = null) => {
    const params = provider ? `?provider=${encodeURIComponent(provider)}` : '';
    const response = await API.get(`/dashboard/threat-categories${params}`);
    return response.data;
  },

  getCollectorHealth: async () => {
    const response = await API.get('/dashboard/collectors');
    return response.data;
  },

  getHealth: async () => {
    const response = await API.get('/health/');
    return response.data;
  },
};

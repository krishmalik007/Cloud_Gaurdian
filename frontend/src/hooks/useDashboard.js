import { useQuery } from '@tanstack/react-query';
import { dashboardService } from '../services/dashboardService';

const getRefetchInterval = () => {
  try {
    const prefs = JSON.parse(localStorage.getItem('cg_settings_preferences') || '{"autoRefresh": true}');
    if (prefs.autoRefresh === false) return false;
  } catch(e) {}
  const val = parseInt(localStorage.getItem('cg_settings_refresh') || '30', 10);
  return val > 0 ? val * 1000 : false;
};

export const useDashboardSummary = (provider = null) => {
  return useQuery({
    queryKey: ['dashboard', 'summary', provider],
    queryFn: () => dashboardService.getSummary(provider),
    refetchInterval: getRefetchInterval(),
  });
};

export const useDashboardProviderStats = () => {
  return useQuery({
    queryKey: ['dashboard', 'provider-stats'],
    queryFn: dashboardService.getProviderStats,
    refetchInterval: getRefetchInterval(),
  });
};

export const useDashboardRiskDistribution = (provider = null) => {
  return useQuery({
    queryKey: ['dashboard', 'risk-distribution', provider],
    queryFn: () => dashboardService.getRiskDistribution(provider),
    refetchInterval: getRefetchInterval(),
  });
};

export const useDashboardRecentIncidents = (limit = 10, provider = null) => {
  return useQuery({
    queryKey: ['dashboard', 'recent-incidents', limit, provider],
    queryFn: () => dashboardService.getRecentIncidents(limit, provider),
    refetchInterval: getRefetchInterval(),
  });
};

export const useDashboardServiceStats = (provider = null) => {
  return useQuery({
    queryKey: ['dashboard', 'service-stats', provider],
    queryFn: () => dashboardService.getServiceStats(provider),
    refetchInterval: getRefetchInterval(),
  });
};

export const useDashboardThreatCategories = (provider = null) => {
  return useQuery({
    queryKey: ['dashboard', 'threat-categories', provider],
    queryFn: () => dashboardService.getThreatCategories(provider),
    refetchInterval: getRefetchInterval(),
  });
};

export const useDashboardCollectors = () => {
  return useQuery({
    queryKey: ['dashboard', 'collectors'],
    queryFn: dashboardService.getCollectorHealth,
    refetchInterval: getRefetchInterval(),
  });
};

export const useDashboardHealth = () => {
  return useQuery({
    queryKey: ['dashboard', 'health'],
    queryFn: dashboardService.getHealth,
    refetchInterval: getRefetchInterval(),
  });
};

// Combined hook for clean component usage
export const useDashboard = (provider = null) => {
  const summaryQuery = useDashboardSummary(provider);
  const providerStatsQuery = useDashboardProviderStats();
  const riskDistributionQuery = useDashboardRiskDistribution(provider);
  const recentIncidentsQuery = useDashboardRecentIncidents(10, provider);
  const serviceStatsQuery = useDashboardServiceStats(provider);
  const threatCategoriesQuery = useDashboardThreatCategories(provider);
  const collectorsQuery = useDashboardCollectors();
  const healthQuery = useDashboardHealth();

  return {
    summary: summaryQuery.data,
    providerStats: providerStatsQuery.data,
    riskDistribution: riskDistributionQuery.data,
    recentIncidents: recentIncidentsQuery.data,
    serviceStats: serviceStatsQuery.data,
    threatCategories: threatCategoriesQuery.data,
    collectors: collectorsQuery.data,
    health: healthQuery.data,
    
    isLoading: 
      summaryQuery.isLoading || 
      providerStatsQuery.isLoading || 
      riskDistributionQuery.isLoading || 
      recentIncidentsQuery.isLoading || 
      healthQuery.isLoading,
      
    isError: 
      summaryQuery.isError || 
      providerStatsQuery.isError || 
      riskDistributionQuery.isError || 
      recentIncidentsQuery.isError || 
      healthQuery.isError,

    refetchAll: () => {
      summaryQuery.refetch();
      providerStatsQuery.refetch();
      riskDistributionQuery.refetch();
      recentIncidentsQuery.refetch();
      serviceStatsQuery.refetch();
      threatCategoriesQuery.refetch();
      collectorsQuery.refetch();
      healthQuery.refetch();
    }
  };
};

import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useDashboard } from '../../hooks/useDashboard';
import { useAuth } from '../../context/AuthContext';
import API from '../../services/api';

// Components
import WelcomeCard from '../../components/dashboard/WelcomeCard';
import QuickActions from '../../components/dashboard/QuickActions';
import StatCard from '../../components/dashboard/StatCard';
import IncidentTrendChart from '../../components/dashboard/IncidentTrendChart';
import RiskDistributionChart from '../../components/dashboard/RiskDistributionChart';
import ProviderChart from '../../components/dashboard/ProviderChart';
import ActiveServicesChart from '../../components/dashboard/ActiveServicesChart';
import ThreatCategoriesChart from '../../components/dashboard/ThreatCategoriesChart';
import RecentIncidents from '../../components/dashboard/RecentIncidents';
import SystemHealth from '../../components/dashboard/SystemHealth';
import ThreatFeed from '../../components/dashboard/ThreatFeed';

// Icons
import { RiAlertLine, RiUserSharedLine, RiFileList3Line, RiCloudLine } from 'react-icons/ri';

const CLOUD_TABS = [
  { id: null, label: 'All Clouds' },
  { id: 'AWS', label: 'AWS' },
  { id: 'GCP', label: 'Google Cloud' },
];

export default function Dashboard() {
  const { user } = useAuth();
  const [selectedProvider, setSelectedProvider] = useState(null);

  const {
    summary,
    providerStats,
    riskDistribution,
    recentIncidents,
    serviceStats,
    threatCategories,
    collectors,
    health,
    isLoading,
    isError,
  } = useDashboard(selectedProvider);

  // Load Active Analyst Sessions count
  const { data: activeAnalystsData, isLoading: loadingAnalysts } = useQuery({
    queryKey: ['dashboard', 'active-analysts'],
    queryFn: async () => {
      const response = await API.get('/dashboard/active-analysts');
      return response.data;
    }
  });

  // Load IOC list for Threat Feed
  const { data: iocsData, isLoading: loadingIocs } = useQuery({
    queryKey: ['threat', 'iocs-feed'],
    queryFn: async () => {
      const response = await API.get('/iocs/');
      return response.data;
    },
  });

  const activeUsersCount = activeAnalystsData ? activeAnalystsData.count : 0;

  // Calculate specific risk counts from real backend distribution
  const criticalCount = riskDistribution?.find(
    (r) => String(r.risk_level).toUpperCase() === 'CRITICAL'
  )?.count || summary?.critical_risk || 0;

  const highCount = riskDistribution?.find(
    (r) => String(r.risk_level).toUpperCase() === 'HIGH'
  )?.count || summary?.high_risk || 0;

  return (
    <div className="flex flex-col gap-6 w-full animate-fade-in">
      {/* Welcome & Quick Actions Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2">
          <WelcomeCard />
        </div>
        <div>
          <QuickActions />
        </div>
      </div>

      {/* Multi-Cloud Provider Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-xl border border-border-color bg-surface/40">
        <div className="flex items-center gap-2 text-xs font-semibold text-text-secondary">
          <RiCloudLine className="w-4 h-4 text-primary-blue" />
          <span>Cloud Scope:</span>
          <div className="flex items-center gap-1.5 ml-1">
            {CLOUD_TABS.map((tab) => {
              const active = selectedProvider === tab.id;
              return (
                <button
                  key={tab.label}
                  onClick={() => setSelectedProvider(tab.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-all cursor-pointer ${
                    active
                      ? 'bg-primary-blue text-white shadow-sm'
                      : 'bg-background/60 text-text-secondary hover:text-text-primary border border-border-color'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>
        </div>

        {!selectedProvider && summary && (
          <div className="flex flex-wrap items-center gap-4 text-[11px] text-text-muted font-mono">
            <span>AWS Events: <strong className="text-orange">{summary.aws_events ?? 0}</strong></span>
            <span>GCP Events: <strong className="text-primary-blue">{summary.gcp_events ?? 0}</strong></span>
            {summary.unclassified_events > 0 && (
              <span>Unclassified: <strong className="text-text-secondary">{summary.unclassified_events}</strong></span>
            )}
            <span>AWS Incidents: <strong className="text-orange">{summary.aws_incidents ?? 0}</strong></span>
            <span>GCP Incidents: <strong className="text-primary-blue">{summary.gcp_incidents ?? 0}</strong></span>
          </div>
        )}
      </div>

      {/* KPI Stats Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <StatCard
          title={selectedProvider ? `${selectedProvider} Events` : 'Total Cloud Events'}
          value={summary?.total_events || 0}
          icon={RiFileList3Line}
          variant="primary"
          loading={isLoading}
        />
        <StatCard
          title={selectedProvider ? `${selectedProvider} Incidents` : 'Total Security Incidents'}
          value={summary?.total_incidents || 0}
          icon={RiAlertLine}
          variant="info"
          loading={isLoading}
        />
        <StatCard
          title="Critical Security Alerts"
          value={criticalCount}
          icon={RiAlertLine}
          variant="danger"
          loading={isLoading}
        />
        <StatCard
          title="High Severity Alerts"
          value={highCount}
          icon={RiAlertLine}
          variant="warning"
          loading={isLoading}
        />
        <StatCard
          title="Active Analyst Accounts"
          value={activeUsersCount}
          icon={RiUserSharedLine}
          variant="success"
          loading={isLoading || loadingAnalysts}
        />
      </div>

      {/* Analytics Visualization Charts Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
        <IncidentTrendChart data={recentIncidents} loading={isLoading} />
        <RiskDistributionChart data={riskDistribution} loading={isLoading} />
        <ProviderChart data={providerStats} loading={isLoading} />
      </div>

      {/* Multi-Cloud Service & Threat Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ActiveServicesChart data={serviceStats} loading={isLoading} />
        <ThreatCategoriesChart data={threatCategories} loading={isLoading} />
      </div>

      {/* Bottom Grid: Recent Incidents, System status, Threat Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 flex flex-col">
          <RecentIncidents incidents={recentIncidents} loading={isLoading} />
        </div>

        <div className="flex flex-col gap-6">
          <SystemHealth healthData={health} collectorsData={collectors} loading={isLoading} error={isError} />
          <ThreatFeed iocs={iocsData} loading={loadingIocs} />
        </div>
      </div>
    </div>
  );
}

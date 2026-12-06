import React from 'react';
import { Card } from '../ui/Card';
import { Badge } from '../ui/Badge';

export default function SystemHealth({ healthData, collectorsData = null, loading = false, error = false }) {
  const getStatusBadge = (status) => {
    const s = String(status || '').toUpperCase();
    if (s === 'HEALTHY' || s === 'CONNECTED' || s === 'RUNNING' || s === 'ONLINE') {
      return <Badge variant="success" size="sm">ONLINE</Badge>;
    }
    if (s === 'STARTING') {
      return <Badge variant="info" size="sm">STARTING</Badge>;
    }
    if (s === 'DISABLED') {
      return <Badge variant="muted" size="sm">DISABLED</Badge>;
    }
    if (s === 'DEGRADED' || s === 'QUOTA_EXCEEDED' || s === 'TRANSIENT_ERROR') {
      return <Badge variant="warning" size="sm">DEGRADED</Badge>;
    }
    if (s === 'DISCONNECTED') {
      return <Badge variant="danger" size="sm">DISCONNECTED</Badge>;
    }
    if (s === 'AUTH_ERROR' || s === 'PERMISSION_DENIED' || s === 'CONFIG_ERROR' || s === 'ERROR' || s === 'FAILED') {
      return <Badge variant="danger" size="sm">{s}</Badge>;
    }
    return <Badge variant="danger" size="sm">OFFLINE</Badge>;
  };

  const getBackendStatus = () => {
    if (error) return 'Offline';
    if (loading) return 'Loading';
    if (healthData?.status === 'healthy') return 'Healthy';
    if (healthData?.status === 'degraded') return 'Degraded';
    return 'Offline';
  };

  const getOpenSearchStatus = () => {
    if (error) return 'Offline';
    if (loading) return 'Loading';
    const raw = collectorsData?.infrastructure?.opensearch || healthData?.opensearch;
    return raw === 'connected' ? 'Connected' : 'Disconnected';
  };

  const getKafkaStatus = () => {
    if (error) return 'Offline';
    if (loading) return 'Loading';
    const raw = collectorsData?.infrastructure?.kafka || healthData?.kafka;
    return raw === 'connected' ? 'Connected' : 'Disconnected';
  };

  const awsCollector = collectorsData?.aws;
  const gcpCollector = collectorsData?.gcp;

  const formatIngestTime = (ts) => {
    if (!ts) return null;
    try {
      return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    } catch {
      return null;
    }
  };

  const gcpStorageMode = gcpCollector?.checkpoint_storage?.mode || healthData?.collectors?.gcp_checkpoint_mode;
  const gcpStorageLabel =
    gcpStorageMode === 'opensearch'
      ? 'Checkpoints: OpenSearch'
      : gcpStorageMode === 'disk_fallback'
      ? 'Checkpoints: Disk Fallback'
      : null;

  const gcpPollStr = formatIngestTime(gcpCollector?.last_successful_poll_time || gcpCollector?.last_successful_ingestion_time);
  const gcpPublishStr = formatIngestTime(gcpCollector?.last_successful_publish_time);
  const gcpEventStr = formatIngestTime(gcpCollector?.last_event_timestamp);
  const gcpSubParts = [
    gcpPollStr ? `Poll: ${gcpPollStr}` : null,
    gcpPublishStr ? `Publish: ${gcpPublishStr}` : null,
    gcpEventStr ? `Watermark: ${gcpEventStr}` : null,
    gcpStorageLabel,
  ].filter(Boolean);

  const services = [
    { name: 'FastAPI Backend', status: getBackendStatus(), subtitle: null },
    { name: 'OpenSearch Node', status: getOpenSearchStatus(), subtitle: null },
    { name: 'Kafka Broker', status: getKafkaStatus(), subtitle: null },
    {
      name: 'AWS Collector (S3 / SQS)',
      status: error ? 'Offline' : (awsCollector?.status || (healthData?.collectors?.aws_s3_enabled || healthData?.collectors?.aws_sqs_enabled ? 'Healthy' : 'Disabled')),
      subtitle: formatIngestTime(awsCollector?.last_successful_ingestion_time)
        ? `Last scan: ${formatIngestTime(awsCollector.last_successful_ingestion_time)}`
        : null,
    },
    {
      name: 'GCP Collector (Cloud Logging)',
      status: error ? 'Offline' : (gcpCollector?.status || healthData?.collectors?.gcp_status || 'Disabled'),
      subtitle: gcpCollector?.last_error
        ? gcpCollector.last_error
        : gcpSubParts.length > 0
        ? gcpSubParts.join(' · ')
        : null,
    },
  ];

  return (
    <Card title="System Health" subtitle="Real-time connectivity status of SOC core infrastructure & cloud collectors">
      <div className="flex flex-col gap-3 mt-4 w-full">
        {services.map((service, idx) => (
          <div
            key={idx}
            className="flex items-center justify-between gap-2 p-3 rounded-lg border border-border-color bg-background/30"
          >
            <div className="flex flex-col min-w-0">
              <span className="text-xs font-semibold text-text-primary truncate">
                {service.name}
              </span>
              {service.subtitle && (
                <span className="text-[10px] text-text-muted truncate" title={service.subtitle}>
                  {service.subtitle}
                </span>
              )}
            </div>
            {loading ? (
              <div className="h-5 w-16 bg-surface rounded animate-pulse shrink-0" />
            ) : (
              <div className="shrink-0">{getStatusBadge(service.status)}</div>
            )}
          </div>
        ))}
      </div>
    </Card>
  );
}

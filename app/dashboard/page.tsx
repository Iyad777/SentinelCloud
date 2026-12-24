'use client';

import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { useSocket } from '@/components/socket-provider';
import { MetricCard } from '@/components/metric-card';
import { ServiceCard, ServiceInfo } from '@/components/service-card';
import { TelemetryTable } from '@/components/telemetry-table';
import { LoadingSpinner } from '@/components/loading-spinner';
import { Sparkline, DonutChart } from '@/components/charts';
import { PageShell } from '@/components/ui/page-shell';
import { Card } from '@/components/ui/card';
import { Activity, ArrowLeft } from 'lucide-react';

interface ServiceLogEvent {
  event_id: string;
  timestamp: string;
  source?: string;
  data_mode?: string;
  syscall_name?: string;
  target?: string;
  anomaly_score?: number | null;
  is_alert?: boolean | number;
  params?: Record<string, unknown> | string | null;
}

function logParams(value: ServiceLogEvent['params']): Record<string, unknown> {
  if (typeof value !== 'string') return value || {};
  try {
    return JSON.parse(value);
  } catch {
    return {};
  }
}

export default function DashboardOverviewPage() {
  const [metrics, setMetrics] = useState<any>(null);
  const [services, setServices] = useState<Record<string, ServiceInfo>>({});
  const [detectionStatus, setDetectionStatus] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const { socket } = useSocket();
  const [selectedService, setSelectedService] = useState<ServiceInfo | null>(null);
  const [serviceLogs, setServiceLogs] = useState<ServiceLogEvent[]>([]);
  const [serviceLogsLoading, setServiceLogsLoading] = useState(false);
  const [serviceLogsError, setServiceLogsError] = useState<string | null>(null);

  // Chart data
  const [scoreHistory, setScoreHistory] = useState<number[]>([]);
  const [eventCounts, setEventCounts] = useState({ normal: 0, anomaly: 0 });

  useEffect(() => {
    const fetchData = () => {
      Promise.all([
        api.get<any>('/api/metrics/').then((m) => {
          setMetrics(m);
          if (m) {
            setEventCounts({
              normal: Math.max(0, (m.events_processed || 0) - (m.alerts_total || 0)),
              anomaly: m.alerts_total || 0,
            });
          }
        }).catch(() => null),
        api.get<{ services: Record<string, ServiceInfo> }>('/api/services/')
          .then((res) => setServices(res.services || {}))
          .catch(() => ({})),
        api.get<any>('/api/detection/status')
          .then(setDetectionStatus)
          .catch(() => null),
        api.get<any>('/api/detection/recent?limit=30')
          .then((d) => {
            const scores = (d.detections || [])
              .filter((x: any) => x.score_calibrated)
              .map((x: any) => x.anomaly_score);
            if (scores.length) setScoreHistory(scores);
          })
          .catch(() => null),
      ]).finally(() => setLoading(false));
    };

    fetchData();
    const interval = setInterval(fetchData, 2000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    if (!selectedService) return;
    let active = true;
    const fetchServiceLogs = async () => {
      setServiceLogsLoading(true);
      setServiceLogsError(null);
      try {
        const data = await api.get<{ events: ServiceLogEvent[] }>(
          `/api/telemetry/recent?limit=200&pod=${encodeURIComponent(selectedService.name)}`
        );
        if (active) {
          setServiceLogs(
            [...(data.events || [])].sort(
              (a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp)
            )
          );
        }
      } catch (error) {
        if (active) {
          setServiceLogsError(error instanceof Error ? error.message : 'Unable to load service logs');
        }
      } finally {
        if (active) setServiceLogsLoading(false);
      }
    };
    fetchServiceLogs();
    const interval = setInterval(fetchServiceLogs, 3000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [selectedService]);

  useEffect(() => {
    if (!socket) return;

    const onMetrics = (data: any) => setMetrics(data);
    const onService = (data: { name: string; service: ServiceInfo }) => {
      setServices((prev) => ({ ...prev, [data.name]: data.service }));
    };

    const onDetection = (data: any) => {
      if (data.score_calibrated) {
        setScoreHistory((prev) => [...prev.slice(-39), data.anomaly_score]);
      }
      setEventCounts((prev) => ({
        normal: prev.normal + (data.is_anomaly ? 0 : 1),
        anomaly: prev.anomaly + (data.is_anomaly ? 1 : 0),
      }));
    };

    const onResult = (data: any) => {
      if (data.score_calibrated) {
        setScoreHistory((prev) => [...prev.slice(-39), data.anomaly_score]);
      }
      setEventCounts((prev) => ({ normal: prev.normal + 1, anomaly: prev.anomaly }));
    };

    socket.on('metrics_update', onMetrics);
    socket.on('service_update', onService);
    socket.on('detection_alert', onDetection);
    socket.on('detection_result', onResult);

    return () => {
      socket.off('metrics_update', onMetrics);
      socket.off('service_update', onService);
      socket.off('detection_alert', onDetection);
      socket.off('detection_result', onResult);
    };
  }, [socket]);

  if (loading) return <LoadingSpinner />;

  if (selectedService) {
    return (
      <PageShell
        title={`${selectedService.display_name} Logs`}
        subtitle="Persisted service telemetry, newest events first."
        icon={<Activity className="w-7 h-7" />}
      >
        <button
          type="button"
          onClick={() => setSelectedService(null)}
          className="mb-4 inline-flex items-center gap-2 rounded-md border border-border bg-card px-3 py-2 text-sm text-foreground hover:bg-muted/50"
        >
          <ArrowLeft className="h-4 w-4" />
          Back to Overview
        </button>
        <Card className="p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-foreground">{selectedService.display_name}</h2>
              <p className="text-xs text-muted-foreground">{selectedService.name}:{selectedService.port}</p>
            </div>
            <span className="text-xs text-muted-foreground">{serviceLogs.length} recent event(s)</span>
          </div>
          {serviceLogsError ? (
            <p className="py-8 text-center text-sm text-destructive">{serviceLogsError}</p>
          ) : serviceLogsLoading && serviceLogs.length === 0 ? (
            <p className="py-8 text-center text-sm text-muted-foreground">Loading service logs…</p>
          ) : serviceLogs.length === 0 ? (
            <p className="py-8 text-center text-sm text-muted-foreground">No telemetry logs recorded for this service yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border bg-muted/50 text-muted-foreground">
                  <tr>
                    <th className="px-3 py-2">Time</th>
                    <th className="px-3 py-2">Event</th>
                    <th className="px-3 py-2">Target / Route</th>
                    <th className="px-3 py-2">Source</th>
                    <th className="px-3 py-2">ML score</th>
                    <th className="px-3 py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/50">
                  {serviceLogs.map((entry) => {
                    const params = logParams(entry.params);
                    const message = String(params.message || params.method || entry.syscall_name || 'Telemetry event');
                    const status = params.status;
                    return (
                      <tr key={entry.event_id} className="font-mono text-[11px] hover:bg-muted/20">
                        <td className="whitespace-nowrap px-3 py-2.5 text-muted-foreground">
                          {new Date(entry.timestamp).toLocaleString()}
                        </td>
                        <td className="px-3 py-2.5 text-foreground">{message}</td>
                        <td className="max-w-xs truncate px-3 py-2.5 text-muted-foreground">
                          {String(entry.target || params.path || '—')}
                        </td>
                        <td className="px-3 py-2.5 text-muted-foreground">
                          {entry.source || entry.data_mode || 'unknown'}
                        </td>
                        <td className="px-3 py-2.5 text-foreground">
                          {entry.anomaly_score == null ? '—' : entry.anomaly_score.toFixed(3)}
                        </td>
                        <td className="px-3 py-2.5 text-muted-foreground">
                          {status == null ? (entry.is_alert ? 'Alert' : 'Recorded') : String(status)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </PageShell>
    );
  }

  const totalEvents = eventCounts.normal + eventCounts.anomaly;
  const anomalyThreshold = detectionStatus?.threshold ?? 0.99;

  return (
    <PageShell
      title="Cyber-Resilience Overview"
      subtitle="Autonomous defense, real-time eBPF streaming anomaly detection, and MAPE-K mitigation loop."
      icon={<svg className="w-7 h-7" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5"><path strokeLinecap="round" strokeLinejoin="round" d="M3.75 6.75h16.5M3.75 12h16.5m-16.5 5.25h16.5" /></svg>}
    >
      {/* Metrics Row */}
      <Card className="p-5">
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <MetricCard label="Events Processed" value={metrics?.events_processed ?? 0} />
          <MetricCard label="Alerts Total" value={metrics?.alerts_total ?? 0} />
          <MetricCard label="Avg MTTD" value={metrics?.mttd_label ?? 'N/A'} sublabel={metrics?.mttd_samples ? `${metrics.mttd_samples} sample(s)` : 'No alerts recorded'} />
          <MetricCard label="Avg MTTR" value={metrics?.mttr_label ?? 'N/A'} sublabel={metrics?.mttr_samples ? `${metrics.mttr_samples} sample(s)` : 'No recoveries recorded'} />
        </div>
      </Card>

      {/* Charts Row */}
      <Card className="p-5">
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {/* Anomaly Score Sparkline */}
          <div className="bg-card border border-border rounded-lg p-5 lg:col-span-2">
            <div className="flex justify-between items-center mb-3">
              <h2 className="text-sm font-semibold text-foreground">Live Anomaly Percentiles</h2>
              <span className="text-[10px] text-muted-foreground font-mono">
                {detectionStatus?.baseline_ready
                  ? `${scoreHistory.length} calibrated events`
                  : `Baseline: ${detectionStatus?.baseline_events ?? 0}/${detectionStatus?.baseline_min_samples ?? 100}`}
              </span>
            </div>
            <Sparkline
              data={scoreHistory}
              width={620}
              height={90}
              color="#6366f1"
              showDots={false}
              threshold={anomalyThreshold}
              thresholdColor="#ef4444"
              label="overview-score"
            />
            <div className="flex justify-between mt-2 text-[10px] text-muted-foreground">
              <span>Score: 0.0</span>
              <span className="text-destructive font-medium">— p99 threshold: {anomalyThreshold.toFixed(2)}</span>
              <span>1.0</span>
            </div>
          </div>

          {/* Detection Distribution Donut */}
          <div className="bg-card border border-border rounded-lg p-5 flex flex-col items-center justify-center">
            <h2 className="text-sm font-semibold text-foreground mb-4 self-start">Detection Summary</h2>
            <DonutChart
              data={[
                { label: 'Normal', value: eventCounts.normal, color: '#10b981' },
                { label: 'Anomaly', value: eventCounts.anomaly, color: '#ef4444' },
              ]}
              size={120}
              centerValue={totalEvents}
              centerLabel="total"
            />
          </div>
        </div>
      </Card>

      {/* Protected Services */}
      <div className="mt-4">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-lg font-semibold text-foreground">Medical Microservices</h2>
          <span className="text-xs text-muted-foreground">Namespace: medical</span>
        </div>
        <Card className="p-5">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {Object.values(services).map((svc) => (
              <ServiceCard
                key={svc.name}
                service={svc}
                threshold={anomalyThreshold}
                onSelect={setSelectedService}
              />
            ))}
          </div>
        </Card>
      </div>

      {/* Telemetry Stream */}
      <div className="mt-4">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-lg font-semibold text-foreground">Live Telemetry Ingestion</h2>
          <span className="text-xs text-muted-foreground">Real-time eBPF/Tetragon Stream</span>
        </div>
        <TelemetryTable limit={150} anomalyThreshold={anomalyThreshold} />
      </div>
    </PageShell>
  );
}

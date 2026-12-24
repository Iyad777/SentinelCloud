import React from 'react';
import { StatusBadge } from './status-badge';
import { Activity, AlertTriangle, ShieldAlert, RefreshCw } from 'lucide-react';

export interface ServiceInfo {
  name: string;
  display_name: string;
  port: number;
  status: string;
  criticality: string;
  uptime_seconds?: number | null;
  request_count?: number | null;
  error_count?: number | null;
  avg_latency_ms?: number | null;
  // Live kernel and operational context
  last_syscall?: string | null;
  last_binary?: string | null;
  last_target?: string | null;
  last_anomaly_score?: number | null;
  score_calibrated?: boolean;
  last_activity_type?: string | null;
  last_activity_desc?: string | null;
  active_threat?: string | null;
  mapek_phase?: string | null;
  last_event_time?: string | null;
}

function fmt(v: unknown, fallback: string) {
  return (v === undefined || v === null || v === '' ? fallback : String(v));
}

export function ServiceCard({
  service,
  onSelect,
  threshold = 0.99,
}: {
  service: ServiceInfo;
  onSelect?: (service: ServiceInfo) => void;
  threshold?: number;
}) {
  const isThreat = service.status === 'degraded' || service.status === 'quarantined' || !!service.active_threat;
  const isRecovering = service.status === 'redeploying';
  const isHealthy = service.status === 'healthy';

  // Use the real anomaly score from the API; never fall back to hard-coded healthy/attack defaults
  const score = service.last_anomaly_score ?? null;
  const scoreCalibrated = service.score_calibrated ?? score !== null;
  const scorePct = score !== null
    ? Math.min(100, Math.max(2, Math.round((score ?? 0) * 100)))
    : 0;

  return (
    <div
      role={onSelect ? 'button' : undefined}
      tabIndex={onSelect ? 0 : undefined}
      aria-label={onSelect ? `Show logs for ${service.display_name}` : undefined}
      onClick={onSelect ? () => onSelect(service) : undefined}
      onKeyDown={onSelect ? (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          onSelect(service);
        }
      } : undefined}
      className={`rounded-xl border p-4 shadow-sm transition-all duration-300 flex flex-col justify-between min-h-[180px] ${
        onSelect ? 'cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/70' : ''
      } ${
        isThreat
          ? 'bg-red-950/20 border-red-800/80 ring-1 ring-red-500/30'
          : isRecovering
          ? 'bg-amber-950/20 border-amber-800/70 ring-1 ring-amber-500/20'
          : 'bg-card border-border hover:border-border/80'
      }`}
    >
      <div>
        {/* Header */}
        <div className="flex justify-between items-start mb-3 gap-2">
          <div>
            <div className="flex items-center gap-1.5">
              <h3 className="font-semibold text-foreground text-sm tracking-tight">{service.display_name}</h3>
              <span className="font-medium text-[9px] uppercase tracking-wider px-1.5 py-0.5 rounded bg-muted/80 text-muted-foreground">
                {service.criticality}
              </span>
            </div>
            <p className="text-[11px] font-mono text-muted-foreground mt-0.5">
              {service.name}:{service.port}
            </p>
          </div>
          <StatusBadge status={service.status} />
        </div>

        {/* Live Operational Context Box */}
        <div
          className={`rounded-lg p-2.5 mb-3 border text-xs transition-colors ${
            isThreat
              ? 'bg-red-950/40 border-red-800/60 text-red-200'
              : isRecovering
              ? 'bg-amber-950/40 border-amber-800/60 text-amber-200'
              : 'bg-muted/40 border-border/60 text-muted-foreground'
          }`}
        >
          <div className="flex items-center justify-between mb-1.5">
            <div className="flex items-center gap-1.5 font-medium">
              {isThreat ? (
                <AlertTriangle className="w-3.5 h-3.5 text-red-400 animate-pulse shrink-0" />
              ) : isRecovering ? (
                <RefreshCw className="w-3.5 h-3.5 text-amber-400 animate-spin shrink-0" />
              ) : (
                <Activity className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              )}
              <span className={isThreat ? 'text-red-400 font-semibold' : isRecovering ? 'text-amber-400 font-semibold' : 'text-foreground font-semibold'}>
                {service.last_activity_type || (isHealthy ? 'Clinician Query' : 'System Activity')}
              </span>
            </div>
            {/* Score Pill */}
            <span
              className={`text-[10px] font-mono font-bold px-1.5 py-0.5 rounded ${
                scoreCalibrated && score !== null && score >= threshold
                  ? 'bg-red-900/60 text-red-300 border border-red-700/60'
                  : 'bg-emerald-950/60 text-emerald-300 border border-emerald-800/60'
              }`}
            >
              Score: {scoreCalibrated && score !== null ? score.toFixed(3) : 'Calibrating'}
            </span>
          </div>

          <p className="text-[11px] text-muted-foreground leading-tight">
            {service.active_threat
              ? service.active_threat
              : service.last_activity_desc || 'No recent activity'}
          </p>

          {/* Syscall & Execution Details */}
          <div className="grid grid-cols-2 gap-1.5 text-[10px] font-mono pt-1.5 border-t border-border/40">
            <div className="truncate">
              <span className="text-muted-foreground/80">Syscall: </span>
              <span className="text-foreground font-medium">{fmt(service.last_syscall, 'sys_read')}</span>
            </div>
            <div className="truncate">
              <span className="text-muted-foreground/80">Binary: </span>
              <span className="text-foreground font-medium">
                {fmt(service.last_binary, 'gunicorn').split('/').pop()}
              </span>
            </div>
            {service.last_target && (
              <div className="col-span-2 truncate">
                <span className="text-muted-foreground/80">Target: </span>
                <span className={`font-medium ${isThreat ? 'text-red-300' : 'text-foreground'}`}>
                  {service.last_target}
                </span>
              </div>
            )}
          </div>
        </div>

        {/* Anomaly Score Bar */}
        <div className="mb-3 px-1">
          <div className="flex justify-between text-[10px] text-muted-foreground mb-1">
            <span>ML Anomaly Score</span>
            <span className="font-mono">
              {scoreCalibrated && score !== null ? `${score.toFixed(3)} / 1.000` : 'Baseline warm-up'}
            </span>
          </div>
          <div className="w-full bg-muted rounded-full h-1.5 overflow-hidden relative">
            <div
              className={`h-full transition-all duration-500 ${
                scoreCalibrated && score !== null && score >= threshold
                  ? 'bg-red-500'
                  :                   scoreCalibrated && score !== null && score >= threshold * 0.8
                  ? 'bg-amber-400'
                  : 'bg-emerald-500'
              }`}
              style={{ width: `${scorePct}%` }}
            />
            {/* Threshold line follows the active detector calibration. */}
            <div
              className="absolute top-0 bottom-0 w-0.5 bg-red-400/80 z-10"
              style={{ left: `${threshold * 100}%` }}
              title={`Threshold: ${threshold.toFixed(3)}`}
            />
          </div>
        </div>

        {/* MAPE-K Autonomic Response Banner */}
        {service.mapek_phase && service.mapek_phase !== 'Normal Monitoring' && (
          <div className="mb-3 px-2.5 py-1.5 rounded bg-secondary/80 border border-secondary text-[11px] flex items-center gap-1.5 text-foreground font-medium animate-pulse">
            <ShieldAlert className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            <span className="truncate">{service.mapek_phase}</span>
          </div>
        )}
      </div>

      {/* Footer Metrics */}
      <div className="text-[11px] text-muted-foreground space-y-1 pt-2.5 border-t border-border/50">
        <div className="flex justify-between">
          <span>Uptime:</span>
          <span className="text-foreground font-mono">{fmt(service.uptime_seconds, '—')}</span>
        </div>
        <div className="flex justify-between">
          <span>Reqs / Latency:</span>
          <span className="text-foreground font-mono">
            {fmt(service.request_count, '—')} &middot; {fmt(service.avg_latency_ms, '—')}
          </span>
        </div>
      </div>
    </div>
  );
}

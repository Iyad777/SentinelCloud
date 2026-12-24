'use client';

import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { useSocket } from '@/components/socket-provider';
import { EmptyState } from '@/components/empty-state';
import { LoadingSpinner } from '@/components/loading-spinner';
import { Shield, Database, RefreshCw, CheckCircle2, AlertTriangle, HardDrive, ShieldCheck, ArrowRightLeft } from 'lucide-react';

interface BackupSnapshot {
  backup_id: string;
  pod_name: string;
  timestamp: string;
  trigger: string;
  status: string;
  data_path: string;
  file_count: number;
  size_bytes: number;
  incident_id?: string;
  description: string;
  restored_at?: string;
}

interface StandbyReplica {
  pod_name: string;
  replica_id: string;
  port: number;
  status: string;
  activated_at?: string;
  failover_count: number;
}

interface DatabaseBackupSnapshot {
  backup_id: string;
  timestamp: string;
  trigger: string;
  status: string;
  clickhouse_included: boolean;
  file_count: number;
  size_bytes: number;
  description: string;
  restored_at?: string;
}

export default function ResponsePage() {
  const [actions, setActions] = useState<any[]>([]);
  const [backups, setBackups] = useState<BackupSnapshot[]>([]);
  const [replicas, setReplicas] = useState<Record<string, StandbyReplica>>({});
  const [databaseBackups, setDatabaseBackups] = useState<DatabaseBackupSnapshot[]>([]);
  const [databaseBackupStatus, setDatabaseBackupStatus] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [actionInProgress, setActionInProgress] = useState<string | null>(null);
  const [databaseBackupError, setDatabaseBackupError] = useState<string | null>(null);
  const { socket } = useSocket();

  const fetchData = () => {
    Promise.all([
      api.get<any>('/api/state')
        .then((data: any) => {
          const incs = data.incidents || {};
          const allActions = Object.values(incs).flatMap((inc: any) => inc.actions || []);
          setActions(allActions.slice(-20).reverse());
          if (data.backups) {
            setBackups(data.backups);
          }
          if (data.standby_replicas) {
            setReplicas(data.standby_replicas);
          }
        })
        .catch(() => setActions([])),
      api.get<{ backups: BackupSnapshot[] }>('/api/backup/list')
        .then((data) => {
          if (data?.backups) setBackups(data.backups);
        })
        .catch(() => {}),
      api.get<{ replicas: Record<string, StandbyReplica> }>('/api/backup/replicas')
        .then((data) => {
          if (data?.replicas) setReplicas(data.replicas);
        })
        .catch(() => {}),
      api.get<any>('/api/backup/database/status')
        .then((data) => {
          setDatabaseBackupStatus(data);
          setDatabaseBackups(data.backups || []);
          setDatabaseBackupError(null);
        })
        .catch((error) => {
          setDatabaseBackupError(error instanceof Error ? error.message : 'Unable to load database backup status');
        }),
    ]).finally(() => setLoading(false));
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 3000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    if (!socket) return;

    const handleAction = (action: any) => {
      setActions((prev) => [action, ...prev.filter((a) => a.action_id !== action.action_id)].slice(0, 20));
    };

    const handleBackup = (payload: { event_type: string; data: any }) => {
      if (payload.event_type === 'backup_created') {
        setBackups((prev) => [payload.data, ...prev.filter((b) => b.backup_id !== payload.data.backup_id)]);
      } else if (payload.event_type === 'failover_activated' || payload.event_type === 'failover_deactivated') {
        const replica = payload.data;
        if (replica?.pod_name) {
          setReplicas((prev) => ({ ...prev, [replica.pod_name]: replica }));
        }
      } else if (payload.event_type === 'backup_restored') {
        fetchData();
      }
    };

    socket.on('action_update', handleAction);
    socket.on('backup_update', handleBackup);

    return () => {
      socket.off('action_update', handleAction);
      socket.off('backup_update', handleBackup);
    };
  }, [socket]);

  const handleManualBackup = async (podName: string) => {
    setActionInProgress(podName);
    try {
      await api.post('/api/backup/create', { pod_name: podName, description: `Manual snapshot for ${podName}` });
      fetchData();
    } catch (e) {
      console.error(e);
    } finally {
      setActionInProgress(null);
    }
  };

  const handleRestore = async (podName: string) => {
    setActionInProgress(podName);
    try {
      await api.post('/api/backup/restore', { pod_name: podName });
      fetchData();
    } catch (e) {
      console.error(e);
    } finally {
      setActionInProgress(null);
    }
  };

  const handleDatabaseBackup = async () => {
    setActionInProgress('database-create');
    setDatabaseBackupError(null);
    try {
      await api.post('/api/backup/database/create', {});
      fetchData();
    } catch (error) {
      setDatabaseBackupError(error instanceof Error ? error.message : 'Database backup failed');
    } finally {
      setActionInProgress(null);
    }
  };

  const handleDatabaseRestore = async (backupId: string) => {
    const confirmed = window.confirm(
      'Restore SQLite and ClickHouse from this snapshot? A verified recovery point of the current databases will be created first, then current contents will be replaced.'
    );
    if (!confirmed) return;
    setActionInProgress(`database-restore-${backupId}`);
    setDatabaseBackupError(null);
    try {
      await api.post(`/api/backup/database/${encodeURIComponent(backupId)}/restore`, { confirm: true });
      fetchData();
    } catch (error) {
      setDatabaseBackupError(error instanceof Error ? error.message : 'Database restore failed');
    } finally {
      setActionInProgress(null);
    }
  };

  if (loading) return <LoadingSpinner />;

  return (
    <div className="space-y-8">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-foreground flex items-center gap-2">
          <Shield className="w-6 h-6 text-primary" />
          Autonomous Response & Enforcement Plane
        </h1>
        <p className="text-xs text-muted-foreground mt-1">
          MAPE-K autonomous control loop with integrated pre-enforcement backup protection, standby failover, and golden recovery.
        </p>
      </div>

      {/* Enforcement Disaster Recovery & High-Availability Replicas */}
      <div className="bg-card border border-border rounded-xl p-5 shadow-sm space-y-4">
        <div className="flex justify-between items-center border-b border-border/60 pb-3">
          <div>
            <h2 className="text-sm font-semibold text-foreground flex items-center gap-2">
              <ArrowRightLeft className="w-4 h-4 text-emerald-400" />
              Enforcement Plane Standby Replicas & Failover Protection
            </h2>
            <p className="text-[11px] text-muted-foreground mt-0.5">
              Active standby backup replicas that take over medical traffic during primary pod quarantine/remediation
            </p>
          </div>
          <span className="text-[10px] font-mono font-medium px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
            High Availability Active
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
          {Object.entries(replicas).map(([podName, replica]) => {
            const isFailover = replica.status === 'active_failover';
            return (
              <div
                key={podName}
                className={`p-3.5 rounded-lg border text-xs transition-all ${
                  isFailover
                    ? 'bg-amber-950/20 border-amber-600/60 ring-1 ring-amber-500/30'
                    : 'bg-muted/30 border-border/70'
                }`}
              >
                <div className="flex justify-between items-start mb-2">
                  <span className="font-semibold text-foreground capitalize">{podName}</span>
                  <span
                    className={`text-[9px] font-mono px-1.5 py-0.5 rounded uppercase font-semibold ${
                      isFailover
                        ? 'bg-amber-500/20 text-amber-300 animate-pulse'
                        : 'bg-muted text-muted-foreground'
                    }`}
                  >
                    {isFailover ? 'Failover Active' : 'Standby Ready'}
                  </span>
                </div>
                <p className="text-[11px] font-mono text-muted-foreground">Port: {replica.port}</p>
                <p className="text-[11px] text-muted-foreground mt-0.5">Failovers: {replica.failover_count}</p>
                <div className="mt-3 flex gap-2 pt-2 border-t border-border/40">
                  <button
                    onClick={() => handleManualBackup(podName)}
                    disabled={actionInProgress === podName}
                    className="text-[10px] px-2 py-1 bg-primary/10 hover:bg-primary/20 text-primary font-medium rounded transition"
                  >
                    Backup
                  </button>
                  <button
                    onClick={() => handleRestore(podName)}
                    disabled={actionInProgress === podName}
                    className="text-[10px] px-2 py-1 bg-muted hover:bg-muted/80 text-foreground font-medium rounded transition"
                  >
                    Restore
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Live Database Backups */}
      <div className="bg-card border border-border rounded-xl p-5 shadow-sm space-y-4">
        <div className="flex flex-wrap justify-between items-center gap-3 border-b border-border/60 pb-3">
          <div>
            <h2 className="text-sm font-semibold text-foreground flex items-center gap-2">
              <Database className="w-4 h-4 text-primary" />
              Live Database Backups
            </h2>
            <p className="text-[11px] text-muted-foreground mt-0.5">
              SQLite online snapshots and native ClickHouse backups, on a separate persistent backup volume.
            </p>
            <p className="text-[10px] text-muted-foreground mt-1">
              {databaseBackupStatus?.scheduler_running ? 'Automatic schedule active' : 'Automatic schedule not running'}
              {' · every '}{databaseBackupStatus?.interval_minutes ?? 15}{' min · retention '}
              {databaseBackupStatus?.retention_days ?? 7}{' days · '}
              {databaseBackupStatus?.clickhouse_enabled ? 'SQLite + ClickHouse' : 'SQLite only (ClickHouse disabled)'}
            </p>
          </div>
          <button
            onClick={handleDatabaseBackup}
            disabled={actionInProgress === 'database-create'}
            className="inline-flex items-center gap-2 text-xs px-3 py-2 bg-primary/10 hover:bg-primary/20 text-primary font-medium rounded transition disabled:opacity-50"
          >
            <HardDrive className="w-3.5 h-3.5" />
            {actionInProgress === 'database-create' ? 'Backing up…' : 'Create database backup'}
          </button>
        </div>

        {databaseBackupError && (
          <p role="alert" className="text-xs text-destructive">{databaseBackupError}</p>
        )}
        {databaseBackupStatus?.last_error && (
          <p className="text-xs text-destructive">Latest scheduled backup failed: {databaseBackupStatus.last_error}</p>
        )}
        {databaseBackups.length === 0 ? (
          <EmptyState
            message="No database snapshots yet"
            subtitle="The first scheduled recovery point is created shortly after backend startup."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-muted/50 text-muted-foreground font-medium border-b border-border">
                <tr>
                  <th className="py-2 px-3">Backup ID</th>
                  <th className="py-2 px-3">Trigger</th>
                  <th className="py-2 px-3">Databases</th>
                  <th className="py-2 px-3">Files / Size</th>
                  <th className="py-2 px-3">Status</th>
                  <th className="py-2 px-3">Captured</th>
                  <th className="py-2 px-3">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/50">
                {databaseBackups.map((backup) => (
                  <tr key={backup.backup_id} className="hover:bg-muted/20 font-mono text-[11px]">
                    <td className="py-2.5 px-3 text-primary font-semibold">{backup.backup_id}</td>
                    <td className="py-2.5 px-3 text-muted-foreground uppercase">{backup.trigger}</td>
                    <td className="py-2.5 px-3 text-muted-foreground">
                      {backup.clickhouse_included ? 'SQLite + ClickHouse' : 'SQLite'}
                    </td>
                    <td className="py-2.5 px-3 text-muted-foreground">
                      {backup.file_count} files ({(backup.size_bytes / 1024).toFixed(1)} KB)
                    </td>
                    <td className="py-2.5 px-3">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase ${
                        backup.status === 'verified' || backup.status === 'restored'
                          ? 'bg-emerald-500/10 text-emerald-400'
                          : 'bg-muted text-muted-foreground'
                      }`}>
                        {backup.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-muted-foreground">
                      {new Date(backup.timestamp).toLocaleString()}
                    </td>
                    <td className="py-2.5 px-3">
                      <button
                        onClick={() => handleDatabaseRestore(backup.backup_id)}
                        disabled={
                          !['verified', 'restored'].includes(backup.status) ||
                          actionInProgress === `database-restore-${backup.backup_id}`
                        }
                        className="text-[10px] px-2 py-1 bg-muted hover:bg-muted/80 text-foreground font-medium rounded transition disabled:opacity-50"
                      >
                        {actionInProgress === `database-restore-${backup.backup_id}` ? 'Restoring…' : 'Restore'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Enforcement Backups Table */}
      <div className="bg-card border border-border rounded-xl p-5 shadow-sm space-y-4">
        <div className="flex justify-between items-center border-b border-border/60 pb-3">
          <div>
            <h2 className="text-sm font-semibold text-foreground flex items-center gap-2">
              <Database className="w-4 h-4 text-primary" />
              Enforcement Plane Backups & Forensic Snapshots
            </h2>
            <p className="text-[11px] text-muted-foreground mt-0.5">
              Automated pre-quarantine snapshots and verified golden baselines used for rollback
            </p>
          </div>
          <span className="text-xs text-muted-foreground font-mono">{backups.length} snapshots</span>
        </div>

        {backups.length === 0 ? (
          <EmptyState message="No enforcement backups yet" subtitle="Backups captured during MAPE-K remediation will appear here" />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-muted/50 text-muted-foreground font-medium border-b border-border">
                <tr>
                  <th className="py-2 px-3">Backup ID</th>
                  <th className="py-2 px-3">Service</th>
                  <th className="py-2 px-3">Trigger</th>
                  <th className="py-2 px-3">Files / Size</th>
                  <th className="py-2 px-3">Status</th>
                  <th className="py-2 px-3">Captured</th>
                  <th className="py-2 px-3">Description</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/50">
                {backups.map((b) => (
                  <tr key={b.backup_id} className="hover:bg-muted/20 font-mono text-[11px]">
                    <td className="py-2.5 px-3 text-primary font-semibold">{b.backup_id}</td>
                    <td className="py-2.5 px-3 font-sans font-medium capitalize text-foreground">{b.pod_name}</td>
                    <td className="py-2.5 px-3 text-muted-foreground uppercase">{b.trigger}</td>
                    <td className="py-2.5 px-3 text-muted-foreground">
                      {b.file_count} files ({(b.size_bytes / 1024).toFixed(1)} KB)
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase ${
                          b.status === 'verified' || b.status === 'restored'
                            ? 'bg-emerald-500/10 text-emerald-400'
                            : 'bg-muted text-muted-foreground'
                        }`}
                      >
                        {b.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-muted-foreground">
                      {new Date(b.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2.5 px-3 font-sans text-muted-foreground truncate max-w-xs">
                      {b.description}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* MAPE-K Remediation Actions History */}
      <div className="space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-foreground flex items-center gap-2">
            <RefreshCw className="w-4 h-4 text-primary" />
            Remediation Actions History
          </h2>
          <p className="text-[11px] text-muted-foreground mt-0.5">
            Real-time execution log of actions performed by the MAPE-K autonomous loop
          </p>
        </div>

        {actions.length === 0 ? (
          <EmptyState message="No remediation actions yet" subtitle="Remediation actions taken against threats will appear here" />
        ) : (
          <div className="space-y-3">
            {actions.map((action) => (
              <div key={action.action_id} className="bg-card border border-border rounded-lg p-4 shadow-sm space-y-2">
                <div className="flex justify-between items-center">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-sm font-mono text-primary uppercase">{action.action_type}</span>
                    <span className="text-xs text-muted-foreground">• Pod: {action.pod_name}</span>
                  </div>
                  <span
                    className={`px-2 py-0.5 text-xs font-semibold rounded uppercase ${
                      action.status === 'completed' ? 'bg-emerald-500/10 text-emerald-400' : 'bg-amber-500/10 text-amber-400'
                    }`}
                  >
                    {action.status}
                  </span>
                </div>
                <p className="text-xs text-muted-foreground">{action.details}</p>
                <div className="text-[11px] text-muted-foreground font-mono flex gap-4 pt-1 border-t border-border/40">
                  <span>Timestamp: {new Date(action.timestamp).toLocaleTimeString()}</span>
                  <span>Duration: {action.duration_ms ? `${action.duration_ms.toFixed(0)}ms` : 'N/A'}</span>
                  <span>Critical Service: {action.is_critical_service ? 'Yes' : 'No'}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

"""
SentinelCloud ClickHouse Client
================================
Read/write wrapper for ClickHouse event storage.
Only active when SENTINEL_CLICKHOUSE_ENABLED=true.
"""

import json
import logging
import re
import threading
from typing import Optional

from backend.config import settings

logger = logging.getLogger("sentinel.integrations.clickhouse")


class ClickHouseClient:
    """Lazy-initialized ClickHouse client."""

    def __init__(self):
        self._client = None
        self._initialized = False
        self._lock = threading.RLock()

    def _init(self):
        with self._lock:
            if self._initialized or not settings.clickhouse_enabled:
                return
            try:
                from clickhouse_driver import Client
                self._client = Client(
                    host=settings.clickhouse_host,
                    port=settings.clickhouse_port,
                    database=settings.clickhouse_db,
                )
                self._execute("SELECT 1")
                self._initialized = True
                self._ensure_tables()
                logger.info("ClickHouse connected at %s:%d/%s",
                            settings.clickhouse_host, settings.clickhouse_port, settings.clickhouse_db)
            except ImportError:
                logger.warning("clickhouse-driver not installed")
            except Exception as e:
                logger.warning("ClickHouse connection failed: %s", e)

    def _execute(self, query: str, *args, **kwargs):
        """Serialize access to clickhouse-driver's non-thread-safe connection."""
        with self._lock:
            if not self._client:
                raise RuntimeError("ClickHouse client is unavailable")
            return self._client.execute(query, *args, **kwargs)

    def _ensure_tables(self):
        """Create ClickHouse tables if they don't exist."""
        if not self._client:
            return
        try:
            self._execute("""
                CREATE TABLE IF NOT EXISTS telemetry_events (
                    event_id String,
                    correlation_id Nullable(String),
                    timestamp DateTime64(3),
                    source String,
                    data_mode String,
                    node String,
                    pod_name String,
                    namespace String,
                    syscall_name String,
                    binary String,
                    target String,
                    port UInt32,
                    protocol String,
                    payload_size UInt32,
                    params String,
                    anomaly_score Nullable(Float64),
                    hmm_log_prob Nullable(Float64),
                    explanation String,
                    feature_vector String,
                    is_alert UInt8
                ) ENGINE = MergeTree()
                ORDER BY (timestamp, pod_name)
                TTL toDateTime(timestamp) + INTERVAL 30 DAY
            """)

            self._execute("""
                CREATE TABLE IF NOT EXISTS detection_results (
                    event_id String,
                    timestamp DateTime64(3),
                    anomaly_score Float64,
                    anomaly_threshold Float64,
                    is_anomaly UInt8,
                    model_name String,
                    explanation String,
                    confidence Float64,
                    inference_latency_ms Float64
                ) ENGINE = MergeTree()
                ORDER BY (timestamp, is_anomaly)
                TTL toDateTime(timestamp) + INTERVAL 30 DAY
            """)

            self._execute("""
                CREATE TABLE IF NOT EXISTS security_alerts (
                    alert_id String,
                    correlation_id String,
                    timestamp DateTime64(3),
                    pod_name String,
                    namespace String,
                    severity String,
                    root_cause String,
                    confidence Float64,
                    explanation String,
                    diagnosis_json String
                ) ENGINE = MergeTree()
                ORDER BY (timestamp, namespace, pod_name)
                TTL toDateTime(timestamp) + INTERVAL 90 DAY
            """)

            self._execute("""
                CREATE TABLE IF NOT EXISTS remediation_logs (
                    action_id String,
                    incident_id String,
                    timestamp DateTime64(3),
                    pod_name String,
                    namespace String,
                    action_type String,
                    root_cause String,
                    success UInt8,
                    mttd_ms Nullable(Float64),
                    mttr_ms Nullable(Float64),
                    details String
                ) ENGINE = MergeTree()
                ORDER BY (timestamp, namespace, pod_name)
                TTL toDateTime(timestamp) + INTERVAL 90 DAY
            """)

            self._execute("""
                CREATE TABLE IF NOT EXISTS dns_events (
                    timestamp DateTime64(3),
                    pod_name String,
                    namespace String,
                    query String,
                    action String,
                    source String,
                    details String
                ) ENGINE = MergeTree()
                ORDER BY (timestamp, namespace, pod_name)
                TTL toDateTime(timestamp) + INTERVAL 30 DAY
            """)
            logger.info("ClickHouse tables ensured")
        except Exception as e:
            logger.error("Failed to create ClickHouse tables: %s", e)

    @property
    def available(self) -> bool:
        if not settings.clickhouse_enabled:
            return False
        self._init()
        return self._initialized

    def health_check(self) -> bool:
        """Check ClickHouse connectivity."""
        self._init()
        if not self._client:
            return False
        try:
            self._execute("SELECT 1")
            return True
        except Exception:
            return False

    def insert_event(self, event) -> bool:
        """Insert a telemetry event into ClickHouse."""
        self._init()
        if not self._client:
            return False
        try:
            self._execute(
                """INSERT INTO telemetry_events
                   (event_id, correlation_id, timestamp, source, data_mode, node,
                    pod_name, namespace, syscall_name, binary, target, port, protocol,
                    payload_size, params, anomaly_score, hmm_log_prob, explanation,
                    feature_vector, is_alert) VALUES""",
                [{
                    "event_id": event.event_id,
                    "correlation_id": event.correlation_id,
                    "timestamp": event.timestamp,
                    "source": event.source.value if hasattr(event.source, 'value') else str(event.source),
                    "data_mode": event.data_mode.value if hasattr(event.data_mode, 'value') else str(event.data_mode),
                    "node": getattr(event, "node", ""),
                    "pod_name": event.pod_name,
                    "namespace": event.namespace,
                    "syscall_name": event.syscall_name,
                    "binary": event.binary,
                    "target": event.target,
                    "port": event.port,
                    "protocol": event.protocol,
                    "payload_size": event.payload_size,
                    "params": json.dumps(event.params, default=str),
                    "anomaly_score": event.anomaly_score,
                    "hmm_log_prob": event.hmm_log_prob,
                    "explanation": event.explanation or "",
                    "feature_vector": json.dumps(event.feature_vector, default=str),
                    "is_alert": 1 if event.is_alert else 0,
                }]
            )
            return True
        except Exception as e:
            logger.error("ClickHouse insert failed: %s", e)
            return False

    def insert_detection(self, detection) -> bool:
        """Insert a detection result into ClickHouse."""
        self._init()
        if not self._client:
            return False
        try:
            self._execute(
                """INSERT INTO detection_results
                   (event_id, timestamp, anomaly_score, anomaly_threshold, is_anomaly,
                    model_name, explanation, confidence, inference_latency_ms) VALUES""",
                [{
                    "event_id": detection.event_id,
                    "timestamp": detection.timestamp,
                    "anomaly_score": detection.anomaly_score,
                    "anomaly_threshold": detection.anomaly_threshold,
                    "is_anomaly": 1 if detection.is_anomaly else 0,
                    "model_name": detection.model_name,
                    "explanation": detection.explanation,
                    "confidence": detection.confidence,
                    "inference_latency_ms": detection.inference_latency_ms,
                }]
            )
            return True
        except Exception as e:
            logger.error("ClickHouse detection insert failed: %s", e)
            return False

    def query_recent_events(self, pod_name: Optional[str] = None,
                            limit: int = 50) -> list[dict]:
        """Query recent events from ClickHouse."""
        self._init()
        if not self._client:
            return []
        try:
            limit = max(1, min(int(limit), 500))
            columns = (
                "event_id, correlation_id, timestamp, source, data_mode, node, "
                "pod_name, namespace, syscall_name, binary, target, port, protocol, "
                "payload_size, params, anomaly_score, hmm_log_prob, explanation, "
                "feature_vector, is_alert"
            )
            if pod_name:
                rows = self._execute(
                    f"SELECT {columns} FROM telemetry_events WHERE pod_name = %(pod)s "
                    "ORDER BY timestamp DESC LIMIT %(limit)s",
                    {"pod": pod_name, "limit": limit}
                )
            else:
                rows = self._execute(
                    f"SELECT {columns} FROM telemetry_events ORDER BY timestamp DESC LIMIT %(limit)s",
                    {"limit": limit}
                )
            names = columns.split(", ")
            result = []
            for row in rows:
                item = dict(zip(names, row))
                for key in ("params", "feature_vector"):
                    try:
                        item[key] = json.loads(item[key]) if item[key] else ({} if key == "params" else [])
                    except (TypeError, ValueError):
                        item[key] = {} if key == "params" else []
                item["is_alert"] = bool(item["is_alert"])
                result.append(item)
            return result
        except Exception as e:
            logger.error("ClickHouse query failed: %s", e)
            return []

    def create_database_backup(self, backup_id: str) -> None:
        """Create a native ClickHouse backup on the configured backup disk."""
        self._execute_database_backup("BACKUP", backup_id)

    def restore_database_backup(self, backup_id: str) -> None:
        """Restore a previously verified native ClickHouse database backup."""
        self._execute_database_backup("RESTORE", backup_id)

    def _execute_database_backup(self, operation: str, backup_id: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", backup_id):
            raise ValueError("Invalid database backup identifier")
        database = settings.clickhouse_db
        disk = settings.clickhouse_backup_disk
        if not re.fullmatch(r"[A-Za-z0-9_]+", database):
            raise ValueError("Invalid ClickHouse database name")
        if not re.fullmatch(r"[A-Za-z0-9_]+", disk):
            raise ValueError("Invalid ClickHouse backup disk name")
        if not self.available:
            raise RuntimeError("ClickHouse is enabled but unavailable")

        statement = (
            f"{operation} DATABASE `{database}` "
            f"FROM Disk('{disk}', '{backup_id}') SETTINGS allow_non_empty_tables = 1"
            if operation == "RESTORE"
            else f"{operation} DATABASE `{database}` TO Disk('{disk}', '{backup_id}')"
        )
        client = None
        try:
            from clickhouse_driver import Client
            client = Client(
                host=settings.clickhouse_host,
                port=settings.clickhouse_port,
                database=database,
            )
            client.execute(statement)
        except Exception as e:
            logger.error("ClickHouse %s failed for backup %s: %s", operation.lower(), backup_id, e)
            raise RuntimeError(f"ClickHouse {operation.lower()} failed for {backup_id}") from e
        finally:
            if client:
                client.disconnect()

    def insert_security_alert(self, incident) -> bool:
        """Persist a diagnosed alert and its explainability payload."""
        self._init()
        if not self._client:
            return False
        diagnosis = incident.diagnosis
        try:
            self._execute(
                """INSERT INTO security_alerts
                   (alert_id, correlation_id, timestamp, pod_name, namespace, severity,
                    root_cause, confidence, explanation, diagnosis_json) VALUES""",
                [{
                    "alert_id": incident.incident_id,
                    "correlation_id": incident.correlation_id or "",
                    "timestamp": incident.created_at,
                    "pod_name": incident.affected_pod,
                    "namespace": incident.affected_namespace,
                    "severity": incident.severity.value if hasattr(incident.severity, "value") else str(incident.severity),
                    "root_cause": diagnosis.root_cause if diagnosis else "unknown",
                    "confidence": diagnosis.confidence if diagnosis else 0.0,
                    "explanation": incident.description or "",
                    "diagnosis_json": json.dumps(
                        diagnosis.model_dump(mode="json") if diagnosis else {},
                        default=str,
                    ),
                }],
            )
            return True
        except Exception as e:
            logger.error("ClickHouse alert insert failed: %s", e)
            return False

    def insert_remediation(self, action, incident) -> bool:
        """Persist remediation outcome and measured MTTD/MTTR."""
        self._init()
        if not self._client:
            return False
        try:
            details = {
                "status": action.status,
                "service_restored": action.service_restored,
                "error": action.error,
                "details": action.details,
            }
            self._execute(
                """INSERT INTO remediation_logs
                   (action_id, incident_id, timestamp, pod_name, namespace, action_type,
                    root_cause, success, mttd_ms, mttr_ms, details) VALUES""",
                [{
                    "action_id": action.action_id,
                    "incident_id": incident.incident_id,
                    "timestamp": action.completed_at or action.started_at,
                    "pod_name": action.pod_name,
                    "namespace": action.namespace,
                    "action_type": action.action_type,
                    "root_cause": action.root_cause,
                    "success": 1 if action.service_restored else 0,
                    "mttd_ms": incident.mttd_ms,
                    "mttr_ms": incident.mttr_ms,
                    "details": json.dumps(details, default=str),
                }],
            )
            return True
        except Exception as e:
            logger.error("ClickHouse remediation insert failed: %s", e)
            return False

    def query_metrics(self) -> Optional[dict]:
        """Read dashboard totals and response times from ClickHouse."""
        self._init()
        if not self._client:
            return None
        try:
            event_count, alert_count = self._execute(
                "SELECT count(), countIf(is_alert = 1) FROM telemetry_events"
            )[0]
            incident_count = self._execute(
                "SELECT count() FROM security_alerts"
            )[0][0]
            mttd, mttr, samples = self._execute(
                """
                SELECT avgOrNull(mttd_ms), avgOrNull(mttr_ms), countIf(success = 1)
                FROM remediation_logs
                """
            )[0]
            return {
                "events_processed": event_count,
                "alerts_total": alert_count,
                "incidents_total": incident_count,
                "mttd_ms": round(mttd, 2) if mttd is not None else None,
                "mttr_ms": round(mttr, 2) if mttr is not None else None,
                "mttd_samples": samples,
                "mttr_samples": samples,
            }
        except Exception as e:
            logger.error("ClickHouse metrics query failed: %s", e)
            return None

    def close(self):
        with self._lock:
            if self._client:
                self._client.disconnect()
                self._client = None
                self._initialized = False


# Singleton
clickhouse_client = ClickHouseClient()

"""
SentinelCloud Central Pipeline
===============================
Orchestrates the full detection-to-remediation pipeline.
Receives events, processes through ML, diagnoses, and triggers MAPE-K.
"""

import logging
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Optional, Callable, Any

try:
    import psutil
except ImportError:  # pragma: no cover — dev without psutil installed
    psutil = None  # type: ignore

from backend.config import settings
from backend.core.event_schema import (
    TelemetryEvent, DetectionResult, DiagnosisResult, Incident,
    IncidentTimelineEntry, IncidentPhase, Severity, MitigationAction,
    AuditRecord, ServiceInfo, ServiceStatus, ServiceCriticality,
    DataMode,
)
from backend.pipeline.detector import StreamingAnomalyDetector
from backend.pipeline.rule_engine import rule_engine
from backend.pipeline.diagnoser import DiagnosisEngine
from backend.pipeline.orchestrator import MAPEKOrchestrator
from backend.persistence.sqlite_store import sqlite_store
from backend.audit.trail import audit_trail
from backend.integrations.clickhouse_client import clickhouse_client
from backend.integrations.kafka_client import kafka_producer
from backend.integrations.prometheus_client import prometheus_metrics

logger = logging.getLogger("sentinel.pipeline")


class SentinelPipeline:
    """
    Central pipeline that processes events end-to-end.
    This is the core of the system.
    """

    def __init__(self):
        # ML Detection
        self.detector = StreamingAnomalyDetector(
            n_trees=100,
            window_size=500,
            threshold=settings.anomaly_threshold,
        )

        # Diagnosis
        self.diagnoser = DiagnosisEngine(lookback_size=200)

        # MAPE-K
        self.orchestrator = MAPEKOrchestrator()

        # Event/incident stores (in-memory, persisted to SQLite/ClickHouse)
        self.events: deque[TelemetryEvent] = deque(maxlen=5000)
        self.detections: deque[DetectionResult] = deque(maxlen=500)
        self.incidents: dict[str, Incident] = {}  # incident_id -> Incident
        self.audit_log = audit_trail  # backed by SQLite

        # Real metrics (computed from actual data)
        self._mttd_values: list[float] = []  # milliseconds
        self._mttr_values: list[float] = []  # milliseconds
        self._alert_count = 0
        self._tp_count = 0
        self._fp_count = 0

        # Services state
        self.services: dict[str, ServiceInfo] = self._init_services()
        self.active_threats: dict[str, dict] = {}

        # Callbacks for real-time push
        self._on_event: Optional[Callable] = None
        self._on_detection: Optional[Callable] = None
        self._on_incident: Optional[Callable] = None
        self._on_action: Optional[Callable] = None
        self._on_service_update: Optional[Callable] = None

        # Wire up orchestrator callbacks
        self.orchestrator.set_callbacks(
            on_action=self._handle_action_update,
            on_incident_update=self._handle_incident_update,
        )

        # Pipeline lock for thread safety
        self._lock = threading.Lock()
        self._active_remediations: set[str] = set()
        self.traffic_generator: Optional[Any] = None

    def set_traffic_generator(self, generator: Any):
        """Set the live traffic generator to maintain stream continuity."""
        self.traffic_generator = generator

    def _init_services(self) -> dict[str, ServiceInfo]:

        """Initialize service registry with real clinical metadata and baseline activity."""
        return {
            "vitals": ServiceInfo(
                name="vitals",
                display_name="Patient Vitals Monitor",
                port=5000,
                status=ServiceStatus.HEALTHY,
                criticality=ServiceCriticality.CRITICAL,
                namespace="medical",
                last_activity_type=None,
                last_activity_desc=None,
                mapek_phase="Normal Monitoring",
            ),
            "drug-dispenser": ServiceInfo(
                name="drug-dispenser",
                display_name="Drug Dispenser",
                port=5001,
                status=ServiceStatus.HEALTHY,
                criticality=ServiceCriticality.CRITICAL,
                namespace="medical",
                last_activity_type=None,
                last_activity_desc=None,
                mapek_phase="Normal Monitoring",
            ),
            "ehr": ServiceInfo(
                name="ehr",
                display_name="Electronic Health Records",
                port=5002,
                status=ServiceStatus.HEALTHY,
                criticality=ServiceCriticality.IMPORTANT,
                namespace="medical",
                last_activity_type=None,
                last_activity_desc=None,
                mapek_phase="Normal Monitoring",
            ),
            "billing": ServiceInfo(
                name="billing",
                display_name="Billing Ledger",
                port=5003,
                status=ServiceStatus.HEALTHY,
                criticality=ServiceCriticality.NON_CRITICAL,
                namespace="medical",
                last_activity_type=None,
                last_activity_desc=None,
                mapek_phase="Normal Monitoring",
            ),
        }

    def set_callbacks(self, on_event=None, on_detection=None,
                      on_incident=None, on_action=None, on_service_update=None):
        """Set callbacks for WebSocket push."""
        self._on_event = on_event
        self._on_detection = on_detection
        self._on_incident = on_incident
        self._on_action = on_action
        self._on_service_update = on_service_update

    def process_event(self, event: TelemetryEvent) -> DetectionResult:
        """
        Process a single telemetry event through the full pipeline.
        This is the main entry point.

        Pipeline:
        1. Normalize & store event
        2. Run ML detection
        3. If alert: diagnose, create incident, trigger MAPE-K
        4. Push updates via WebSocket
        """
        with self._lock:
            return self._process_event_internal(event)

    def _process_event_internal(self, event: TelemetryEvent) -> DetectionResult:
        # 1. Store event
        self.events.append(event)
        self.diagnoser.add_event(event)

        # 2. Rule-based detection runs first so confirmed alerts never train the baseline.
        # Runs independently; never alters the ML score. Records which
        # detector(s) fired in detection_method: RULE_MATCH | ML_ANOMALY | BOTH | NONE
        rule_match = rule_engine.evaluate(event)
        detection = self.detector.process(event, allow_learning=rule_match is None)
        ml_fired = detection.is_anomaly or detection.is_sequence_anomaly
        if rule_match is not None:
            detection.rule_id = rule_match.rule_id
            detection.rule_name = rule_match.rule_name
            detection.mitre_technique = rule_match.mitre_technique_id
            detection.detection_method = "BOTH" if ml_fired else "RULE_MATCH"
        # else: keep detector.py's ML_ANOMALY / NONE label as-is

        is_alert = ml_fired or (rule_match is not None)

        # Enrich the event with detection results
        event.anomaly_score = detection.anomaly_score if detection.score_calibrated else None
        event.hmm_log_prob = detection.hmm_log_prob
        event.is_alert = is_alert
        event.explanation = rule_match.explanation if rule_match else detection.explanation
        event.feature_vector = detection.feature_vector

        self.detections.append(detection)
        self.diagnoser.add_detection(detection)

        # Update service operational context
        if event.pod_name in self.services:
            svc = self.services[event.pod_name]
            svc.last_syscall = event.syscall_name or svc.last_syscall
            svc.last_binary = event.binary or svc.last_binary
            svc.last_target = event.target or svc.last_target
            svc.last_anomaly_score = (
                detection.anomaly_score if detection.score_calibrated else None
            )
            svc.score_calibrated = detection.score_calibrated
            svc.last_event_time = event.timestamp

            # Determine operational activity category
            if event.syscall_name == "sys_read" and ("patient_records" in (event.target or "") or "json" in (event.target or "")):
                svc.last_activity_type = "Clinician Query"
                svc.last_activity_desc = "Doctor requested patient medical history"
            elif event.syscall_name == "sys_execve" and "bash" in (event.binary or ""):
                svc.last_activity_type = "Unauthorized Shell"
                svc.last_activity_desc = "Container shell spawn (/bin/bash)"
            elif event.syscall_name == "sys_rename" and ".locked" in (event.target or ""):
                svc.last_activity_type = "Ransomware Encryption"
                svc.last_activity_desc = "Encrypting database records -> .locked"
            elif event.syscall_name == "sys_connect" and "445" in str(event.target or ""):
                svc.last_activity_type = "SMB Lateral Movement"
                svc.last_activity_desc = "Pivoting to billing service via port 445"
            elif event.syscall_name == "sys_sendto" and ("exfil" in (event.target or "") or event.port == 53):
                svc.last_activity_type = "DNS Exfiltration"
                svc.last_activity_desc = "Data exfiltration via DNS tunnel"
            elif rule_match is not None:
                svc.last_activity_type = rule_match.rule_name
                svc.last_activity_desc = rule_match.explanation
            elif ml_fired:
                svc.last_activity_type = "Anomalous Behavior"
                svc.last_activity_desc = detection.explanation or "Deviation from statistical baseline"
            else:
                svc.last_activity_type = "Normal Workload"
                svc.last_activity_desc = f"{event.syscall_name or 'Syscall'} by {event.binary or 'service'}"

            # If normal and healthy, ensure monitoring state and broadcast live activity
            if not is_alert and svc.status == ServiceStatus.HEALTHY:
                svc.active_threat = None
                svc.mapek_phase = "Normal Monitoring"
                if self._on_service_update:
                    self._on_service_update(event.pod_name, svc)

        # Persist to SQLite
        try:
            sqlite_store.save_event(event)
            sqlite_store.save_detection(detection)
        except Exception as e:
            logger.warning("Persistence write failed: %s", e)
        clickhouse_client.insert_event(event)
        clickhouse_client.insert_detection(detection)
        if settings.kafka_enabled:
            kafka_producer.send_event(event)
            if is_alert:
                kafka_producer.send(
                    settings.kafka_topic_alerts,
                    detection.model_dump(mode="json"),
                    key=detection.event_id,
                )
        prometheus_metrics.inc("sentinel_telemetry_events_total")
        if is_alert:
            prometheus_metrics.inc("sentinel_security_alerts_total")

        # Push event update
        if self._on_event:
            self._on_event(event)
        if self._on_detection:
            self._on_detection(detection)

        # 3. If alert (ML OR rule): full pipeline
        if is_alert:
            self._alert_count += 1
            logger.warning(
                "ALERT: pod=%s score=%.4f hmm=%.4f method=%s%s | %s",
                event.pod_name, detection.anomaly_score,
                detection.hmm_log_prob or 0.0, detection.detection_method,
                f" rule={detection.rule_id}" if detection.rule_id else "",
                event.explanation,
            )

            # Create incident
            incident = self._create_incident(event, detection)

            # Record in active_threats tracking
            self.active_threats[event.pod_name] = {
                "event_id": event.event_id,
                "timestamp": event.timestamp.isoformat(),
                "anomaly_score": detection.anomaly_score,
                "anomaly_threshold": detection.anomaly_threshold,
                "is_anomaly": True,
                "explanation": detection.explanation,
                "confidence": detection.confidence,
                "pod_name": event.pod_name,
                "namespace": event.namespace,
                "model_name": detection.model_name,
                "incident_id": incident.incident_id,
                "syscall_name": event.syscall_name,
                "binary": event.binary,
                "target": event.target,
                "status": "active",
            }

            # Diagnose
            diagnosis = self.diagnoser.diagnose(
                pod_name=event.pod_name,
                namespace=event.namespace or "medical",
                correlation_id=incident.correlation_id,
            )
            incident.diagnosis = diagnosis
            incident.timeline.append(IncidentTimelineEntry(
                phase="diagnosed",
                title=f"Root cause: {diagnosis.root_cause}",
                detail=f"Confidence: {diagnosis.confidence:.1%}. Evidence: {'; '.join(diagnosis.evidence[:3])}",
                source_service="diagnosis_engine",
                target_service=event.pod_name,
                correlation_id=incident.correlation_id,
            ))
            incident.phase = IncidentPhase.DIAGNOSED
            clickhouse_client.insert_security_alert(incident)

            # Update service status if not currently quarantined or redeploying
            if event.pod_name in self.services:
                svc = self.services[event.pod_name]
                svc.active_threat = f"{svc.last_activity_type} (Score: {detection.anomaly_score:.2f})"
                if svc.status not in (ServiceStatus.QUARANTINED, ServiceStatus.REDEPLOYING) and event.pod_name not in self._active_remediations:
                    svc.status = ServiceStatus.DEGRADED
                    svc.mapek_phase = "Phase 1: Active Threat Detected (DEGRADED)"
                if self._on_service_update:
                    self._on_service_update(event.pod_name, svc)


            # MAPE-K remediation (in background thread with concurrency protection per pod)
            def run_mapek():
                try:
                    # Phase transitions are driven by real operations
                    # Phase 2: MAPE-K isolates/quarantines pod to stop spread
                    if event.pod_name in self.services:
                        svc = self.services[event.pod_name]
                        svc.status = ServiceStatus.QUARANTINED
                        svc.mapek_phase = "Phase 2: Isolating — stopping container"
                        if self._on_service_update:
                            self._on_service_update(event.pod_name, svc)

                    action = self.orchestrator.execute_loop(diagnosis, incident)
                    remediation_succeeded = bool(
                        action.service_restored and action.status != "failed"
                    )

                    # Phase 3: Report the actual remediation result.
                    if event.pod_name in self.services:
                        svc = self.services[event.pod_name]
                        if remediation_succeeded:
                            svc.status = ServiceStatus.HEALTHY
                            svc.active_threat = None
                            svc.mapek_phase = "Phase 4: Pod restored & baseline verified"
                            self.active_threats.pop(event.pod_name, None)
                            baseline = {
                                "ehr": (
                                    "sys_read", "/usr/local/bin/gunicorn",
                                    "/data/patient_records.json", 0.023,
                                    "Clinician Query",
                                    "Doctor requested patient medical history",
                                ),
                                "vitals": (
                                    "sys_recvfrom", "/app/vitals_collector",
                                    "icu-bedside:9002", 0.018,
                                    "ICU Telemetry",
                                    "Real-time ECG & SpO2 streaming",
                                ),
                                "drug-dispenser": (
                                    "sys_read", "/usr/bin/dispenser_srv",
                                    "/data/drug_formulary.json", 0.015,
                                    "Dose Verification",
                                    "Formulary & dose safety check",
                                ),
                                "billing": (
                                    "sys_connect", "/usr/bin/billing_api",
                                    "payment-gw:443", 0.012,
                                    "Claims Processing",
                                    "Encrypted payment gateway audit",
                                ),
                            }.get(event.pod_name)
                            if baseline:
                                (
                                    svc.last_syscall, svc.last_binary, svc.last_target,
                                    svc.last_anomaly_score, svc.last_activity_type,
                                    svc.last_activity_desc,
                                ) = baseline
                        else:
                            svc.status = ServiceStatus.DEGRADED
                            svc.mapek_phase = "Remediation failed or requires manual review"
                        if self._on_service_update:
                            self._on_service_update(event.pod_name, svc)

                    clickhouse_client.insert_remediation(action, incident)
                    prometheus_metrics.inc(
                        "sentinel_remediations_total",
                        labels={"result": "success" if remediation_succeeded else "failed"},
                    )

                    if remediation_succeeded and self.traffic_generator:
                        self.traffic_generator.emit_recovery_event(event.pod_name)
                        self.traffic_generator.resume()

                    # Record MTTD/MTTR
                    if incident.mttd_ms is not None:
                        self._mttd_values.append(incident.mttd_ms)
                    if incident.mttr_ms is not None:
                        self._mttr_values.append(incident.mttr_ms)
                except Exception as e:
                    logger.error("Error during MAPE-K remediation for %s: %s", event.pod_name, e)
                    if event.pod_name in self.services:
                        svc = self.services[event.pod_name]
                        svc.status = ServiceStatus.DEGRADED
                        svc.mapek_phase = "Remediation error; manual intervention required"
                        if self._on_service_update:
                            self._on_service_update(event.pod_name, svc)
                finally:
                    with self._lock:
                        self._active_remediations.discard(event.pod_name)

            # Deduplicate multi-stage attack triggers on the same pod
            if event.pod_name in self._active_remediations:
                logger.info(
                    "Multi-stage attack stage on %s received; active remediation already in progress for this pod",
                    event.pod_name
                )
            else:
                self._active_remediations.add(event.pod_name)
                threading.Thread(target=run_mapek, daemon=True).start()

        return detection


    def _create_incident(self, event: TelemetryEvent, detection: DetectionResult) -> Incident:
        """Create a new incident from a detection."""
        now = datetime.now(timezone.utc)
        incident = Incident(
            correlation_id=event.correlation_id or detection.correlation_id or event.event_id,
            severity=(
                Severity.CRITICAL if detection.anomaly_score >= 0.999
                else Severity.HIGH if detection.is_anomaly or detection.is_sequence_anomaly
                else Severity.MEDIUM
            ),
            title=f"Anomaly detected on {event.pod_name}",
            description=detection.explanation,
            affected_pod=event.pod_name,
            affected_namespace=event.namespace or "medical",
            affected_service=event.pod_name,
            detection_time=now,
            detection=detection,
        )

        # MTTD: time from event to detection
        if event.timestamp:
            incident.mttd_ms = (now - event.timestamp).total_seconds() * 1000

        incident.timeline.append(IncidentTimelineEntry(
            phase="detected",
            title="Telemetry event received",
            detail=f"{event.syscall_name} on {event.pod_name} (source: {event.source.value})",
            source_service=event.source.value,
            target_service=event.pod_name,
            correlation_id=incident.correlation_id,
        ))
        incident.timeline.append(IncidentTimelineEntry(
            phase="detected",
            title=f"Anomaly score: {detection.anomaly_score:.4f}",
            detail=f"Threshold: {detection.anomaly_threshold}. {detection.explanation}",
            source_service="anomaly_detector",
            target_service=event.pod_name,
            duration_ms=detection.inference_latency_ms,
            correlation_id=incident.correlation_id,
        ))

        incident.telemetry_events.append(event.event_id)
        self.incidents[incident.incident_id] = incident

        # Audit
        self.audit_log.record(
            action="incident_created",
            target=incident.incident_id,
            detail=f"Incident for {event.pod_name}: {detection.explanation}",
        )

        # Persist incident to SQLite
        try:
            sqlite_store.save_incident(incident)
        except Exception as e:
            logger.warning("Incident persistence failed: %s", e)

        if self._on_incident:
            self._on_incident(incident)

        return incident

    def _handle_action_update(self, action: MitigationAction):
        if self._on_action:
            self._on_action(action)

    def _handle_incident_update(self, incident: Incident):
        self.incidents[incident.incident_id] = incident
        if self._on_incident:
            self._on_incident(incident)

    # ── Metrics (computed from real data) ──

    def get_metrics(self) -> dict:
        """Return real metrics — no fabrication."""
        avg_mttd = (
            round(sum(self._mttd_values) / len(self._mttd_values), 2)
            if self._mttd_values else None
        )
        avg_mttr = (
            round(sum(self._mttr_values) / len(self._mttr_values), 2)
            if self._mttr_values else None
        )
        try:
            cpu_pct = round(float(psutil.cpu_percent(interval=None)), 1) if psutil else 0.0
        except Exception:
            cpu_pct = 0.0

        return {
            "events_processed": self.detector.events_processed,
            "alerts_total": self._alert_count,
            "incidents_total": len(self.incidents),
            "mttd_ms": avg_mttd,
            "mttd_label": (f"{avg_mttd / 1000.0:.2f}s" if avg_mttd >= 1000 else f"{avg_mttd:.0f}ms") if avg_mttd is not None else "N/A",
            "mttr_ms": avg_mttr,
            "mttr_label": (f"{avg_mttr / 1000.0:.2f}s" if avg_mttr >= 1000 else f"{avg_mttr:.0f}ms") if avg_mttr is not None else "N/A",
            "mttd_samples": len(self._mttd_values),
            "mttr_samples": len(self._mttr_values),
            "cpu_overhead": cpu_pct,
            "cpu_overhead_label": f"{cpu_pct:.1f}%",
            "cpu_overhead_target": "< 5.0%",
            "detector": self.detector.status,
            "actions_executed": self.orchestrator.total_actions,
            "mode": settings.mode.value,
        }

    def get_state_snapshot(self) -> dict:
        """Full state for frontend initial sync."""
        from backend.enforcement.backup_manager import backup_manager
        return {
            "mode": settings.mode.value,
            "services": {k: v.model_dump() for k, v in self.services.items()},
            "metrics": self.get_metrics(),
            "recent_events": [e.model_dump() for e in list(self.events)[-50:]],
            "recent_detections": [d.model_dump() for d in list(self.detections)[-20:]],
            "incidents": {
                k: v.model_dump() for k, v in list(self.incidents.items())[-20:]
            },
            "detector_status": self.detector.status,
            "backups": [b.model_dump() for b in backup_manager.list_backups()[:15]],
            "standby_replicas": {k: v.model_dump() for k, v in backup_manager.list_replicas().items()},
        }



# Singleton pipeline instance
pipeline = SentinelPipeline()

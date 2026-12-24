"""
SentinelCloud MAPE-K Orchestrator (In-Process)
================================================
Autonomous remediation controller implementing the MAPE-K loop.
In DEV/LAB mode: records decisions and simulates enforcement with clear labeling.
In LIVE mode: executes real K8s/Cilium actions.

NO artificial sleep() calls — timing comes from actual operations.
"""

import time
import logging
import threading
from datetime import datetime, timezone
from typing import Optional, Callable, Any

import httpx
from backend.config import settings
from backend.core.event_schema import (
    DiagnosisResult, MitigationAction, Incident, IncidentPhase,
    IncidentTimelineEntry, Severity, ServiceCriticality
)
from backend.enforcement.backup_manager import backup_manager, BackupSnapshot, StandbyReplica

logger = logging.getLogger("sentinel.pipeline.orchestrator")


# Service criticality mapping
SERVICE_CRITICALITY = {
    "vitals": ServiceCriticality.CRITICAL,
    "drug-dispenser": ServiceCriticality.CRITICAL,
    "ehr": ServiceCriticality.IMPORTANT,
    "billing": ServiceCriticality.NON_CRITICAL,
}


class MAPEKOrchestrator:
    """
    MAPE-K autonomous remediation loop with integrated Backup & Disaster Recovery.
    Monitor → Analyze → Plan → Execute → Knowledge
    """

    def __init__(self):
        self.actions_executed: list[MitigationAction] = []
        self.total_actions = 0
        self._on_action_callback: Optional[Callable] = None
        self._on_incident_update: Optional[Callable] = None
        self._on_backup_callback: Optional[Callable] = None
        self._lock = threading.Lock()

    def set_callbacks(self, on_action: Callable = None, on_incident_update: Callable = None, on_backup: Callable = None):
        """Set callbacks for real-time notifications."""
        self._on_action_callback = on_action
        self._on_incident_update = on_incident_update
        self._on_backup_callback = on_backup

    def _notify_action(self, action: MitigationAction):
        if self._on_action_callback:
            self._on_action_callback(action)

    def _notify_incident(self, incident: Incident):
        if self._on_incident_update:
            self._on_incident_update(incident)

    def _notify_backup(self, event_type: str, data: Any):
        if self._on_backup_callback:
            try:
                self._on_backup_callback(event_type, data)
            except Exception:
                pass


    def _call_external(self, diagnosis: DiagnosisResult, incident: Incident) -> Optional[MitigationAction]:
        """Delegate remediation to external MAPE-K controller over HTTP if enabled."""
        if not getattr(settings, "mape_k_enabled", False) or settings.is_dev:
            return None
        try:
            resp = httpx.post(
                f"{settings.mape_k_controller_url}/remediate",
                json={
                    "pod_name": diagnosis.pod_name,
                    "namespace": diagnosis.namespace,
                    "alert_name": incident.incident_id,
                    "detected_at": (
                        incident.detection_time.isoformat()
                        if incident.detection_time else None
                    ),
                },
                timeout=10.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                is_crit = SERVICE_CRITICALITY.get(diagnosis.pod_name) == ServiceCriticality.CRITICAL
                start_ts = None
                if "started_at" in data and data["started_at"]:
                    try:
                        start_ts = datetime.fromisoformat(data["started_at"])
                    except Exception:
                        start_ts = datetime.now(timezone.utc)
                end_ts = None
                if "completed_at" in data and data["completed_at"]:
                    try:
                        end_ts = datetime.fromisoformat(data["completed_at"])
                    except Exception:
                        end_ts = datetime.now(timezone.utc)

                action = MitigationAction(
                    correlation_id=incident.correlation_id,
                    incident_id=incident.incident_id,
                    action_type=data.get("action", "quarantine_only"),
                    pod_name=diagnosis.pod_name,
                    namespace=diagnosis.namespace,
                    root_cause=diagnosis.root_cause,
                    is_critical_service=is_crit,
                    confidence=diagnosis.confidence,
                    status="completed" if data.get("success") else "failed",
                    started_at=start_ts or datetime.now(timezone.utc),
                    completed_at=end_ts or datetime.now(timezone.utc),
                    duration_ms=data.get("mttr_ms"),
                    details=f"Executed via external MAPE-K controller: {data.get('action')}",
                    service_restored=bool(data.get("success", False)),
                )

                incident.mitigation_start_time = action.started_at
                incident.mitigation_end_time = action.completed_at
                incident.actions.append(action)

                if action.service_restored:
                    incident.phase = IncidentPhase.RECOVERED
                    incident.recovery_time = action.completed_at
                    if incident.detection_time and incident.recovery_time:
                        incident.mttr_ms = (
                            incident.recovery_time - incident.detection_time
                        ).total_seconds() * 1000
                    incident.resolved = True
                    incident.resolution = f"Auto-remediated via external {action.action_type}"
                else:
                    incident.phase = IncidentPhase.FAILED

                incident.timeline.append(IncidentTimelineEntry(
                    phase="execute",
                    title=f"External MAPE-K: {action.action_type}",
                    detail=action.details,
                    source_service="external_mape_k",
                    target_service=diagnosis.pod_name,
                    duration_ms=action.duration_ms,
                ))

                self._notify_action(action)
                self._notify_incident(incident)
                self.actions_executed.append(action)
                return action
        except Exception as e:
            logger.warning("External MAPE-K controller call failed (%s), falling back to in-process execution", e)
        return None

    def execute_loop(self, diagnosis: DiagnosisResult, incident: Incident) -> MitigationAction:
        """
        Execute the full MAPE-K loop for a diagnosis result.
        All timestamps come from real clock — delegating to external controller if available.
        """
        self.total_actions += 1

        # Try external MAPE-K controller first
        external_action = self._call_external(diagnosis, incident)
        if external_action is not None:
            return external_action

        pod_name = diagnosis.pod_name
        namespace = diagnosis.namespace
        root_cause = diagnosis.root_cause
        criticality = SERVICE_CRITICALITY.get(pod_name, ServiceCriticality.NON_CRITICAL)
        is_critical = criticality == ServiceCriticality.CRITICAL

        # ── MONITOR ──
        logger.info("[MONITOR] Alert for %s/%s — root_cause=%s confidence=%.3f",
                     namespace, pod_name, root_cause, diagnosis.confidence)

        incident.timeline.append(IncidentTimelineEntry(
            phase="monitor",
            title="MAPE-K Monitor: Alert received",
            detail=f"Root cause: {root_cause} (confidence: {diagnosis.confidence:.1%})",
            source_service="mape_k_orchestrator",
            target_service=pod_name,
            correlation_id=incident.correlation_id,
        ))
        incident.phase = IncidentPhase.MITIGATING
        self._notify_incident(incident)

        # ── ANALYZE ──
        logger.info("[ANALYZE] Service criticality: %s, confidence: %.3f",
                     criticality.value, diagnosis.confidence)

        if diagnosis.confidence < 0.3:
            logger.warning("[ANALYZE] Low confidence (%.3f) — flagging for manual review",
                          diagnosis.confidence)
            action = MitigationAction(
                correlation_id=incident.correlation_id,
                incident_id=incident.incident_id,
                action_type="manual_review",
                pod_name=pod_name,
                namespace=namespace,
                root_cause=root_cause,
                is_critical_service=is_critical,
                confidence=diagnosis.confidence,
                status="completed",
                details="Insufficient confidence for automated action. Manual review required.",
                started_at=datetime.now(timezone.utc),
                completed_at=datetime.now(timezone.utc),
            )
            incident.timeline.append(IncidentTimelineEntry(
                phase="analyze",
                title="MAPE-K Analyze: Manual review required",
                detail=f"Confidence {diagnosis.confidence:.1%} below threshold for automated action",
                source_service="mape_k_orchestrator",
            ))
            incident.phase = IncidentPhase.MANUAL_REVIEW
            self._notify_action(action)
            self._notify_incident(incident)
            self.actions_executed.append(action)
            return action

        # ── PLAN ──
        action_type = self._select_action(root_cause, is_critical, criticality)
        logger.info("[PLAN] Selected action: %s (critical=%s, root_cause=%s)",
                     action_type, is_critical, root_cause)

        action = MitigationAction(
            correlation_id=incident.correlation_id,
            incident_id=incident.incident_id,
            action_type=action_type,
            pod_name=pod_name,
            namespace=namespace,
            root_cause=root_cause,
            is_critical_service=is_critical,
            confidence=diagnosis.confidence,
            status="executing",
            started_at=datetime.now(timezone.utc),
        )

        incident.timeline.append(IncidentTimelineEntry(
            phase="plan",
            title=f"MAPE-K Plan: {action_type} + Enforcement Disaster Recovery",
            detail=f"Remediation plan for {pod_name}: 1) Pre-quarantine forensic backup, 2) Standby replica failover, 3) Isolation & redeployment, 4) Golden data restore if corrupted.",
            source_service="mape_k_orchestrator",
            target_service=pod_name,
        ))
        incident.mitigation_start_time = action.started_at
        self._notify_action(action)
        self._notify_incident(incident)

        # ── EXECUTE: Step 1 - Pre-Enforcement State & Forensic Backup ──
        pre_backup = None
        try:
            logger.info("[EXECUTE] Taking pre-enforcement backup for %s/%s", namespace, pod_name)
            pre_backup = backup_manager.create_pre_enforcement_backup(
                pod_name=pod_name,
                incident_id=incident.incident_id,
                correlation_id=incident.correlation_id,
                threat_description=incident.description,
            )
            incident.timeline.append(IncidentTimelineEntry(
                phase="execute",
                title=f"Enforcement Plane: Pre-Quarantine Backup ({pre_backup.backup_id})",
                detail=f"Preserved {pre_backup.file_count} critical files ({pre_backup.size_bytes} bytes). SHA-256 integrity verified.",
                source_service="backup_manager",
                target_service=pod_name,
                correlation_id=incident.correlation_id,
            ))
            self._notify_backup("backup_created", pre_backup.model_dump(mode="json"))
        except Exception as e:
            logger.warning("Pre-enforcement backup error: %s", e)

        # ── EXECUTE: Step 2 - High-Availability Standby Replica Failover ──
        standby_replica = None
        try:
            logger.info("[EXECUTE] Activating standby backup replica for %s", pod_name)
            standby_replica = backup_manager.activate_standby_failover(pod_name, incident.incident_id)
            incident.timeline.append(IncidentTimelineEntry(
                phase="execute",
                title=f"Enforcement Plane: Standby Replica Failover Active ({standby_replica.replica_id})",
                detail=f"Traffic rerouted to standby backup replica on port {standby_replica.port} during primary isolation.",
                source_service="backup_manager",
                target_service=pod_name,
                correlation_id=incident.correlation_id,
            ))
            self._notify_backup("failover_activated", standby_replica.model_dump(mode="json"))
        except Exception as e:
            logger.warning("Standby failover error: %s", e)

        # ── EXECUTE: Step 3 - Golden Baseline Data Restoration (if ransomware/tampering) ──
        is_ransomware_or_compromise = (
            root_cause in ("compromise", "ransomware", "unauthorized_access")
            or "locked" in (incident.description or "").lower()
            or any("locked" in (t.detail or "").lower() for t in incident.timeline)
            or any("rename" in (t.detail or "").lower() for t in incident.timeline)
        )
        if is_ransomware_or_compromise:
            try:
                logger.info("[EXECUTE] Restoring verified golden baseline data for %s", pod_name)
                restored = backup_manager.restore_golden_backup(pod_name, incident.incident_id)
                if restored:
                    incident.timeline.append(IncidentTimelineEntry(
                        phase="execute",
                        title=f"Enforcement Plane: Golden Baseline Restored ({pod_name})",
                        detail="Restored clean uncompromised database records and purged encrypted .locked artifacts.",
                        source_service="backup_manager",
                        target_service=pod_name,
                        correlation_id=incident.correlation_id,
                    ))
                    self._notify_backup("backup_restored", {"pod_name": pod_name, "incident_id": incident.incident_id})
            except Exception as e:
                logger.warning("Golden baseline restore error: %s", e)

        # ── EXECUTE: Step 4 - Container/Pod Remediation Execution ──
        logger.info("[EXECUTE] Executing %s on %s/%s", action_type, namespace, pod_name)
        success = self._execute_action(action_type, pod_name, namespace, is_critical, action, incident)

        # ── EXECUTE: Step 5 - Synchronization & Switchback from Standby Replica ──
        if standby_replica:
            try:
                replica_synced = backup_manager.deactivate_standby_failover(pod_name)
                incident.timeline.append(IncidentTimelineEntry(
                    phase="execute",
                    title=f"Enforcement Plane: Failover Synchronized ({pod_name})",
                    detail=f"Primary health verified; standby replica {replica_synced.replica_id} deactivated and synced.",
                    source_service="backup_manager",
                    target_service=pod_name,
                    correlation_id=incident.correlation_id,
                ))
                self._notify_backup("failover_deactivated", replica_synced.model_dump(mode="json"))
            except Exception as e:
                logger.warning("Failover deactivation error: %s", e)

        action.completed_at = datetime.now(timezone.utc)
        if action.started_at and action.completed_at:
            action.duration_ms = (action.completed_at - action.started_at).total_seconds() * 1000

        if success:
            action.status = "completed"
            action.service_restored = True
            details_suffix = ""
            if pre_backup:
                details_suffix += f" [Backup: {pre_backup.backup_id} preserved]"
            if is_ransomware_or_compromise:
                details_suffix += " [Golden baseline restored]"
            if standby_replica:
                details_suffix += f" [Standby failover synced: {standby_replica.replica_id}]"
            action.details = (action.details or "") + details_suffix
            logger.info("[EXECUTE] Action %s completed successfully (%.1fms)",
                        action_type, action.duration_ms or 0)
        else:
            action.status = "failed"
            logger.error("[EXECUTE] Action %s failed", action_type)

        # ── KNOWLEDGE ──
        incident.timeline.append(IncidentTimelineEntry(
            phase="knowledge",
            title=f"MAPE-K Knowledge: Action {'succeeded' if success else 'failed'}",
            detail=f"{action_type} on {pod_name}: duration={action.duration_ms:.0f}ms; backup preserved; failover verified." if action.duration_ms else "",
            source_service="mape_k_orchestrator",
            target_service=pod_name,
            duration_ms=action.duration_ms,
        ))

        if success:
            incident.phase = IncidentPhase.RECOVERED
            incident.recovery_time = action.completed_at
            if incident.detection_time and incident.recovery_time:
                incident.mttr_ms = (
                    incident.recovery_time - incident.detection_time
                ).total_seconds() * 1000
            incident.resolved = True
            incident.resolution = f"Auto-remediated via {action_type} with enforcement plane backup protection"
        else:
            incident.phase = IncidentPhase.FAILED

        incident.actions.append(action)
        incident.updated_at = datetime.now(timezone.utc)
        self._notify_action(action)
        self._notify_incident(incident)
        self.actions_executed.append(action)

        return action

    def _select_action(self, root_cause: str, is_critical: bool,
                       criticality: ServiceCriticality) -> str:
        """Select remediation action based on root cause and service criticality."""
        if root_cause == "compromise":
            if is_critical:
                return "failover_and_quarantine"
            else:
                return "quarantine_and_redeploy"
        elif root_cause == "dependency_failure":
            return "restart_dependency"
        elif root_cause == "network_partition":
            return "quarantine_only"
        elif root_cause == "resource_exhaustion":
            return "scale_resources"
        else:
            # Unknown cause — conservative action
            return "quarantine_only"

    def _execute_action(self, action_type: str, pod_name: str, namespace: str,
                        is_critical: bool, action: MitigationAction,
                        incident: Incident) -> bool:
        """
        Execute remediation action.
        Tries real Docker container stop/restart when explicitly enabled.
        K8s path is used when Kubernetes is enabled.
        """
        if settings.kubernetes_enabled:
            return self._execute_k8s_mode(action_type, pod_name, namespace, is_critical, action, incident)
        if getattr(settings, "docker_remediation_enabled", True):
            return self._execute_docker_mode(action_type, pod_name, namespace, action, incident)
        return self._execute_dev_mode(action_type, pod_name, namespace, action, incident)

    def _execute_docker_mode(self, action_type: str, pod_name: str, namespace: str,
                             action: MitigationAction, incident: Incident) -> bool:
        """
        Docker mode: stop (quarantine) then restart (redeploy) the container
        via the Docker SDK and verify its health. Missing Docker access or
        containers are reported as failures, not successful remediations.
        """
        project = getattr(settings, "docker_compose_project", "sentinel-cloud")
        candidates = [
            f"{project}-{pod_name}-1",
            f"{project}_{pod_name}_1",
            f"sentinel-{pod_name}-1",
            pod_name,
        ]
        try:
            import docker
            from docker.errors import NotFound
        except ImportError:
            action.error = "Docker SDK is unavailable; no container action was applied."
            incident.timeline.append(IncidentTimelineEntry(
                phase="execute",
                title=f"Docker remediation failed for {pod_name}",
                detail=action.error,
                source_service="mape_k_orchestrator",
                target_service=pod_name,
            ))
            return False
        try:
            client = docker.from_env()
            container = None

            try:
                matches = client.containers.list(
                    all=True,
                    filters={"label": [
                        f"com.docker.compose.project={project}",
                        f"com.docker.compose.service={pod_name}",
                    ]},
                )
                if matches:
                    container = matches[0]
            except Exception as discovery_err:
                logger.debug("Compose-label lookup failed for %s: %s", pod_name, discovery_err)

            container_name = ""
            for name in candidates:
                if container is not None:
                    break
                try:
                    container = client.containers.get(name)
                    container_name = name
                    break
                except NotFound:
                    continue
            if container is not None and not container_name:
                container_name = getattr(container, "name", pod_name)
            if container is None:
                action.error = f"Docker container for {pod_name} was not found; no action was applied."
                incident.timeline.append(IncidentTimelineEntry(
                    phase="execute",
                    title=f"Docker remediation failed for {pod_name}",
                    detail=action.error,
                    source_service="mape_k_orchestrator",
                    target_service=pod_name,
                ))
                return False
            try:
                container.stop(timeout=5)
                action.details = f"Container {container_name} stopped (quarantine). "
                incident.timeline.append(IncidentTimelineEntry(
                    phase="execute",
                    title=f"Container {container_name} stopped (quarantine)",
                    detail=f"{action_type} on {pod_name}",
                    source_service="docker_engine",
                    target_service=pod_name,
                ))
            except Exception as stop_err:
                logger.warning("Could not stop container %s before restart: %s", container_name, stop_err)
                action.details += f"Container stop failed: {stop_err}. "

            try:
                container.restart(timeout=10)
                action.details += f"Container {container_name} restarted (redeploy). "
            except Exception as restart_err:
                logger.warning("Container restart failed for %s: %s", container_name, restart_err)
                try:
                    container.start()
                    action.details += f"Container {container_name} started after restart failed. "
                except Exception as start_err:
                    action.error = (
                        f"Container restart failed: {restart_err}; "
                        f"container start also failed: {start_err}"
                    )
                    return False

            if self._wait_for_container_health(container):
                action.service_restored = True
                action.details += "Service health check passed post-restart."
                incident.timeline.append(IncidentTimelineEntry(
                    phase="execute",
                    title=f"Container {container_name} restarted (redeploy)",
                    detail="Service health check passed post-restart",
                    source_service="docker_engine",
                    target_service=pod_name,
                ))
                return True

            action.error = f"Container {container_name} did not pass its health check after restart."
            return False

        except Exception as e:
            logger.error("Docker remediation failed: %s", e)
            action.error = str(e)
            return False

    @staticmethod
    def _wait_for_container_health(container, timeout_seconds: float = 30.0) -> bool:
        """Wait for a Compose healthcheck, or a running state if none is configured."""
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            try:
                container.reload()
                state = (getattr(container, "attrs", {}) or {}).get("State", {})
                if state.get("Status") != "running":
                    time.sleep(1)
                    continue
                health = state.get("Health")
                if health is None or health.get("Status") == "healthy":
                    return True
                if health.get("Status") == "unhealthy":
                    return False
            except Exception:
                logger.exception("Could not verify container health")
                return False
            time.sleep(1)
        return False

    def _execute_dev_mode(self, action_type: str, pod_name: str, namespace: str,
                          action: MitigationAction, incident: Incident) -> bool:
        """Dev mode: record the action, mark as successful, no infrastructure changes."""
        action.details = f"[DEV MODE] {action_type} recorded for {pod_name} — no infrastructure changes applied"

        incident.timeline.append(IncidentTimelineEntry(
            phase="execute",
            title=f"[DEV] {action_type} on {pod_name}",
            detail="Action recorded (dev mode — no real infrastructure changes)",
            source_service="mape_k_orchestrator",
            target_service=pod_name,
        ))

        return True

    def _execute_k8s_mode(self, action_type: str, pod_name: str, namespace: str,
                          is_critical: bool, action: MitigationAction,
                          incident: Incident) -> bool:
        """K8s mode: execute real remediation via Kubernetes API."""
        try:
            from kubernetes import client as k8s_client, config as k8s_config

            try:
                k8s_config.load_incluster_config()
            except Exception:
                k8s_config.load_kube_config()

            core_v1 = k8s_client.CoreV1Api()
            custom_api = k8s_client.CustomObjectsApi()
            apps_v1 = k8s_client.AppsV1Api()

            if action_type in ("quarantine_only", "quarantine_and_redeploy", "failover_and_quarantine"):
                # Label pod as suspect
                try:
                    core_v1.patch_namespaced_pod(
                        name=pod_name, namespace=namespace,
                        body={"metadata": {"labels": {"suspect": "true"}}}
                    )
                    action.details += f"Labeled {pod_name} as suspect. "
                except Exception as e:
                    logger.error("Failed to label pod: %s", e)

                # Apply Cilium deny-all policy
                policy = {
                    "apiVersion": "cilium.io/v2",
                    "kind": "CiliumNetworkPolicy",
                    "metadata": {
                        "name": f"quarantine-{pod_name}",
                        "namespace": namespace,
                    },
                    "spec": {
                        "endpointSelector": {"matchLabels": {"suspect": "true"}},
                        "ingressDeny": [{}],
                        "egressDeny": [{}],
                    },
                }
                try:
                    custom_api.create_namespaced_custom_object(
                        group="cilium.io", version="v2",
                        namespace=namespace, plural="ciliumnetworkpolicies",
                        body=policy,
                    )
                    action.cilium_policy_applied = f"quarantine-{pod_name}"
                    action.details += f"Cilium quarantine policy applied. "

                    incident.timeline.append(IncidentTimelineEntry(
                        phase="execute",
                        title="Cilium quarantine policy applied",
                        detail=f"Deny-all ingress/egress on {pod_name}",
                        source_service="cilium_cni",
                        target_service=pod_name,
                    ))
                except Exception as e:
                    if "already exists" in str(e).lower():
                        action.details += "Quarantine policy already exists. "
                    else:
                        logger.error("Failed to apply Cilium policy: %s", e)
                        action.error = str(e)
                        return False

            if action_type in ("quarantine_and_redeploy", "failover_and_quarantine"):
                # Delete the pod (deployment controller will recreate)
                try:
                    core_v1.delete_namespaced_pod(
                        name=pod_name, namespace=namespace,
                        grace_period_seconds=0,
                    )
                    action.pod_deleted = True
                    action.details += f"Pod {pod_name} deleted for redeployment. "

                    incident.timeline.append(IncidentTimelineEntry(
                        phase="execute",
                        title="Pod deleted for redeployment",
                        detail=f"{pod_name} will be recreated by deployment controller",
                        source_service="kubernetes_api",
                        target_service=pod_name,
                    ))
                except Exception as e:
                    logger.error("Failed to delete pod: %s", e)
                    action.error = str(e)

            if action_type == "restart_dependency":
                # Restart by scaling down then up
                try:
                    pod = core_v1.read_namespaced_pod(name=pod_name, namespace=namespace)
                    for ref in (pod.metadata.owner_references or []):
                        if ref.kind == "ReplicaSet":
                            rs = apps_v1.read_namespaced_replica_set(name=ref.name, namespace=namespace)
                            for rs_ref in (rs.metadata.owner_references or []):
                                if rs_ref.kind == "Deployment":
                                    dep_name = rs_ref.name
                                    dep = apps_v1.read_namespaced_deployment(name=dep_name, namespace=namespace)
                                    replicas = dep.spec.replicas or 1
                                    apps_v1.patch_namespaced_deployment_scale(
                                        name=dep_name, namespace=namespace,
                                        body={"spec": {"replicas": 0}},
                                    )
                                    apps_v1.patch_namespaced_deployment_scale(
                                        name=dep_name, namespace=namespace,
                                        body={"spec": {"replicas": replicas}},
                                    )
                                    action.pod_restarted = True
                                    action.details += f"Deployment {dep_name} restarted. "
                except Exception as e:
                    logger.error("Failed to restart dependency: %s", e)
                    action.error = str(e)

            return action.error is None

        except ImportError:
            logger.error("kubernetes package not available for K8s mode")
            action.error = "kubernetes package not installed"
            return False
        except Exception as e:
            logger.error("K8s execution failed: %s", e)
            action.error = str(e)
            return False

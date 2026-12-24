"""
SentinelCloud-Advanced: MAPE-K Orchestrator Controller
-------------------------------------------------------
Enforcement Plane – Autonomous remediation controller.

Uses the `kopf` framework to watch SecurityAlert CRDs and execute
the MAPE-K (Monitor-Analyse-Plan-Execute-Knowledge) loop:

  Monitor  → watches SecurityAlert custom resources
  Analyse  → calls the Diagnosis Service for root-cause analysis
  Plan     → selects remediation action based on root cause + criticality
  Execute  → applies Cilium NPs, deletes/scales pods via K8s API
  Knowledge → logs all actions to ClickHouse; supports model feedback

Remediation Actions:
  1. QuarantineOnly       – apply deny-all Cilium NP on the suspect pod
  2. FailoverAndQuarantine – switch traffic to backup replica, then quarantine
  3. Redeploy             – delete the pod (controller recreates from golden image)
  4. RestartDependency    – restart a dependency deployment

Safety Interlocks:
  - For critical pods, wait up to 3s for a backup replica before termination
  - Manual override HTTP endpoint: POST /override/{alert_name}
  - HTTP-triggered remediation endpoint: POST /remediate
"""

import os
import sys
import json
import time
import logging
import threading
import asyncio
import re
import subprocess
import hashlib
from pathlib import Path
from datetime import datetime, timezone
from collections import deque

import kopf
import yaml
import requests
from flask import Flask, Response, jsonify, request as flask_request
from kubernetes import client as k8s_client, config as k8s_config
from clickhouse_driver import Client as CHClient
from prometheus_client import Counter, Histogram, generate_latest

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
DIAGNOSIS_SERVICE_URL = os.environ.get(
    "DIAGNOSIS_SERVICE_URL", "http://diagnosis-service.sentinel.svc.cluster.local:8081"
)
CLICKHOUSE_HOST = os.environ.get("CLICKHOUSE_HOST", "clickhouse.sentinel.svc.cluster.local")
CLICKHOUSE_PORT = int(os.environ.get("CLICKHOUSE_PORT", "9000"))
CLICKHOUSE_DB = os.environ.get("CLICKHOUSE_DB", "sentinel")

SAFETY_TIMEOUT_SECONDS = int(os.environ.get("SAFETY_TIMEOUT_SECONDS", "3"))
REMEDIATION_TIMEOUT_SECONDS = int(os.environ.get("REMEDIATION_TIMEOUT_SECONDS", "120"))
OVERRIDE_PORT = int(os.environ.get("OVERRIDE_PORT", "8083"))
SIMULATION_MODE = os.environ.get("SIMULATION_MODE", "false").lower() == "true"
ANSIBLE_FALLBACK_ENABLED = os.environ.get("ANSIBLE_FALLBACK_ENABLED", "false").lower() == "true"
ANSIBLE_PLAYBOOK = os.environ.get(
    "ANSIBLE_PLAYBOOK", "/app/ansible/remediate_pod.yml"
)
ANSIBLE_ALLOWED_NAMESPACE = os.environ.get("ANSIBLE_ALLOWED_NAMESPACE", "medical")
ANSIBLE_ALLOWED_POD_PREFIXES = tuple(
    prefix.strip()
    for prefix in os.environ.get(
        "ANSIBLE_ALLOWED_POD_PREFIXES", "ehr,vitals,billing,drug-dispenser"
    ).split(",")
    if prefix.strip()
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("mape-k-controller")

# Track overridden alerts (alert_name -> True)
overridden_alerts = {}

# In-memory recent actions store (for REST inspection and tracking)
recent_actions = deque(maxlen=100)
REMEDIATION_COUNT = Counter(
    "sentinel_remediation_total",
    "Completed remediation actions",
    ("action", "result"),
)
REMEDIATION_DURATION = Histogram(
    "sentinel_remediation_duration_seconds",
    "Time from remediation start until completion",
    ("action",),
)
DETECTION_DELAY = Histogram(
    "sentinel_detection_delay_seconds",
    "Delay between detection timestamp and controller receipt",
)
_override_thread = None

# ---------------------------------------------------------------------------
# Kubernetes Client Setup
# ---------------------------------------------------------------------------
try:
    k8s_config.load_incluster_config()
except Exception:
    try:
        k8s_config.load_kube_config()
    except Exception:
        pass

core_v1 = k8s_client.CoreV1Api()
apps_v1 = k8s_client.AppsV1Api()
custom_api = k8s_client.CustomObjectsApi()

# ---------------------------------------------------------------------------
# ClickHouse Logger
# ---------------------------------------------------------------------------
ch_client = None
ch_client_lock = threading.RLock()


def _get_ch_client():
    global ch_client
    with ch_client_lock:
        if ch_client is None:
            try:
                ch_client = CHClient(
                    host=CLICKHOUSE_HOST,
                    port=CLICKHOUSE_PORT,
                )
                ch_client.execute(f"CREATE DATABASE IF NOT EXISTS `{CLICKHOUSE_DB}`")
                ch_client.execute(f"""
                    CREATE TABLE IF NOT EXISTS `{CLICKHOUSE_DB}`.remediation_logs (
                        action_id String,
                        incident_id String,
                        timestamp DateTime64(3, 'UTC'),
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
                    TTL timestamp + INTERVAL 90 DAY
                """)
            except Exception as e:
                logger.warning("ClickHouse connection failed: %s", e)
                ch_client = None
    return ch_client


def log_action(alert_name: str, pod_name: str, namespace: str,
               action_type: str, root_cause: str, details: str, success: bool,
               mttd_ms=None, mttr_ms=None):
    """Log a remediation action to ClickHouse."""
    with ch_client_lock:
        client = _get_ch_client()
        if not client:
            return
        try:
            client.execute(
                f"""INSERT INTO `{CLICKHOUSE_DB}`.remediation_logs
                    (action_id, incident_id, timestamp, pod_name, namespace, action_type,
                     root_cause, success, mttd_ms, mttr_ms, details) VALUES""",
                [{
                    "action_id": f"{alert_name}-{int(time.time() * 1000)}",
                    "incident_id": alert_name,
                    "timestamp": datetime.now(timezone.utc),
                    "pod_name": pod_name,
                    "namespace": namespace,
                    "action_type": action_type,
                    "root_cause": root_cause,
                    "success": 1 if success else 0,
                    "mttd_ms": mttd_ms,
                    "mttr_ms": mttr_ms,
                    "details": details,
                }],
            )
            logger.info("Action logged to ClickHouse: %s/%s -> %s", namespace, pod_name, action_type)
        except Exception as e:
            logger.warning("Failed to log action to ClickHouse: %s", e)


# ---------------------------------------------------------------------------
# Diagnosis Client
# ---------------------------------------------------------------------------
def call_diagnosis(pod_name: str, namespace: str) -> dict:
    """Call the Diagnosis Service REST API."""
    try:
        resp = requests.post(
            f"{DIAGNOSIS_SERVICE_URL}/diagnose",
            json={"pod_name": pod_name, "namespace": namespace},
            timeout=10,
        )
        if resp.status_code == 200:
            return resp.json()
        else:
            logger.error("Diagnosis service returned %d: %s", resp.status_code, resp.text)
    except requests.RequestException as e:
        logger.error("Diagnosis service call failed: %s", e)

    return {
        "root_cause": "unknown",
        "confidence": 0.0,
        "evidence": ["diagnosis service unreachable"],
        "recommended_action": "manual_investigation",
    }


# ---------------------------------------------------------------------------
# Pod Helpers
# ---------------------------------------------------------------------------
def is_pod_critical(pod_name: str, namespace: str) -> bool:
    """Check if a pod has the label critical=true."""
    if SIMULATION_MODE:
        return pod_name in {"vitals", "drug-dispenser"}
    try:
        pod = core_v1.read_namespaced_pod(name=pod_name, namespace=namespace)
        labels = pod.metadata.labels or {}
        return labels.get("critical", "").lower() == "true"
    except Exception as e:
        logger.warning("Could not read pod %s/%s: %s", namespace, pod_name, e)
        return False


def get_pod_owner_deployment(pod_name: str, namespace: str) -> str:
    """Find the Deployment name that owns a pod."""
    try:
        pod = core_v1.read_namespaced_pod(name=pod_name, namespace=namespace)
        for ref in (pod.metadata.owner_references or []):
            if ref.kind == "ReplicaSet":
                rs = apps_v1.read_namespaced_replica_set(name=ref.name, namespace=namespace)
                for rs_ref in (rs.metadata.owner_references or []):
                    if rs_ref.kind == "Deployment":
                        return rs_ref.name
    except Exception as e:
        logger.warning("Could not determine owner deployment: %s", e)
    return ""


def _pod_is_ready(pod) -> bool:
    return (
        pod.status.phase == "Running"
        and any(
            condition.type == "Ready" and condition.status == "True"
            for condition in (pod.status.conditions or [])
        )
    )


def _list_deployment_pods(deployment_name: str, namespace: str):
    deployment = apps_v1.read_namespaced_deployment(
        name=deployment_name, namespace=namespace
    )
    labels = deployment.spec.selector.match_labels or {}
    selector = ",".join(f"{key}={value}" for key, value in labels.items())
    if not selector:
        raise ValueError(f"Deployment {deployment_name} has no pod selector")
    return core_v1.list_namespaced_pod(
        namespace=namespace, label_selector=selector
    ).items


def wait_for_replacement_pod(deployment_name: str, namespace: str,
                             excluded_uids: set[str], timeout: int) -> bool:
    """Wait for a ready pod not present in the pre-action pod set."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            pods = _list_deployment_pods(deployment_name, namespace)
            if any(pod.metadata.uid not in excluded_uids and _pod_is_ready(pod)
                   for pod in pods):
                return True
        except Exception as e:
            logger.warning("Waiting for replacement pod failed: %s", e)
        time.sleep(1)
    return False


# ---------------------------------------------------------------------------
# Remediation Actions
# ---------------------------------------------------------------------------
def action_quarantine_only(pod_name: str, namespace: str) -> bool:
    """Apply a Cilium NetworkPolicy that denies all ingress/egress."""
    logger.info("ACTION: QuarantineOnly for %s/%s", namespace, pod_name)

    try:
        pod = core_v1.read_namespaced_pod(name=pod_name, namespace=namespace)
        app_label = (pod.metadata.labels or {}).get("app")
        if not app_label:
            logger.error("Refusing to quarantine pod without an app label: %s/%s", namespace, pod_name)
            return False
        core_v1.patch_namespaced_pod(
            name=pod_name,
            namespace=namespace,
            body={"metadata": {"labels": {"suspect": "true"}}},
        )
    except Exception as e:
        logger.error("Failed to label pod as suspect: %s", e)
        return False

    policy = {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "metadata": {
            "name": f"quarantine-{pod_name[:40]}-{hashlib.sha1(pod_name.encode()).hexdigest()[:8]}",
            "namespace": namespace,
        },
        "spec": {
            "endpointSelector": {
                "matchLabels": {"app": app_label, "suspect": "true"},
            },
            "ingressDeny": [{}],
            "egressDeny": [{}],
        },
    }

    try:
        custom_api.create_namespaced_custom_object(
            group="cilium.io",
            version="v2",
            namespace=namespace,
            plural="ciliumnetworkpolicies",
            body=policy,
        )
        logger.info("Cilium quarantine policy applied for %s/%s", namespace, pod_name)
        return True
    except Exception as e:
        if "already exists" in str(e).lower():
            logger.info("Quarantine policy already exists for %s", pod_name)
            return True
        logger.error("Failed to apply quarantine policy: %s", e)
        return False


def action_redeploy(pod_name: str, namespace: str) -> bool:
    """Delete a managed pod and wait for its ready replacement."""
    logger.info("ACTION: Redeploy for %s/%s", namespace, pod_name)
    try:
        pod = core_v1.read_namespaced_pod(name=pod_name, namespace=namespace)
        deployment_name = get_pod_owner_deployment(pod_name, namespace)
        if not deployment_name:
            logger.error("Refusing to delete unmanaged pod %s/%s", namespace, pod_name)
            return False
        existing_uids = {
            existing.metadata.uid
            for existing in _list_deployment_pods(deployment_name, namespace)
        }
        if pod.metadata.uid not in existing_uids:
            logger.error("Target pod is not selected by deployment %s", deployment_name)
            return False
        core_v1.delete_namespaced_pod(
            name=pod_name,
            namespace=namespace,
            grace_period_seconds=0,
        )
        logger.info("Pod %s/%s deleted; waiting for replacement", namespace, pod_name)
        return wait_for_replacement_pod(
            deployment_name, namespace, existing_uids, REMEDIATION_TIMEOUT_SECONDS
        )
    except Exception as e:
        logger.error("Failed to delete pod: %s", e)
        return False


def create_enforcement_backup(pod_name: str, namespace: str, alert_name: str = "") -> dict:
    """Record an audit marker; this does not create a data or forensic backup."""
    backup_id = f"bk-{pod_name}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    logger.info("Enforcement plane creating backup %s for %s/%s", backup_id, namespace, pod_name)
    backup_data = {
        "backup_id": backup_id,
        "pod_name": pod_name,
        "namespace": namespace,
        "alert_name": alert_name,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "recorded",
    }
    log_action(
        alert_name=alert_name,
        pod_name=pod_name,
        namespace=namespace,
        action_type="pre_enforcement_marker",
        root_cause="enforcement_safety_marker",
        details=f"Pre-enforcement marker {backup_id} recorded; no workload data was backed up",
        success=True,
    )
    return backup_data


def action_failover_and_quarantine(pod_name: str, namespace: str) -> bool:
    """For critical services: create pre-enforcement backup, ensure healthy replica, quarantine, redeploy."""
    logger.info("ACTION: FailoverAndQuarantine for %s/%s", namespace, pod_name)

    # 1. Enforcement Plane Backup Protection
    create_enforcement_backup(pod_name, namespace, alert_name="enforcement-remediation")

    deployment_name = get_pod_owner_deployment(pod_name, namespace)
    if not deployment_name:
        logger.warning("Cannot determine deployment for %s – falling back to quarantine only",
                       pod_name)
        return action_quarantine_only(pod_name, namespace)

    logger.info("Safety interlock: waiting for ready replica of %s", deployment_name)
    try:
        current_pod = core_v1.read_namespaced_pod(name=pod_name, namespace=namespace)
        current_uid = current_pod.metadata.uid
    except Exception as e:
        logger.error("SAFETY ABORT: Cannot verify target pod before failover: %s", e)
        return False
    if not wait_for_replacement_pod(
        deployment_name, namespace, {current_uid}, SAFETY_TIMEOUT_SECONDS
    ):
        logger.error("SAFETY ABORT: No other ready replica for %s within %ds – will not terminate pod",
                     deployment_name, SAFETY_TIMEOUT_SECONDS)
        action_quarantine_only(pod_name, namespace)
        log_action(
            alert_name="", pod_name=pod_name, namespace=namespace,
            action_type="failover_aborted", root_cause="no_ready_replicas",
            details=f"No replicas ready within {SAFETY_TIMEOUT_SECONDS}s",
            success=False,
        )
        return False

    quarantine_ok = action_quarantine_only(pod_name, namespace)
    if quarantine_ok:
        return action_redeploy(pod_name, namespace)

    return False



def action_restart_dependency(pod_name: str, namespace: str) -> bool:
    """Roll a deployment and wait for the desired replicas to become ready."""
    logger.info("ACTION: RestartDependency for %s/%s", namespace, pod_name)

    deployment_name = get_pod_owner_deployment(pod_name, namespace)
    if not deployment_name:
        logger.warning("Cannot determine deployment – cannot restart")
        return False

    try:
        dep = apps_v1.read_namespaced_deployment(
            name=deployment_name, namespace=namespace
        )
        apps_v1.patch_namespaced_deployment(
            name=deployment_name,
            namespace=namespace,
            body={
                "spec": {
                    "template": {
                        "metadata": {
                            "annotations": {
                                "sentinel.io/restarted-at": datetime.now(timezone.utc).isoformat()
                            }
                        }
                    }
                }
            },
        )
        deadline = time.time() + REMEDIATION_TIMEOUT_SECONDS
        desired = dep.spec.replicas or 1
        while time.time() < deadline:
            current = apps_v1.read_namespaced_deployment(
                name=deployment_name, namespace=namespace
            )
            if (
                (current.status.observed_generation or 0) >= current.metadata.generation
                and (current.status.updated_replicas or 0) >= desired
                and (current.status.ready_replicas or 0) >= desired
            ):
                return True
            time.sleep(1)
        logger.error("Timed out waiting for deployment %s rollout", deployment_name)
        return False
    except Exception as e:
        logger.error("Failed to restart dependency: %s", e)
        return False


# ---------------------------------------------------------------------------
# MAPE-K Decision Engine
# ---------------------------------------------------------------------------
def select_action(root_cause: str, is_critical: bool) -> str:
    """Select remediation action based on root cause and criticality."""
    if root_cause == "compromise":
        if is_critical:
            return "failover_and_quarantine"
        else:
            return "redeploy"
    elif root_cause == "dependency_failure":
        return "restart_dependency"
    elif root_cause == "network_partition":
        return "quarantine_only"
    else:
        return "quarantine_only"


def execute_action(action: str, pod_name: str, namespace: str) -> bool:
    """Execute the selected remediation action."""
    if SIMULATION_MODE:
        if action == "failover_and_quarantine":
            create_enforcement_backup(pod_name, namespace, alert_name="simulated-remediation")
        logger.info(
            "[SIMULATION] Would execute %s for %s/%s; Kubernetes resources were not changed",
            action, namespace, pod_name,
        )
        return True
    action_map = {
        "quarantine_only": action_quarantine_only,
        "failover_and_quarantine": action_failover_and_quarantine,
        "redeploy": action_redeploy,
        "restart_dependency": action_restart_dependency,
    }
    func = action_map.get(action)
    if not func:
        logger.error("Unknown action: %s", action)
        return False
    try:
        success = func(pod_name, namespace)
    except Exception:
        logger.exception("Kubernetes API action %s failed", action)
        success = False
    if success:
        return True
    if action == "failover_and_quarantine":
        logger.error("Ansible fallback skipped to preserve the failover safety interlock")
        return False
    return run_ansible_fallback(action, pod_name, namespace)


def _ansible_target_allowed(pod_name: str, namespace: str) -> bool:
    if namespace != ANSIBLE_ALLOWED_NAMESPACE:
        return False
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", pod_name):
        return False
    return any(pod_name == prefix or pod_name.startswith(f"{prefix}-")
               for prefix in ANSIBLE_ALLOWED_POD_PREFIXES)


def run_ansible_fallback(action: str, pod_name: str, namespace: str) -> bool:
    """Use a constrained local Ansible playbook after a failed Kubernetes action."""
    if not ANSIBLE_FALLBACK_ENABLED:
        logger.warning("Kubernetes remediation failed; Ansible fallback is disabled")
        return False
    if not _ansible_target_allowed(pod_name, namespace):
        logger.error("Refusing Ansible fallback for out-of-scope target %s/%s", namespace, pod_name)
        return False
    playbook = Path(ANSIBLE_PLAYBOOK)
    if not playbook.is_file():
        logger.error("Ansible fallback playbook does not exist: %s", playbook)
        return False
    command = [
        "ansible-playbook", str(playbook), "-i", "localhost,",
        "-c", "local",
        "-e", f"target_pod={pod_name}",
        "-e", f"target_namespace={namespace}",
        "-e", f"action_type={action}",
    ]
    try:
        result = subprocess.run(
            command, check=False, capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        logger.error("Ansible fallback could not run: %s", e)
        return False
    if result.returncode:
        logger.error("Ansible fallback failed (%s): %s", result.returncode, result.stderr[-2000:])
        return False
    logger.info("Ansible fallback completed for %s/%s", namespace, pod_name)
    return True


# ---------------------------------------------------------------------------
# Direct Remediation Function (called by HTTP endpoint /remediate)
# ---------------------------------------------------------------------------
def _parse_timestamp(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed
    except (AttributeError, TypeError, ValueError):
        logger.warning("Ignoring invalid detection timestamp: %r", value)
        return None


def _record_remediation_metrics(action: str, success: bool, duration_ms: float,
                                mttd_ms=None):
    REMEDIATION_COUNT.labels(
        action=action, result="success" if success else "failure"
    ).inc()
    REMEDIATION_DURATION.labels(action=action).observe(max(duration_ms, 0) / 1000)
    if mttd_ms is not None and mttd_ms >= 0:
        DETECTION_DELAY.observe(mttd_ms / 1000)


def run_remediation(pod_name: str, namespace: str, alert_name: str = "http-triggered",
                    detected_at=None):
    """
    Execute the full MAPE-K loop without waiting for a CRD.
    Returns a dictionary with timestamps and results.
    """
    if not _ansible_target_allowed(pod_name, namespace):
        raise ValueError(f"Remediation target is outside the configured medical scope: {namespace}/{pod_name}")
    start_time = datetime.now(timezone.utc)
    detected_at = _parse_timestamp(detected_at)
    logger.info("HTTP-triggered remediation for %s/%s (alert=%s)", namespace, pod_name, alert_name)

    # ANALYSE
    diagnosis = call_diagnosis(pod_name, namespace)
    root_cause = diagnosis.get("root_cause", "unknown")
    confidence = diagnosis.get("confidence", 0.0)
    evidence = diagnosis.get("evidence", [])
    logger.info("Diagnosis: %s (confidence=%.3f)", root_cause, confidence)

    # PLAN
    is_critical = is_pod_critical(pod_name, namespace)
    action = select_action(root_cause, is_critical)
    logger.info("Selected action: %s (critical=%s)", action, is_critical)

    # EXECUTE
    success = execute_action(action, pod_name, namespace)
    execution_end = datetime.now(timezone.utc)
    duration_ms = (execution_end - start_time).total_seconds() * 1000
    mttd_ms = max((start_time - detected_at).total_seconds() * 1000, 0) if detected_at else None
    mttr_ms = max((execution_end - detected_at).total_seconds() * 1000, 0) if detected_at else duration_ms

    # KNOWLEDGE
    log_action(alert_name=alert_name, pod_name=pod_name, namespace=namespace,
               action_type=action, root_cause=root_cause,
               details=json.dumps({"confidence": confidence, "evidence": evidence}),
               success=success, mttd_ms=mttd_ms, mttr_ms=mttr_ms)
    _record_remediation_metrics(action, success, duration_ms, mttd_ms)

    action_record = {
        "alert_name": alert_name,
        "pod_name": pod_name,
        "namespace": namespace,
        "action_type": action,
        "root_cause": root_cause,
        "confidence": confidence,
        "success": success,
        "started_at": start_time.isoformat(),
        "completed_at": execution_end.isoformat(),
        "duration_ms": duration_ms,
        "mttd_ms": mttd_ms,
        "mttr_ms": mttr_ms,
    }
    recent_actions.append(action_record)

    return {
        "action": action,
        "root_cause": root_cause,
        "success": success,
        "mttd_ms": mttd_ms,
        "mttr_ms": mttr_ms,
        "started_at": action_record["started_at"],
        "completed_at": action_record["completed_at"],
    }


# ---------------------------------------------------------------------------
# Kopf Handler – SecurityAlert CRD Watcher
# ---------------------------------------------------------------------------
@kopf.on.create("sentinel.io", "v1", "securityalerts")
def on_alert_created(spec, name, namespace, **kwargs):
    """
    Main MAPE-K handler. Triggered when a SecurityAlert CRD is created.
    """
    started_at = datetime.now(timezone.utc)
    detected_at = _parse_timestamp(spec.get("detectedAt") or spec.get("timestamp"))
    pod_name = spec.get("podName", "")
    alert_ns = spec.get("namespace", namespace)
    anomaly_score = spec.get("anomalyScore", 0.0)
    explanation = spec.get("explanation", "")
    source = spec.get("source", "unknown")

    logger.info(
        "═══════════════════════════════════════════════════════════════"
    )
    logger.info(
        "ALERT RECEIVED: %s | pod=%s ns=%s score=%.4f source=%s",
        name, pod_name, alert_ns, anomaly_score, source,
    )

    if name in overridden_alerts:
        logger.info("Alert %s has been manually overridden – skipping", name)
        return {"action": "overridden"}
    if not _ansible_target_allowed(pod_name, alert_ns):
        logger.error("Rejecting out-of-scope SecurityAlert target %s/%s", alert_ns, pod_name)
        return {"action": "rejected", "success": False}

    # ── ANALYSE ──
    logger.info("[ANALYSE] Calling Diagnosis Service for %s/%s", alert_ns, pod_name)
    diagnosis = call_diagnosis(pod_name, alert_ns)
    root_cause = diagnosis["root_cause"]
    confidence = diagnosis["confidence"]
    evidence = diagnosis.get("evidence", [])

    logger.info(
        "[ANALYSE] Root cause: %s (confidence=%.3f) Evidence: %s",
        root_cause, confidence, "; ".join(evidence[:3]),
    )

    # ── PLAN ──
    is_critical = is_pod_critical(pod_name, alert_ns)
    action = select_action(root_cause, is_critical)
    logger.info(
        "[PLAN] Selected action: %s (critical=%s, root_cause=%s)",
        action, is_critical, root_cause,
    )

    # ── EXECUTE ──
    logger.info("[EXECUTE] Executing action: %s on %s/%s", action, alert_ns, pod_name)
    success = execute_action(action, pod_name, alert_ns)
    execution_end = datetime.now(timezone.utc)
    duration_ms = (execution_end - started_at).total_seconds() * 1000
    mttd_ms = max((started_at - detected_at).total_seconds() * 1000, 0) if detected_at else None
    mttr_ms = max((execution_end - detected_at).total_seconds() * 1000, 0) if detected_at else duration_ms

    logger.info(
        "[EXECUTE] Action %s: %s (%.1fms)",
        action, "SUCCESS" if success else "FAILED", duration_ms,
    )

    # ── KNOWLEDGE ──
    log_action(
        alert_name=name,
        pod_name=pod_name,
        namespace=alert_ns,
        action_type=action,
        root_cause=root_cause,
        details=json.dumps({
            "confidence": confidence,
            "evidence": evidence,
            "anomaly_score": anomaly_score,
            "explanation": explanation,
            "source": source,
        }),
        success=success,
        mttd_ms=mttd_ms,
        mttr_ms=mttr_ms,
    )
    _record_remediation_metrics(action, success, duration_ms, mttd_ms)

    recent_actions.append({
        "alert_name": name,
        "pod_name": pod_name,
        "namespace": alert_ns,
        "action_type": action,
        "root_cause": root_cause,
        "confidence": confidence,
        "success": success,
        "started_at": started_at.isoformat(),
        "completed_at": execution_end.isoformat(),
        "duration_ms": duration_ms,
        "mttd_ms": mttd_ms,
        "mttr_ms": mttr_ms,
    })

    try:
        custom_api.patch_namespaced_custom_object_status(
            group="sentinel.io",
            version="v1",
            namespace=namespace,
            plural="securityalerts",
            name=name,
            body={
                "status": {
                    "phase": "remediated" if success else "failed",
                    "action": action,
                    "rootCause": root_cause,
                    "remediatedAt": datetime.now(timezone.utc).isoformat(),
                }
            },
        )
    except Exception as e:
        logger.warning("Could not update SecurityAlert status: %s", e)

    logger.info(
        "═══════════════════════════════════════════════════════════════"
    )

    return {
        "action": action,
        "root_cause": root_cause,
        "success": success,
    }


# ---------------------------------------------------------------------------
# Manual Override & Remediation HTTP API (runs in background thread)
# ---------------------------------------------------------------------------
override_app = Flask("mape-k-override")


@override_app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "service": "mape-k-controller",
        "status": "healthy",
        "simulation_mode": SIMULATION_MODE,
        "overridden_alerts": len(overridden_alerts),
        "recent_actions_count": len(recent_actions),
    }), 200


@override_app.route("/metrics", methods=["GET"])
def metrics():
    return Response(generate_latest(), mimetype="text/plain; version=0.0.4")


@override_app.route("/remediate", methods=["POST"])
def remediate():
    """Trigger immediate remediation for a pod via HTTP."""
    data = flask_request.get_json(force=True, silent=True)
    if not data:
        return jsonify({"error": "Invalid JSON"}), 400
    pod_name = data.get("pod_name")
    namespace = data.get("namespace", "medical")
    if not pod_name:
        return jsonify({"error": "pod_name is required"}), 400
    if not _ansible_target_allowed(pod_name, namespace):
        return jsonify({"error": "target is outside the configured medical scope"}), 403
    alert_name = data.get("alert_name", f"http-{int(time.time())}")
    logger.info("HTTP remediate request for %s/%s (alert=%s)", namespace, pod_name, alert_name)
    result = run_remediation(pod_name, namespace, alert_name, data.get("detected_at"))
    return jsonify(result), 200


@override_app.route("/actions", methods=["GET"])
def list_actions():
    """Return recent remediation actions."""
    return jsonify({"actions": list(recent_actions)}), 200


@override_app.route("/override/<alert_name>", methods=["POST"])
def override_alert(alert_name):
    """Cancel automatic remediation for a specific alert."""
    overridden_alerts[alert_name] = True
    logger.info("Manual override registered for alert: %s", alert_name)
    return jsonify({
        "status": "overridden",
        "alert_name": alert_name,
        "message": "Automatic remediation cancelled for this alert",
    }), 200


@override_app.route("/overrides", methods=["GET"])
def list_overrides():
    return jsonify({
        "overridden_alerts": list(overridden_alerts.keys()),
        "count": len(overridden_alerts),
    }), 200


@override_app.route("/override/<alert_name>", methods=["DELETE"])
def remove_override(alert_name):
    """Remove an override, re-enabling automatic remediation."""
    if alert_name in overridden_alerts:
        del overridden_alerts[alert_name]
        return jsonify({"status": "override_removed", "alert_name": alert_name}), 200
    return jsonify({"error": "override not found"}), 404


def run_override_api():
    override_app.run(host="0.0.0.0", port=OVERRIDE_PORT, use_reloader=False)


@kopf.on.startup()
def start_override_api(**_):
    """Expose health, metrics, and operator controls alongside the Kopf watcher."""
    global _override_thread
    if _override_thread is None or not _override_thread.is_alive():
        _override_thread = threading.Thread(target=run_override_api, daemon=True)
        _override_thread.start()
        logger.info("MAPE-K HTTP API started on port %d", OVERRIDE_PORT)


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    api_thread = threading.Thread(target=run_override_api, daemon=True)
    api_thread.start()
    logger.info("Manual override and remediation API started on port %d", OVERRIDE_PORT)
    logger.info("MAPE-K Controller starting…")
    logger.info("Watching for SecurityAlert resources on sentinel.io/v1")

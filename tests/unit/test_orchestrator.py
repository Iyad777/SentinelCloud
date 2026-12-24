import pytest
from types import ModuleType, SimpleNamespace
from unittest.mock import patch
from backend.config import Settings
from backend.pipeline.orchestrator import MAPEKOrchestrator, SERVICE_CRITICALITY
from backend.core.event_schema import (
    DiagnosisResult, Incident, Severity, IncidentPhase, MitigationAction
)


def test_select_action_compromise_critical():
    orch = MAPEKOrchestrator()
    action = orch._select_action("compromise", True, SERVICE_CRITICALITY["vitals"])
    assert action == "failover_and_quarantine"


def test_select_action_compromise_noncritical():
    orch = MAPEKOrchestrator()
    action = orch._select_action("compromise", False, SERVICE_CRITICALITY["billing"])
    assert action == "quarantine_and_redeploy"


def test_select_action_dependency():
    orch = MAPEKOrchestrator()
    action = orch._select_action("dependency_failure", False, SERVICE_CRITICALITY["ehr"])
    assert action == "restart_dependency"


def test_execute_dev_mode_records_without_infra():
    orch = MAPEKOrchestrator()
    with patch.object(Settings, "is_dev", property(lambda self: True)):
        action = MitigationAction(
            action_type="quarantine_only",
            pod_name="ehr",
            namespace="medical",
            root_cause="compromise",
        )
        incident = Incident(
            incident_id="test-incident",
            correlation_id="corr-test",
            severity=Severity.HIGH,
            title="Test incident",
            affected_pod="ehr",
            phase=IncidentPhase.MITIGATING,
        )
        success = orch._execute_dev_mode(
            action_type=action.action_type,
            pod_name=action.pod_name,
            namespace=action.namespace,
            action=action,
            incident=incident,
        )
        assert success is True
        assert "[DEV MODE]" in action.details
        assert incident.phase == IncidentPhase.MITIGATING


def test_docker_remediation_fails_when_restart_and_start_fail_even_if_container_is_healthy():
    class NotFound(Exception):
        pass

    class Container:
        name = "sentinel-cloud-ehr-1"
        attrs = {"State": {"Status": "running", "Health": {"Status": "healthy"}}}

        def stop(self, timeout):
            pass

        def restart(self, timeout):
            raise RuntimeError("restart failed")

        def start(self):
            raise RuntimeError("start failed")

    container = Container()
    class Containers:
        def list(self, **kwargs):
            return []

        def get(self, name):
            if name == container.name:
                return container
            raise NotFound()

    docker = ModuleType("docker")
    docker.__path__ = []
    docker.from_env = lambda: SimpleNamespace(containers=Containers())
    docker_errors = ModuleType("docker.errors")
    docker_errors.NotFound = NotFound
    action = MitigationAction(
        action_type="quarantine_and_redeploy",
        pod_name="ehr",
        namespace="medical",
        root_cause="compromise",
    )
    incident = Incident(
        incident_id="test-docker-restart",
        correlation_id="corr-docker-restart",
        severity=Severity.HIGH,
        title="Test Docker restart failure",
        affected_pod="ehr",
        phase=IncidentPhase.MITIGATING,
    )

    with patch.dict("sys.modules", {"docker": docker, "docker.errors": docker_errors}):
        success = MAPEKOrchestrator()._execute_docker_mode(
            action_type=action.action_type,
            pod_name=action.pod_name,
            namespace=action.namespace,
            action=action,
            incident=incident,
        )

    assert success is False
    assert action.service_restored is False
    assert "restart failed" in action.error
    assert "start failed" in action.error

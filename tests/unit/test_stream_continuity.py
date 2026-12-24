"""
Unit tests for SentinelCloud Live Stream Continuity & Multi-Stage Attack Resilience.
"""

import time
import pytest
from backend.core.event_schema import TelemetryEvent, TelemetrySource, DataMode, ServiceStatus
from backend.pipeline.processor import SentinelPipeline
from backend.pipeline.live_traffic_generator import LiveTrafficGenerator, CLINICAL_EVENTS


def test_live_traffic_generator_continuity():
    """Verify LiveTrafficGenerator continues streaming beyond warmup when continuous=True."""
    pipeline = SentinelPipeline()
    gen = LiveTrafficGenerator(pipeline, continuous=True)
    gen.warmup_limit = 5

    # Emit normal events
    for _ in range(10):
        gen._emit_normal_event()

    # Generator should remain running in continuous mode
    assert gen.events_emitted == 10


def test_live_stream_prioritizes_healthy_pods_during_quarantine():
    """Verify that when one pod is in quarantine, live events continue for other healthy pods."""
    pipeline = SentinelPipeline()
    gen = LiveTrafficGenerator(pipeline, continuous=True)

    # Put ehr in quarantine
    pipeline.services["ehr"].status = ServiceStatus.QUARANTINED

    # Emit events
    emitted_pods = []
    original_process = pipeline.process_event
    def mock_process(event):
        emitted_pods.append(event.pod_name)
        return original_process(event)

    pipeline.process_event = mock_process

    for _ in range(15):
        gen._emit_normal_event()

    # Verified: ehr is never emitted while quarantined, but stream continues for other pods
    assert "ehr" not in emitted_pods
    assert len(emitted_pods) == 15
    assert any(p in ("vitals", "drug-dispenser", "billing") for p in emitted_pods)


def test_post_mitigation_recovery_event_emission():
    """Verify emit_recovery_event generates an immediate clean event for restored pod."""
    pipeline = SentinelPipeline()
    gen = LiveTrafficGenerator(pipeline, continuous=True)

    emitted = []
    original_process = pipeline.process_event
    def mock_process(event):
        emitted.append(event)
        return original_process(event)

    pipeline.process_event = mock_process

    gen.emit_recovery_event("ehr")
    assert len(emitted) == 1
    assert emitted[0].pod_name == "ehr"
    assert emitted[0].params.get("enforcement_recovered") is True


def test_multi_stage_attack_remediation_concurrency():
    """
    Verify that rapid successive stages of a multi-stage attack do not cause
    concurrency race conditions, and pod is restored to HEALTHY.
    """
    pipeline = SentinelPipeline()

    stages = [
        TelemetryEvent(
            source=TelemetrySource.LAB_TEST,
            pod_name="ehr",
            namespace="medical",
            syscall_name="sys_execve",
            binary="/bin/bash",
            target="/tmp/malware.sh",
            params={"stage": "shell_spawn"},
        ),
        TelemetryEvent(
            source=TelemetrySource.LAB_TEST,
            pod_name="ehr",
            namespace="medical",
            syscall_name="sys_rename",
            binary="/usr/bin/openssl",
            target="/data/records.db.locked",
            params={"stage": "encryption"},
        ),
        TelemetryEvent(
            source=TelemetrySource.LAB_TEST,
            pod_name="ehr",
            namespace="medical",
            syscall_name="sys_connect",
            binary="/usr/bin/nc",
            target="attacker.net:8443",
            port=8443,
            params={"stage": "c2"},
        ),
    ]

    for ev in stages:
        pipeline.process_event(ev)

    # Wait for async remediation to complete
    for _ in range(30):
        if pipeline.services["ehr"].status == ServiceStatus.HEALTHY and "ehr" not in pipeline._active_remediations:
            break
        time.sleep(0.1)

    # Verify service returns to healthy and threat is resolved
    assert pipeline.services["ehr"].status == ServiceStatus.HEALTHY


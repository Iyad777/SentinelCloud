"""
SentinelCloud Synthetic Baseline Generator
==========================================
Honest SYNTHETIC-labelled warm-up events for the online HalfSpaceTrees model
during cold-start. Real telemetry comes from LogTailIngester (tailed Flask
JSON access logs). Attack injection is via PC2 / testing/scenarios only.
"""

import time
import random
import threading
import logging
from typing import Optional

from backend.core.event_schema import TelemetryEvent, TelemetrySource, DataMode, ServiceStatus

logger = logging.getLogger("sentinel.live_generator")

# Clinical normal event templates
CLINICAL_EVENTS = [
    # EHR Service
    {
        "pod_name": "ehr",
        "syscall_name": "sys_read",
        "binary": "/usr/local/bin/gunicorn",
        "target": "/data/patient_records.json",
        "port": 0,
        "payload_size": 0,
        "params": {"query": "SELECT patient_history FROM records WHERE patient_id='PT-7821'", "actor": "dr_evans@hospital.local"},
    },
    {
        "pod_name": "ehr",
        "syscall_name": "sys_openat",
        "binary": "/usr/local/bin/gunicorn",
        "target": "/data/lab_results_2026.json",
        "port": 0,
        "payload_size": 0,
        "params": {"query": "GET /api/v1/lab_results/cbc", "actor": "nurse_patel@hospital.local"},
    },
    {
        "pod_name": "ehr",
        "syscall_name": "sys_read",
        "binary": "/usr/local/bin/gunicorn",
        "target": "/data/prescriptions.json",
        "port": 0,
        "payload_size": 0,
        "params": {"query": "VERIFY prescription_auth FOR rx_id='RX-99214'", "actor": "pharm_davis@hospital.local"},
    },

    # Vitals Monitor
    {
        "pod_name": "vitals",
        "syscall_name": "sys_recvfrom",
        "binary": "/app/vitals_collector",
        "target": "icu-bedside:9002",
        "port": 9002,
        "payload_size": 0,
        "params": {"channel": "ecg_lead_ii", "sample_rate": 250, "metric": "heart_rate_bpm:74"},
    },
    {
        "pod_name": "vitals",
        "syscall_name": "sys_recvfrom",
        "binary": "/app/vitals_collector",
        "target": "icu-bedside:9002",
        "port": 9002,
        "payload_size": 0,
        "params": {"channel": "pulse_oximeter", "sample_rate": 100, "metric": "spo2_pct:98.5"},
    },
    {
        "pod_name": "vitals",
        "syscall_name": "sys_write",
        "binary": "/app/vitals_collector",
        "target": "/data/vitals_timeseries.dat",
        "port": 0,
        "payload_size": 0,
        "params": {"batch_size": 64, "compression": "zstd"},
    },

    # Smart Drug Dispenser
    {
        "pod_name": "drug-dispenser",
        "syscall_name": "sys_write",
        "binary": "/usr/bin/dispenser_srv",
        "target": "/dev/ttyUSB0",
        "port": 0,
        "payload_size": 0,
        "params": {"pump_id": "PUMP-03", "infusion_rate_ml_hr": 2.5, "medication": "Regular Insulin"},
    },
    {
        "pod_name": "drug-dispenser",
        "syscall_name": "sys_read",
        "binary": "/usr/bin/dispenser_srv",
        "target": "/data/drug_formulary.json",
        "port": 0,
        "payload_size": 0,
        "params": {"check": "max_dose_limit", "drug_code": "INS-REG-100"},
    },

    # Billing Ledger
    {
        "pod_name": "billing",
        "syscall_name": "sys_connect",
        "binary": "/usr/bin/billing_api",
        "target": "payment-gw:443",
        "port": 443,
        "payload_size": 0,
        "params": {"action": "claims_audit", "claim_id": "CLM-48201", "icd10": "E11.9"},
    },
    {
        "pod_name": "billing",
        "syscall_name": "sys_read",
        "binary": "/usr/bin/billing_api",
        "target": "/data/icd10_codes.db",
        "port": 0,
        "payload_size": 0,
        "params": {"lookup": "E11.9", "description": "Type 2 diabetes without complications"},
    },
]


class LiveTrafficGenerator:
    """
    Synthetic clinical telemetry generator for demonstrations.

    Role:
    - Provides clearly labelled synthetic events for the real-time stream.
    - Continues demonstration traffic before, during, and after simulated attacks.
    - Intelligently prioritizes healthy services while an attacked pod is in quarantine/redeploy.
    - Immediately emits a verified baseline event once an isolated pod is restored to HEALTHY.
    """

    def __init__(self, pipeline, continuous: bool = True):
        self.pipeline = pipeline
        self.running = False
        self.continuous = continuous
        self.thread: Optional[threading.Thread] = None
        self.events_emitted = 0
        self.warmup_limit = 500

    def start(self):
        if self.running:
            return
        self.running = True
        self.thread = threading.Thread(target=self._run_loop, daemon=True, name="LiveTrafficGenerator")
        self.thread.start()
        logger.info("Live telemetry stream generator started (continuous=%s)", self.continuous)

    def stop(self):
        self.running = False
        logger.info("Live telemetry stream generator stopped")

    def resume(self):
        """Ensure stream is running, resuming if previously stopped."""
        if not self.running:
            self.start()

    def _run_loop(self):
        # Initial warm-up delay
        time.sleep(1.5)

        while self.running:
            try:
                self._emit_normal_event()

                # Variable rate: sleep between 1.0s and 2.2s for responsive live stream
                sleep_time = random.uniform(1.0, 2.2)
                time.sleep(sleep_time)

            except Exception as e:
                logger.error("Error in live telemetry generator loop: %s", e)
                time.sleep(1.5)

    def _emit_normal_event(self):
        """Emit a normal clinical event to any currently healthy pod."""
        # Find all services that are currently healthy
        healthy_pods = {
            name for name, svc in self.pipeline.services.items()
            if svc.status == ServiceStatus.HEALTHY
        }

        # Filter event templates for pods that are actually healthy
        available_templates = [
            t for t in CLINICAL_EVENTS if t["pod_name"] in healthy_pods
        ]

        if not available_templates:
            # If all pods are busy/remediating, fall back to any template
            available_templates = CLINICAL_EVENTS

        template = random.choice(available_templates)

        # Do not emit regular workload events to a pod currently undergoing quarantine
        pod_status = self.pipeline.services.get(template["pod_name"])
        if pod_status and pod_status.status in (ServiceStatus.QUARANTINED, ServiceStatus.REDEPLOYING):
            return

        event = TelemetryEvent(
            source=TelemetrySource.HTTP_INGESTION,
            data_mode=DataMode.SYNTHETIC,
            pod_name=template["pod_name"],
            namespace="medical",
            syscall_name=template["syscall_name"],
            binary=template["binary"],
            target=template["target"],
            port=template["port"],
            payload_size=template["payload_size"],
            params=template["params"],
        )
        self.pipeline.process_event(event)
        self.events_emitted += 1

        if not self.continuous and self.events_emitted >= self.warmup_limit:
            logger.info("Warm-up complete (%d synthetic events) — baseline generator stopping",
                        self.events_emitted)
            self.running = False

    def emit_recovery_event(self, pod_name: str):
        """
        Immediately emit a verified baseline clinical event for a recovered pod
        so the live stream visibly and immediately shows recovery.
        """
        pod_templates = [t for t in CLINICAL_EVENTS if t["pod_name"] == pod_name]
        template = random.choice(pod_templates) if pod_templates else CLINICAL_EVENTS[0]

        event = TelemetryEvent(
            source=TelemetrySource.HTTP_INGESTION,
            data_mode=DataMode.SYNTHETIC,
            pod_name=pod_name,
            namespace="medical",
            syscall_name=template["syscall_name"],
            binary=template["binary"],
            target=template["target"],
            port=template["port"],
            payload_size=template["payload_size"],
            params={**template["params"], "health_verified": True, "enforcement_recovered": True},
        )
        try:
            self.pipeline.process_event(event)
            logger.info("Emitted post-mitigation baseline telemetry event for recovered pod: %s", pod_name)
        except Exception as e:
            logger.warning("Failed to emit recovery event: %s", e)


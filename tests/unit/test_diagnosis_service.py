import importlib.util
import threading
import time
from pathlib import Path


MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "services"
    / "intelligence"
    / "diagnosis-service"
    / "app.py"
)
SPEC = importlib.util.spec_from_file_location("sentinel_diagnosis_service", MODULE_PATH)
diagnosis_service = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(diagnosis_service)


def test_diagnosis_treats_null_anomaly_score_as_zero(monkeypatch):
    class Querier:
        def get_recent_events(self, pod_name, namespace, seconds):
            return [{
                "syscall_name": "read",
                "params": {},
                "anomaly_score": None,
                "binary": "/usr/bin/cat",
                "target": "/health",
                "port": 0,
            }]

        def get_dependency_events(self, namespace, seconds):
            return []

    monkeypatch.setattr(diagnosis_service, "querier", Querier())

    result = diagnosis_service.diagnose_root_cause("ehr", "medical")

    assert result["root_cause"] == "unknown"
    assert result["events_analysed"] == 1


def test_event_querier_serializes_clickhouse_requests():
    class Client:
        def __init__(self):
            self.active = False
            self.overlap_detected = False
            self.state_lock = threading.Lock()

        def execute(self, query, params):
            with self.state_lock:
                if self.active:
                    self.overlap_detected = True
                self.active = True
            time.sleep(0.02)
            with self.state_lock:
                self.active = False
            return []

    client = Client()
    querier = diagnosis_service.EventQuerier()
    querier._client = client
    threads = [
        threading.Thread(
            target=querier.get_recent_events,
            args=("ehr", "medical"),
        )
        for _ in range(4)
    ]

    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert client.overlap_detected is False

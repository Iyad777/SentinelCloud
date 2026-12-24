import threading
import time
from concurrent.futures import ThreadPoolExecutor

from backend.core.event_schema import DataMode, TelemetryEvent, TelemetrySource
from backend.integrations.clickhouse_client import ClickHouseClient


class ConcurrentUseDetectingClient:
    def __init__(self):
        self.active_calls = 0
        self.max_active_calls = 0
        self.lock = threading.Lock()

    def execute(self, query, *args, **kwargs):
        with self.lock:
            self.active_calls += 1
            self.max_active_calls = max(self.max_active_calls, self.active_calls)
        time.sleep(0.005)
        with self.lock:
            self.active_calls -= 1
        return []

    def disconnect(self):
        pass


def test_clickhouse_shared_connection_serializes_queries_and_inserts():
    client = ClickHouseClient()
    fake_client = ConcurrentUseDetectingClient()
    client._client = fake_client
    client._initialized = True
    event = TelemetryEvent(
        source=TelemetrySource.HTTP_LOG,
        data_mode=DataMode.HTTP_LOG,
        pod_name="drug-dispenser",
    )

    def query_and_insert():
        assert client.insert_event(event)
        assert client.query_recent_events(pod_name="drug-dispenser") == []

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(lambda _: query_and_insert(), range(16)))

    assert fake_client.max_active_calls == 1

import pytest
from backend.pipeline.detector import (
    StreamingAnomalyDetector,
    extract_features,
    extract_hmm_observation,
    ExIFFIExplainer,
    HMMSequenceDetector,
    SYSCALL_MAP,
    FILE_EXT_MAP,
)
from backend.core.event_schema import TelemetryEvent, TelemetrySource, DataMode


def test_extract_features_basic():
    event = TelemetryEvent(
        source=TelemetrySource.LAB_TEST,
        data_mode=DataMode.LAB_TEST,
        pod_name="vitals",
        syscall_name="sys_open",
        binary="/usr/bin/touch",
        target="/tmp/test.txt",
        port=0,
        payload_size=10,
    )
    features = extract_features(event)
    assert features["syscall_open"] == 1.0
    assert features["extension_txt"] == 1.0
    assert features["target_temporary"] == 1.0
    assert all(0.0 <= value <= 1.0 for value in features.values())


def test_extract_hmm_observation():
    event = TelemetryEvent(
        source=TelemetrySource.LAB_TEST,
        data_mode=DataMode.LAB_TEST,
        pod_name="ehr",
        syscall_name="sys_execve",
        binary="/bin/bash",
        port=0,
        payload_size=0,
    )
    obs = extract_hmm_observation(event)
    assert len(obs) == 4
    assert obs[0] == SYSCALL_MAP["sys_execve"] / len(SYSCALL_MAP)


def test_detector_process_returns_result(sample_telemetry_event):
    detector = StreamingAnomalyDetector(
        n_trees=10, window_size=20, threshold=0.99, baseline_min_samples=3
    )
    result = detector.process(sample_telemetry_event)
    assert result.event_id == sample_telemetry_event.event_id
    assert 0.0 <= result.anomaly_score <= 1.0
    assert result.model_name == "HalfSpaceTrees"
    assert result.score_calibrated is False
    assert result.is_anomaly is False
    assert result.events_processed == 1
    assert detector.events_processed == 1


def test_only_live_logs_train_baseline():
    detector = StreamingAnomalyDetector(
        n_trees=10, window_size=20, threshold=0.99,
        baseline_min_samples=2, baseline_window_size=10,
    )
    live_event = TelemetryEvent(
        source=TelemetrySource.HTTP_LOG,
        data_mode=DataMode.HTTP_LOG,
        pod_name="ehr",
        syscall_name="sys_read",
        binary="/usr/local/bin/gunicorn",
        target="/record",
        port=5002,
    )
    for _ in range(2):
        assert detector.process(live_event).score_calibrated is False
    assert len(detector.baseline_features) == 2

    synthetic = live_event.model_copy(update={"data_mode": DataMode.SYNTHETIC})
    result = detector.process(synthetic)
    assert result.score_calibrated is False
    assert result.is_anomaly is False
    assert len(detector.baseline_features) == 2


def test_baseline_calibration_tracks_current_model_state():
    detector = StreamingAnomalyDetector(
        n_trees=10, window_size=20, threshold=0.99,
        baseline_min_samples=1, baseline_window_size=10,
    )
    event = TelemetryEvent(
        source=TelemetrySource.HTTP_LOG,
        data_mode=DataMode.HTTP_LOG,
        pod_name="ehr",
        syscall_name="sys_read",
        binary="/usr/local/bin/gunicorn",
        target="/health",
        port=5002,
    )

    class DriftingScoreModel:
        def __init__(self):
            self.offset = 0.0

        def score_one(self, features):
            return self.offset + features["payload_size"]

        def learn_one(self, features):
            self.offset += 1.0

    detector.model = DriftingScoreModel()
    detector.process(event)
    results = [detector.process(event) for _ in range(70)]

    assert all(result.score_calibrated for result in results)
    assert all(result.anomaly_score == 0.5 for result in results)
    assert all(not result.is_anomaly for result in results)


def test_synthetic_event_does_not_reuse_stale_hmm_alert(sample_telemetry_event):
    detector = StreamingAnomalyDetector(
        n_trees=10, window_size=20, threshold=0.99, baseline_min_samples=1
    )
    detector.hmm._trained = True
    detector.hmm.score_sequence = lambda: -100.0
    synthetic = sample_telemetry_event.model_copy(
        update={"data_mode": DataMode.SYNTHETIC}
    )

    result = detector.process(synthetic)

    assert result.hmm_log_prob is None
    assert result.is_sequence_anomaly is False
    assert result.is_anomaly is False


def test_confirmed_alert_is_not_learned(sample_telemetry_event):
    detector = StreamingAnomalyDetector(
        n_trees=10, window_size=20, threshold=0.99,
        baseline_min_samples=1, baseline_window_size=10,
    )
    live_event = sample_telemetry_event.model_copy(
        update={"source": TelemetrySource.HTTP_LOG, "data_mode": DataMode.HTTP_LOG}
    )
    normal_event = live_event.model_copy(update={"syscall_name": "sys_read"})
    detector.baseline_features.append(extract_features(normal_event))

    class FixedScoreModel:
        def __init__(self):
            self.learned = []

        def score_one(self, features):
            return 0.9 if features["syscall_execve"] else 0.1

        def learn_one(self, features):
            self.learned.append(features)

    model = FixedScoreModel()
    detector.model = model
    detector.baseline_scores.append(0.1)
    alert_event = live_event.model_copy(update={"syscall_name": "sys_execve"})
    result = detector.process(alert_event, allow_learning=False)

    assert result.score_calibrated is True
    assert result.is_anomaly is True
    assert model.learned == []
    assert len(detector.baseline_features) == 1


def test_detector_status():
    detector = StreamingAnomalyDetector(n_trees=10, window_size=20, threshold=0.72)
    status = detector.status
    assert status["model_name"] == "HalfSpaceTrees"
    assert status["events_processed"] == 0
    assert "hmm" in status


def test_hmm_sequence_detector_initial_state():
    hmm = HMMSequenceDetector(n_states=3, window_size=5)
    assert hmm.is_trained is False
    assert hmm.status["trained"] is False
    assert hmm.status["window_fill"] == 0


def test_exiffi_explainer_zero_score():
    explainer = ExIFFIExplainer(["a", "b", "c"])
    contrib = explainer.explain({"a": 1.0, "b": 2.0, "c": 0.0}, 0.0)
    assert contrib == {"a": 0.0, "b": 0.0, "c": 0.0}

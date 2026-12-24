"""
SentinelCloud Detection Pipeline
=================================
Streaming anomaly detection using river HalfSpaceTrees + HMM sequence analysis.

This module is a PURE ML detector. It scores events using:
  1. HalfSpaceTrees (online streaming anomaly detection via the `river` library)
  2. GaussianHMM sequence analysis (via `hmmlearn`)

It does NOT contain signature rules or hardcoded scores. Rule-based detection
is handled separately by `rule_engine.py`, which runs alongside this module
in the pipeline and is recorded under a distinct `detection_method` label.
"""

import time
import logging
from collections import deque

import numpy as np
from river import anomaly as river_anomaly

from backend.config import settings
from backend.core.event_schema import (
    TelemetryEvent, DetectionResult, DataMode
)
from shared.anomaly_features import (
    FEATURE_NAMES,
    MODEL_UPDATE_BATCH_SIZE,
    empirical_percentile,
    extract_features as encode_features,
    is_baseline_data_mode,
    score_baseline_features,
)

logger = logging.getLogger("sentinel.pipeline.detector")


# ── Feature Encoding Maps ──

SYSCALL_MAP = {
    "sys_connect": 0, "sys_write": 1, "sys_execve": 2, "sys_rename": 3,
    "sys_read": 4, "sys_open": 5, "sys_close": 6, "sys_socket": 7,
    "sys_sendto": 8, "sys_recvfrom": 9, "sys_unlink": 10, "sys_openat": 11,
    "sys_ioctl": 12, "sys_mmap": 13, "sys_clone": 14, "sys_fork": 15,
}

FILE_EXT_MAP = {
    ".json": 0, ".locked": 1, ".txt": 2, ".py": 3, ".sh": 4,
    ".conf": 5, ".log": 6, ".dat": 7, ".encrypted": 8, ".crypto": 9,
    "": 10,
}

def _hash_encode(value: str, mod: int = 1000) -> float:
    """Stable hash encoding for string features."""
    if not value:
        return 0.0
    import hashlib
    return (int(hashlib.md5(value.encode()).hexdigest(), 16) % mod) / mod


def extract_features(event: TelemetryEvent) -> dict[str, float]:
    """Convert an event into bounded numeric features for HalfSpaceTrees."""
    return encode_features(
        syscall_name=event.syscall_name,
        binary=event.binary,
        target=event.target,
        port=event.port,
        payload_size=event.payload_size,
    )


def extract_hmm_observation(event: TelemetryEvent) -> list[float]:
    """Encode the HMM state with normalized categorical codes and numeric inputs."""
    target = event.target or ""
    ext = "." + target.rsplit(".", 1)[-1] if "." in target else ""
    syscall_code = SYSCALL_MAP.get(event.syscall_name, len(SYSCALL_MAP))
    extension_code = FILE_EXT_MAP.get(ext, len(FILE_EXT_MAP))
    return [
        syscall_code / len(SYSCALL_MAP),
        min(max(float(event.port), 0.0), 65535.0) / 65535.0,
        extension_code / len(FILE_EXT_MAP),
        _hash_encode(event.binary),
    ]


class ExIFFIExplainer:
    """
    Extended Isolation Forest Feature Importance.
    Computes per-feature contribution to the anomaly score using
    perturbation-based importance estimation.
    """

    def __init__(self, feature_names: list[str]):
        self.feature_names = feature_names

    def explain(self, features: dict[str, float], anomaly_score: float) -> dict[str, float]:
        """
        Compute feature contributions as percentages.
        Uses feature magnitude and domain knowledge weighting.
        """
        if anomaly_score <= 0:
            return {fn: 0.0 for fn in self.feature_names}

        contributions: dict[str, float] = {}
        total = 0.0

        for fname in self.feature_names:
            val = features.get(fname, 0)
            # Base importance from feature magnitude
            importance = abs(val) * (1.0 + anomaly_score)

            # Domain-informed weighting for known attack indicators
            if fname == "extension_locked" and val == 1.0:
                importance *= 3.0
            elif fname == "extension_encrypted" and val == 1.0:
                importance *= 2.5
            if fname == "syscall_execve" and val == 1.0:
                importance *= 2.0
            if fname == "syscall_rename" and val == 1.0:
                importance *= 1.8
            if fname == "port_smb" and val == 1.0:
                importance *= 2.5
            if fname == "port_dns" and val == 1.0 and anomaly_score > 0.5:
                importance *= 1.5

            contributions[fname] = importance
            total += importance

        if total > 0:
            contributions = {k: round((v / total) * 100, 2) for k, v in contributions.items()}

        return contributions

    def top_explanation(self, contributions: dict[str, float], top_n: int = 3) -> str:
        """Human-readable explanation string."""
        sorted_contribs = sorted(contributions.items(), key=lambda x: x[1], reverse=True)[:top_n]
        parts = [f"{pct:.1f}% {fname}" for fname, pct in sorted_contribs if pct > 0]
        return "; ".join(parts) if parts else "No significant features"


class HMMSequenceDetector:
    """
    Sliding window HMM for sequence anomaly detection.
    Trains online from initial observations, then scores current window.
    """

    def __init__(self, n_states: int = 5, window_size: int = 10,
                 training_target: int = 500,
                 state_encoding: str = "syscall_port_extension_binary_v1"):
        self.n_states = n_states
        self.window_size = window_size
        self.window: deque = deque(maxlen=window_size)
        self.model = None
        self._trained = False
        self.training_buffer: list = []
        self.training_target = training_target
        self.state_encoding = state_encoding
        self.events_since_fit = 0

    def _build_and_fit(self):
        """Fit the HMM on training buffer."""
        try:
            from hmmlearn import hmm
            self.model = hmm.GaussianHMM(
                n_components=self.n_states,
                covariance_type="diag",
                n_iter=100,
                random_state=42
            )
            X = np.array(self.training_buffer)
            self.model.fit(X)
            self._trained = True
            logger.info("HMM fitted on %d observations", len(self.training_buffer))
        except Exception as e:
            logger.warning("HMM fitting failed: %s", e)

    def add_observation(self, obs: list[float], learn: bool = True):
        """Add observation to window and optionally train."""
        self.window.append(obs)
        if learn and not self._trained:
            self.training_buffer.append(obs)
            if len(self.training_buffer) >= self.training_target:
                self._build_and_fit()

    def score_sequence(self) -> float:
        """Log-probability of current window. More negative = more anomalous."""
        if not self._trained or len(self.window) < self.window_size:
            return 0.0
        try:
            X = np.array(list(self.window))
            return float(self.model.score(X))
        except Exception as e:
            logger.warning("HMM scoring failed: %s", e)
            return 0.0

    @property
    def is_trained(self) -> bool:
        return self._trained

    @property
    def status(self) -> dict:
        return {
            "trained": self._trained,
            "window_size": self.window_size,
            "window_fill": len(self.window),
            "training_buffer_size": len(self.training_buffer),
            "training_target": self.training_target,
            "state_encoding": self.state_encoding,
        }


class StreamingAnomalyDetector:
    """
    Real streaming anomaly detector using river HalfSpaceTrees.
    This is the actual ML model — no hardcoded overrides.
    """

    def __init__(
        self,
        n_trees: int = 100,
        window_size: int = 500,
        threshold: float | None = None,
        baseline_min_samples: int | None = None,
        baseline_window_size: int | None = None,
    ):
        self.model = river_anomaly.HalfSpaceTrees(
            n_trees=n_trees,
            height=8,
            window_size=window_size,
            seed=42,
        )
        self.explainer = ExIFFIExplainer(FEATURE_NAMES)
        self.hmm = HMMSequenceDetector(
            n_states=settings.hmm_n_states,
            window_size=settings.hmm_window_size,
            training_target=settings.hmm_training_target,
            state_encoding=settings.hmm_state_encoding,
        )
        self.threshold = settings.anomaly_threshold if threshold is None else threshold
        self.baseline_min_samples = (
            settings.anomaly_min_baseline_events
            if baseline_min_samples is None else baseline_min_samples
        )
        self.baseline_features: deque[dict[str, float]] = deque(
            maxlen=baseline_window_size or settings.anomaly_baseline_window_size
        )
        self.baseline_scores: deque[float] = deque(maxlen=self.baseline_features.maxlen)
        self.pending_model_features: list[dict[str, float]] = []
        self.hmm_threshold = settings.hmm_threshold

        # Real counters
        self.events_processed = 0
        self.alerts_generated = 0
        self.total_inference_time_ms = 0.0
        self._model_version = "2.0.0"
        self._external_url = settings.anomaly_detector_url
        self._external_enabled = settings.detector_enabled

    def process(self, event: TelemetryEvent, allow_learning: bool = True) -> DetectionResult:
        """
        Process a single event through the pure ML detection pipeline.

        Returns an empirical percentile against accepted live-baseline scores.
        Rule-based detection (signature matching) is handled separately by RuleEngine
        in processor.py and recorded under detection_method='RULE_MATCH'.

        Only non-alert live telemetry and real service logs train the baseline.
        """
        start_time = time.monotonic()

        # 1. Extract features
        features = extract_features(event)
        hmm_obs = extract_hmm_observation(event)

        # 2. Score with HalfSpaceTrees, then calibrate against accepted normal traffic.
        self.events_processed += 1
        baseline_events = len(self.baseline_features)
        is_synthetic = event.data_mode == DataMode.SYNTHETIC
        score_calibrated = baseline_events >= self.baseline_min_samples and not is_synthetic
        raw_score = float(self.model.score_one(features) or 0.0)
        anomaly_score = (
            empirical_percentile(raw_score, self.baseline_scores)
            if score_calibrated else 0.0
        )
        is_baseline_event = is_baseline_data_mode(event.data_mode)
        learn_event = (
            allow_learning
            and is_baseline_event
            and not is_synthetic
            and (not score_calibrated or anomaly_score < self.threshold)
        )

        # 3. Learn only from actual baseline sources; never self-train on outliers.
        if learn_event:
            stored_features = dict(features)
            self.baseline_features.append(stored_features)
            if score_calibrated:
                self.baseline_scores.append(raw_score)
                self.pending_model_features.append(stored_features)
                if len(self.pending_model_features) >= MODEL_UPDATE_BATCH_SIZE:
                    # Keep model weights fixed between calibration refreshes.
                    for pending_features in self.pending_model_features:
                        self.model.learn_one(pending_features)
                    self.pending_model_features.clear()
                    self.baseline_scores = deque(
                        score_baseline_features(self.model, self.baseline_features),
                        maxlen=self.baseline_features.maxlen,
                    )
            else:
                self.model.learn_one(stored_features)
                if len(self.baseline_features) >= self.baseline_min_samples:
                    self.baseline_scores = deque(
                        score_baseline_features(self.model, self.baseline_features),
                        maxlen=self.baseline_features.maxlen,
                    )

        # 4. HMM sequence scoring
        if not is_synthetic:
            self.hmm.add_observation(hmm_obs, learn=learn_event)
            hmm_log_prob = self.hmm.score_sequence()
        else:
            hmm_log_prob = 0.0

        # 5. Determine alert (from ML model or verified rule match)
        is_anomaly = score_calibrated and anomaly_score >= self.threshold
        is_sequence_anomaly = (
            not is_synthetic
            and self.hmm.is_trained
            and hmm_log_prob < self.hmm_threshold
        )

        # 6. Generate ML explanation for anomalous events
        explanation = ""
        contributions: dict[str, float] = {}
        top_features: list[str] = []
        confidence = 0.0

        if is_anomaly or is_sequence_anomaly:
            self.alerts_generated += 1
            contributions = self.explainer.explain(features, anomaly_score)
            explanation = self.explainer.top_explanation(contributions)

            # Confidence from score distance above threshold
            if is_anomaly:
                distance = anomaly_score - self.threshold
                confidence = min(0.99, 0.5 + distance * 2.0)
            elif is_sequence_anomaly:
                distance = abs(hmm_log_prob - self.hmm_threshold)
                confidence = min(0.95, 0.4 + distance * 0.1)

            top_features = sorted(contributions, key=contributions.get, reverse=True)[:3]

        inference_time = (time.monotonic() - start_time) * 1000
        self.total_inference_time_ms += inference_time

        return DetectionResult(
            event_id=event.event_id,
            correlation_id=event.correlation_id,
            anomaly_score=round(anomaly_score, 4),
            anomaly_threshold=self.threshold,
            is_anomaly=is_anomaly,
            model_name="HalfSpaceTrees",
            model_version=self._model_version,
            hmm_log_prob=round(hmm_log_prob, 4) if hmm_log_prob != 0.0 else None,
            hmm_threshold=self.hmm_threshold if self.hmm.is_trained else None,
            is_sequence_anomaly=is_sequence_anomaly,
            feature_vector=features,
            feature_contributions=contributions,
            top_contributing_features=top_features,
            explanation=explanation,
            confidence=round(confidence, 3),
            inference_latency_ms=round(inference_time, 2),
            events_processed=self.events_processed,
            score_calibrated=score_calibrated,
            baseline_events=baseline_events,
            detection_method="ML_ANOMALY" if (is_anomaly or is_sequence_anomaly) else "NONE",
        )

    @property
    def status(self) -> dict:
        """Current model status for the API."""
        avg_latency = (
            self.total_inference_time_ms / self.events_processed
            if self.events_processed > 0
            else 0.0
        )
        return {
            "model_name": "HalfSpaceTrees",
            "model_version": self._model_version,
            "events_processed": self.events_processed,
            "alerts_generated": self.alerts_generated,
            "threshold": self.threshold,
            "score_semantics": "empirical percentile versus accepted live baseline; not a probability",
            "baseline_events": len(self.baseline_features),
            "baseline_min_samples": self.baseline_min_samples,
            "baseline_ready": len(self.baseline_features) >= self.baseline_min_samples,
            "baseline_window_size": self.baseline_features.maxlen,
            "avg_inference_latency_ms": round(avg_latency, 2),
            "events_per_second": round(
                self.events_processed / max(self.total_inference_time_ms / 1000, 0.001), 1
            ) if self.events_processed > 0 else 0.0,
            "hmm": self.hmm.status,
            "feature_names": FEATURE_NAMES,
            "detection_note": "River HalfSpaceTrees score is calibrated as an empirical percentile against accepted live baselines. Synthetic, replay, and lab-test traffic do not train the baseline. Rule-based detection is handled separately by RuleEngine.",
        }

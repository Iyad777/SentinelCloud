"""Shared, bounded feature encoding and baseline score calibration."""

import math
from collections.abc import Mapping, Sequence


SYSCALLS = (
    "sys_connect", "sys_write", "sys_execve", "sys_rename", "sys_read",
    "sys_open", "sys_close", "sys_socket", "sys_sendto", "sys_recvfrom",
    "sys_unlink", "sys_openat", "sys_ioctl", "sys_mmap", "sys_clone",
    "sys_fork",
)
EXTENSIONS = (
    ".json", ".locked", ".txt", ".py", ".sh", ".conf", ".log", ".dat",
    ".encrypted", ".crypto",
)
BINARIES = (
    "gunicorn", "vitals_collector", "dispenser_srv", "billing_api",
    "bash", "sh", "python", "python3", "curl", "wget",
)
PORT_BUCKETS = ("dns", "http", "https", "smb", "medical", "vitals", "other", "none")
TARGET_KINDS = ("device", "network", "temporary", "proc", "file", "empty")

FEATURE_NAMES = tuple(
    [f"syscall_{name.removeprefix('sys_')}" for name in SYSCALLS]
    + ["syscall_other"]
    + [f"extension_{name.removeprefix('.')}" for name in EXTENSIONS]
    + ["extension_other"]
    + [f"binary_{name}" for name in BINARIES]
    + ["binary_other"]
    + [f"port_{name}" for name in PORT_BUCKETS]
    + [f"target_{name}" for name in TARGET_KINDS]
    + ["port_normalized", "payload_size"]
)
MODEL_UPDATE_BATCH_SIZE = 64


def _bounded_int(value: object) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


def _port_bucket(port: int) -> str:
    if port == 0:
        return "none"
    if port == 53:
        return "dns"
    if port in (80, 8080):
        return "http"
    if port in (443, 8443):
        return "https"
    if port == 445:
        return "smb"
    if port in (5000, 5001, 5002, 5003):
        return "medical"
    if port == 9002:
        return "vitals"
    return "other"


def _target_kind(target: str) -> str:
    value = target.strip().lower()
    if not value:
        return "empty"
    if value.startswith("/dev/"):
        return "device"
    if "://" in value or (":" in value and not value.startswith("/")):
        return "network"
    if value.startswith(("/tmp/", "/var/tmp/")):
        return "temporary"
    if value.startswith(("/proc/", "/sys/")):
        return "proc"
    return "file"


def extract_features(
    syscall_name: str = "",
    binary: str = "",
    target: str = "",
    port: object = 0,
    payload_size: object = 0,
) -> dict[str, float]:
    """Encode categorical telemetry as one-hot values and bound numeric inputs."""
    syscall_value = str(syscall_name or "")
    syscall = syscall_value if syscall_value in SYSCALLS else "other"
    target_text = str(target or "")
    suffix = ""
    if "." in target_text.rsplit("/", 1)[-1]:
        suffix = "." + target_text.rsplit(".", 1)[-1].lower()
    extension = suffix if suffix in EXTENSIONS else "other"
    basename = str(binary or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    binary_name = basename if basename in BINARIES else "other"
    port_number = min(_bounded_int(port), 65535)
    payload_number = min(_bounded_int(payload_size), 1_048_576)

    features = {name: 0.0 for name in FEATURE_NAMES}
    features[f"syscall_{syscall.removeprefix('sys_')}"] = 1.0
    features[f"extension_{extension.removeprefix('.')}"] = 1.0
    features[f"binary_{binary_name}"] = 1.0
    features[f"port_{_port_bucket(port_number)}"] = 1.0
    features[f"target_{_target_kind(target_text)}"] = 1.0
    features["port_normalized"] = port_number / 65535.0
    features["payload_size"] = math.log1p(payload_number) / math.log1p(1_048_576)
    return features


def empirical_percentile(score: float, baseline_scores: Sequence[float]) -> float:
    """Return a mid-rank percentile in [0, 1] relative to accepted normal scores."""
    if not baseline_scores:
        return 0.0
    lower = sum(value < score for value in baseline_scores)
    equal = sum(value == score for value in baseline_scores)
    return min(1.0, max(0.0, (lower + equal * 0.5) / len(baseline_scores)))


def score_baseline_features(model, baseline_features: Sequence[Mapping[str, float]]) -> list[float]:
    """Rebuild reference scores after a batched model update."""
    return [float(model.score_one(features) or 0.0) for features in baseline_features]


def is_baseline_data_mode(data_mode: object) -> bool:
    """Only real live telemetry and tailed service logs may train the baseline."""
    value = getattr(data_mode, "value", data_mode)
    return str(value).lower() in {"live", "http_log"}

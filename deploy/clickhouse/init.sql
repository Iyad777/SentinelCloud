CREATE DATABASE IF NOT EXISTS sentinel;

CREATE TABLE IF NOT EXISTS sentinel.telemetry_events
(
    event_id String DEFAULT '',
    correlation_id Nullable(String),
    timestamp DateTime64(3, 'UTC'),
    source String DEFAULT '',
    data_mode String DEFAULT '',
    node String DEFAULT '',
    pod_name String,
    namespace String,
    syscall_name String,
    binary String DEFAULT '',
    target String DEFAULT '',
    port UInt32 DEFAULT 0,
    protocol String DEFAULT '',
    payload_size UInt32 DEFAULT 0,
    params String DEFAULT '{}',
    anomaly_score Nullable(Float64),
    hmm_log_prob Nullable(Float64),
    explanation String DEFAULT '',
    feature_vector String DEFAULT '[]',
    is_alert UInt8 DEFAULT 0
)
ENGINE = MergeTree
ORDER BY (timestamp, namespace, pod_name)
TTL toDateTime(timestamp) + INTERVAL 30 DAY;

CREATE TABLE IF NOT EXISTS sentinel.detection_results
(
    event_id String,
    timestamp DateTime64(3, 'UTC'),
    anomaly_score Float64,
    anomaly_threshold Float64,
    is_anomaly UInt8,
    model_name String,
    explanation String,
    confidence Float64,
    inference_latency_ms Float64,
    score_calibrated UInt8 DEFAULT 1
)
ENGINE = MergeTree
ORDER BY (timestamp, is_anomaly)
TTL toDateTime(timestamp) + INTERVAL 30 DAY;

CREATE TABLE IF NOT EXISTS sentinel.security_alerts
(
    alert_id String,
    correlation_id String,
    timestamp DateTime64(3, 'UTC'),
    pod_name String,
    namespace String,
    severity String,
    root_cause String,
    confidence Float64,
    explanation String,
    diagnosis_json String
)
ENGINE = MergeTree
ORDER BY (timestamp, namespace, pod_name)
TTL toDateTime(timestamp) + INTERVAL 90 DAY;

CREATE TABLE IF NOT EXISTS sentinel.remediation_logs
(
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
)
ENGINE = MergeTree
ORDER BY (timestamp, namespace, pod_name)
TTL toDateTime(timestamp) + INTERVAL 90 DAY;

CREATE TABLE IF NOT EXISTS sentinel.dns_events
(
    timestamp DateTime64(3, 'UTC'),
    pod_name String,
    namespace String,
    query String,
    action String,
    source String,
    details String
)
ENGINE = MergeTree
ORDER BY (timestamp, namespace, pod_name)
TTL toDateTime(timestamp) + INTERVAL 30 DAY;

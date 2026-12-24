#!/usr/bin/env bash
set -euo pipefail

BACKEND_URL="${BACKEND_URL:-http://127.0.0.1:5050}"
PROMETHEUS_URL="${PROMETHEUS_URL:-http://127.0.0.1:9090}"
GRAFANA_URL="${GRAFANA_URL:-http://127.0.0.1:3001}"
CLICKHOUSE_URL="${CLICKHOUSE_URL:-http://127.0.0.1:8123}"
RUN_SYNTHETIC_INGEST="${1:-}"
PYTHON_BIN="${PYTHON_BIN:-}"

if [[ -n "$RUN_SYNTHETIC_INGEST" && "$RUN_SYNTHETIC_INGEST" != "--synthetic" ]]; then
    echo "Usage: bash scripts/verify_stack.sh [--synthetic]" >&2
    exit 2
fi

check_http() {
    local name="$1" url="$2"
    curl --silent --show-error --fail "$url" >/dev/null
    printf 'OK  %s\n' "$name"
}

check_clickhouse_query() {
    local name="$1" query="$2"
    curl --silent --show-error --fail --get \
        --data-urlencode "query=${query}" "$CLICKHOUSE_URL/" >/dev/null
    printf 'OK  %s\n' "$name"
}

echo "Checking local SentinelCloud services..."
check_http "FastAPI backend" "${BACKEND_URL}/api/health"
check_http "Streaming detector" "http://127.0.0.1:8080/health"
check_http "Diagnosis service" "http://127.0.0.1:8081/health"
check_http "MAPE-K controller" "http://127.0.0.1:8083/health"
check_http "Tetragon forwarder API" "http://127.0.0.1:8082/health"
check_http "Prometheus" "${PROMETHEUS_URL}/-/healthy"
check_http "Grafana" "${GRAFANA_URL}/api/health"

for service in "vitals:5000" "drug-dispenser:5001" "ehr:5002" "billing:5003"; do
    name="${service%%:*}"
    port="${service##*:}"
    check_http "Medical service ${name}" "http://127.0.0.1:${port}/health"
done

topics="$(docker compose exec -T kafka kafka-topics \
    --bootstrap-server localhost:9092 --list)"
grep -qx 'sentinel.telemetry' <<<"$topics"
grep -qx 'sentinel.telemetry.normalized' <<<"$topics"
grep -qx 'sentinel.alerts' <<<"$topics"
printf 'OK  Kafka raw, normalized, and alert topics\n'

check_clickhouse_query "ClickHouse telemetry schema" \
    "SELECT count() FROM sentinel.telemetry_events"
check_clickhouse_query "ClickHouse detection schema" \
    "SELECT count() FROM sentinel.detection_results"
check_clickhouse_query "ClickHouse alert schema" \
    "SELECT count() FROM sentinel.security_alerts"
check_clickhouse_query "ClickHouse remediation schema" \
    "SELECT count() FROM sentinel.remediation_logs"
check_clickhouse_query "ClickHouse DNS schema" \
    "SELECT count() FROM sentinel.dns_events"

if [[ "$RUN_SYNTHETIC_INGEST" == "--synthetic" ]]; then
    if [[ -z "$PYTHON_BIN" ]]; then
        for candidate in python3 python; do
            if command -v "$candidate" >/dev/null 2>&1 \
                && "$candidate" -c 'import json' >/dev/null 2>&1; then
                PYTHON_BIN="$candidate"
                break
            fi
        done
    fi
    if [[ -z "$PYTHON_BIN" ]]; then
        echo "Python is required for synthetic telemetry verification." >&2
        exit 1
    fi

    : "${SENTINEL_ADMIN_USER:?Set SENTINEL_ADMIN_USER in the environment}"
    : "${SENTINEL_ADMIN_PASSWORD:?Set SENTINEL_ADMIN_PASSWORD in the environment}"

    login_payload="$("$PYTHON_BIN" -c 'import json, os; print(json.dumps({
        "username": os.environ["SENTINEL_ADMIN_USER"],
        "password": os.environ["SENTINEL_ADMIN_PASSWORD"]
    }))')"
    login_response="$(curl --silent --show-error --fail \
        -H "Content-Type: application/json" \
        --data "$login_payload" "${BACKEND_URL}/api/auth/login")"
    token="$("$PYTHON_BIN" -c 'import json,sys; print(json.load(sys.stdin)["token"])' <<<"$login_response")"

    probe_id="sentinel-verify-$$-$(date +%s)"
    export SENTINEL_VERIFY_ID="$probe_id"
    event_payload="$("$PYTHON_BIN" -c 'import json,os; print(json.dumps({
        "pod_name": "ehr",
        "namespace": "medical",
        "syscall_name": "sys_connect",
        "binary": "sentinel-verify",
        "target": os.environ["SENTINEL_VERIFY_ID"],
        "port": 445,
        "protocol": "TCP",
        "source": "lab_test",
        "params": {"verification": "simulated-only"}
    }))')"
    event_response="$(curl --silent --show-error --fail \
        -H "Authorization: Bearer ${token}" \
        -H "Content-Type: application/json" \
        --data "$event_payload" "${BACKEND_URL}/api/telemetry/ingest")"
    event_id="$("$PYTHON_BIN" -c 'import json,sys; print(json.load(sys.stdin)["event_id"])' <<<"$event_response")"

    telemetry_found=""
    for attempt in $(seq 1 20); do
        telemetry_found="$(curl --silent --show-error --fail --get \
            --data-urlencode "query=SELECT count() FROM sentinel.telemetry_events WHERE event_id='${event_id}'" \
            "$CLICKHOUSE_URL/")"
        telemetry_found="$(tr -d '[:space:]' <<<"$telemetry_found")"
        if [[ "$telemetry_found" =~ ^[0-9]+$ ]] && (( telemetry_found > 0 )); then
            break
        fi
        sleep 1
    done
    [[ "$telemetry_found" =~ ^[0-9]+$ ]] && (( telemetry_found > 0 ))
    printf 'OK  Simulated telemetry persisted to ClickHouse (%s)\n' "$event_id"

    detector_found=""
    for attempt in $(seq 1 20); do
        detector_found="$(curl --silent --show-error --fail --get \
            --data-urlencode "query=SELECT count() FROM sentinel.detection_results WHERE event_id='${event_id}'" \
            "$CLICKHOUSE_URL/")"
        detector_found="$(tr -d '[:space:]' <<<"$detector_found")"
        if [[ "$detector_found" =~ ^[0-9]+$ ]] && (( detector_found > 0 )); then
            break
        fi
        sleep 1
    done
    [[ "$detector_found" =~ ^[0-9]+$ ]] && (( detector_found > 0 ))
    printf 'OK  Streaming detector result persisted (%s)\n' "$event_id"

    diagnosis_payload='{"pod_name":"ehr","namespace":"medical"}'
    diagnosis_response="$(curl --silent --show-error --fail \
        -H "Content-Type: application/json" \
        --data "$diagnosis_payload" "http://127.0.0.1:8081/diagnose")"
    root_cause="$("$PYTHON_BIN" -c 'import json,sys; print(json.load(sys.stdin)["root_cause"])' <<<"$diagnosis_response")"
    [[ "$root_cause" == "compromise" ]]
    printf 'OK  Diagnosis classified the simulated port-445 event (%s)\n' "$root_cause"

    mape_health="$(curl --silent --show-error --fail "http://127.0.0.1:8083/health")"
    simulation_mode="$("$PYTHON_BIN" -c 'import json,sys; print(str(json.load(sys.stdin).get("simulation_mode", False)).lower())' <<<"$mape_health")"
    [[ "$simulation_mode" == "true" ]] || {
        echo "MAPE-K simulation mode must be enabled before synthetic remediation." >&2
        exit 1
    }
    remediation_payload="$("$PYTHON_BIN" -c 'import json,os; print(json.dumps({
        "pod_name": "ehr",
        "namespace": "medical",
        "alert_name": "verify-" + os.environ["SENTINEL_VERIFY_ID"]
    }))')"
    remediation_response="$(curl --silent --show-error --fail \
        -H "Content-Type: application/json" \
        --data "$remediation_payload" "http://127.0.0.1:8083/remediate")"
    remediation_success="$("$PYTHON_BIN" -c 'import json,sys; print(str(json.load(sys.stdin).get("success", False)).lower())' <<<"$remediation_response")"
    [[ "$remediation_success" == "true" ]]

    remediation_found=""
    for attempt in $(seq 1 10); do
        remediation_found="$(curl --silent --show-error --fail --get \
            --data-urlencode "query=SELECT count() FROM sentinel.remediation_logs WHERE incident_id='verify-${probe_id}' AND success=1" \
            "$CLICKHOUSE_URL/")"
        remediation_found="$(tr -d '[:space:]' <<<"$remediation_found")"
        if [[ "$remediation_found" =~ ^[0-9]+$ ]] && (( remediation_found > 0 )); then
            break
        fi
        sleep 1
    done
    [[ "$remediation_found" =~ ^[0-9]+$ ]] && (( remediation_found > 0 ))
    printf 'OK  MAPE-K simulated remediation recorded in ClickHouse\n'

    backup_response="$(curl --silent --show-error --fail \
        -H "Authorization: Bearer ${token}" \
        "${BACKEND_URL}/api/backup/database/status")"
    backup_ready="$("$PYTHON_BIN" -c 'import json,sys; data=json.load(sys.stdin); latest=data.get("latest_backup") or {}; print(str(bool(data.get("scheduler_running") and data.get("clickhouse_enabled") and (not latest or latest.get("status") == "verified"))).lower())' <<<"$backup_response")"
    [[ "$backup_ready" == "true" ]]
    printf 'OK  Database backup scheduler is active with ClickHouse enabled\n'
fi

if [[ "${VERIFY_KUBERNETES:-false}" == "true" ]]; then
    kubectl -n kube-system rollout status daemonset/cilium --timeout=30s
    kubectl -n kube-system rollout status daemonset/tetragon --timeout=30s
    kubectl -n kube-system rollout status deployment/hubble-relay --timeout=30s
    kubectl -n kube-system rollout status deployment/hubble-ui --timeout=30s
    kubectl -n falco rollout status daemonset/falco --timeout=30s
    kubectl -n falco rollout status deployment/falco-falcosidekick --timeout=30s
    kubectl -n gatekeeper-system rollout status deployment/gatekeeper-controller-manager --timeout=30s
    kubectl -n sentinel wait --for=condition=Ready kafka/kafka --timeout=30s
    kubectl -n sentinel wait --for=condition=Complete job/sentinel-clickhouse-init --timeout=30s
    kubectl -n sentinel rollout status deployment/streaming-anomaly-detector --timeout=30s
    kubectl -n sentinel rollout status deployment/diagnosis-service --timeout=30s
    kubectl -n sentinel rollout status daemonset/tetragon-kafka-forwarder --timeout=30s
    kubectl -n sentinel rollout status deployment/mape-k-controller --timeout=30s
    kubectl -n sentinel rollout status deployment/sentinel-backend --timeout=30s
    kubectl -n medical rollout status deployment/ehr --timeout=30s
    kubectl -n medical rollout status deployment/vitals --timeout=30s
    kubectl -n medical rollout status deployment/drug-dispenser --timeout=30s
    kubectl -n medical rollout status deployment/billing --timeout=30s
    kubectl -n sentinel wait --for=condition=Ready pods -l clickhouse.altinity.com/chi=clickhouse --timeout=30s
    kubectl -n observability wait --for=condition=Ready pods -l app.kubernetes.io/instance=sentinel-observability --timeout=60s
    kubectl get runtimeclass kata-qemu >/dev/null
    printf 'OK  Kubernetes core workloads and Kata RuntimeClass\n'
fi

echo "Verification completed. No attack traffic, shell payloads, DNS TXT queries, or file mutations were performed."

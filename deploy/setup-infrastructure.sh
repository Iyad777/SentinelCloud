#!/bin/bash
# ============================================================================
# SentinelCloud-Advanced: Infrastructure Setup Script
# ============================================================================
# This script sets up the complete K3s infrastructure for SentinelCloud.
# Run on the control-plane node (or locally with multipass/minikube).
#
# Prerequisites:
#   - Ubuntu 22.04 LTS
#   - Minimum 4 CPU, 8GB RAM per node
#   - Helm v3+ installed
#   - kubectl configured
#
# Usage:
#   chmod +x setup-infrastructure.sh
#   ./setup-infrastructure.sh
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

log_info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }
log_step()  { echo -e "\n${BLUE}══════════════════════════════════════════════════${NC}"; echo -e "${BLUE}  $1${NC}"; echo -e "${BLUE}══════════════════════════════════════════════════${NC}"; }

# ============================================================================
# Step 1: Install K3s (if not already installed)
# ============================================================================
install_k3s() {
    log_step "Step 1: Installing K3s"

    if command -v k3s >/dev/null 2>&1; then
        log_info "K3s already installed: $(k3s --version)"
    else
        log_info "Installing K3s without default CNI (Cilium will be the CNI)..."
        curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="--flannel-backend=none --disable-network-policy --disable=traefik" sh -
    fi

    log_info "Waiting for the K3s API..."
    for attempt in $(seq 1 60); do
        if sudo k3s kubectl get nodes >/dev/null 2>&1; then
            break
        fi
        sleep 2
    done
    sudo k3s kubectl get nodes >/dev/null

    # Keep any existing kubeconfig untouched; use a SentinelCloud-specific file.
    mkdir -p ~/.kube
    if [ -z "${KUBECONFIG:-}" ]; then
        kubeconfig_path="$HOME/.kube/sentinel-k3s.yaml"
        if [ ! -f "$kubeconfig_path" ]; then
            sudo cp /etc/rancher/k3s/k3s.yaml "$kubeconfig_path"
            sudo chown "$(id -u):$(id -g)" "$kubeconfig_path"
            chmod 600 "$kubeconfig_path"
        fi
        export KUBECONFIG="$kubeconfig_path"
    fi

    log_info "K3s installed successfully"
}

# ============================================================================
# Step 2: Install Helm (if not already installed)
# ============================================================================
install_helm() {
    log_step "Step 2: Installing Helm"

    if command -v helm &> /dev/null; then
        log_info "Helm already installed: $(helm version --short)"
        return
    fi

    curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash
    log_info "Helm installed: $(helm version --short)"
}

# ============================================================================
# Step 3: Install Cilium
# ============================================================================
install_cilium() {
    log_step "Step 3: Installing Cilium 1.20.6 CNI with Hubble and SPIRE"

    helm repo add --force-update cilium https://helm.cilium.io/
    helm repo update

    helm upgrade --install cilium cilium/cilium \
        --version 1.20.6 \
        --namespace kube-system \
        --values "${PROJECT_ROOT}/deploy/helm-values/cilium.yaml" \
        --wait --timeout 5m

    log_info "Waiting for Cilium to be ready..."
    kubectl -n kube-system rollout status daemonset/cilium --timeout=180s
    kubectl -n kube-system rollout status deployment/cilium-operator --timeout=180s
    log_info "Cilium installed and healthy"
}

install_kata() {
    log_step "Installing Kata Containers runtime"
    helm repo add --force-update kata-containers https://kata-containers.github.io/kata-containers
    helm repo update
    helm upgrade --install kata-deploy kata-containers/kata-deploy \
        --namespace kube-system --create-namespace \
        --wait --timeout 10m
    kubectl -n kube-system rollout status daemonset/kata-deploy --timeout=300s

    if ! kubectl get runtimeclass kata-qemu >/dev/null 2>&1; then
        if kubectl get runtimeclass kata-qemu-runtime-rs >/dev/null 2>&1; then
            handler="$(kubectl get runtimeclass kata-qemu-runtime-rs -o jsonpath='{.handler}')"
            cat <<EOF | kubectl apply -f -
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: kata-qemu
handler: ${handler}
overhead:
  podFixed:
    cpu: "250m"
    memory: "160Mi"
scheduling:
  nodeSelector:
    katacontainers.io/kata-runtime: "true"
EOF
        else
            log_error "Kata installed, but neither kata-qemu nor kata-qemu-runtime-rs RuntimeClass exists"
            return 1
        fi
    fi
    log_info "Kata RuntimeClass kata-qemu is available"
}

install_inspektor_gadget() {
    log_step "Installing Inspektor Gadget CLI, CRDs, and operator"
    export PATH="${KREW_ROOT:-$HOME/.krew}/bin:$PATH"
    if ! kubectl krew version >/dev/null 2>&1; then
        local os arch tmpdir installer
        os="$(uname | tr '[:upper:]' '[:lower:]')"
        arch="$(uname -m)"
        case "$arch" in
            x86_64) arch=amd64 ;;
            aarch64) arch=arm64 ;;
            *) log_error "Unsupported architecture for kubectl-krew: $arch"; return 1 ;;
        esac
        tmpdir="$(mktemp -d)"
        installer="krew-${os}_${arch}"
        (
            cd "$tmpdir"
            curl -fsSLO "https://github.com/kubernetes-sigs/krew/releases/latest/download/${installer}.tar.gz"
            tar zxvf "${installer}.tar.gz"
            "./${installer}" install krew
        )
        rm -f "${tmpdir}/${installer}.tar.gz" "${tmpdir}/${installer}"
        rmdir "$tmpdir"
        export PATH="${KREW_ROOT:-$HOME/.krew}/bin:$PATH"
    fi
    if ! kubectl krew list | grep -qx gadget; then
        kubectl krew install gadget
    fi
    kubectl gadget deploy
    log_info "Inspektor Gadget deployed; legacy Trace CRs are not applied by this script"
}

# ============================================================================
# Step 4: Install Tetragon
# ============================================================================
install_tetragon() {
    log_step "Step 4: Installing Tetragon (eBPF observability)"

    helm upgrade --install tetragon cilium/tetragon \
        --namespace kube-system \
        --set tetragon.enabled=true \
        --wait --timeout 3m

    kubectl wait --for=condition=Established \
        crd/tracingpolicies.cilium.io --timeout=120s
    kubectl apply -f "${PROJECT_ROOT}/deploy/manifests/tetragon-medical-tracing-policy.yaml"
    log_info "Tetragon installed and syscall policy applied"
}

# ============================================================================
# Step 5: Install Falco
# ============================================================================
install_falco() {
    log_step "Step 5: Installing Falco (runtime security)"

    helm repo add --force-update falcosecurity https://falcosecurity.github.io/charts
    helm repo update

    helm upgrade --install falco falcosecurity/falco \
        --namespace falco --create-namespace \
        --values "${PROJECT_ROOT}/deploy/helm-values/falco.yaml" \
        --set-file "customRules.sentinel_rules.yaml=${PROJECT_ROOT}/policies/falco/sentinel_rules.yaml" \
        --wait --timeout 5m

    log_info "Falco and Falcosidekick installed"
}

# ============================================================================
# Step 6: Install Gatekeeper (OPA)
# ============================================================================
install_gatekeeper() {
    log_step "Step 6: Installing OPA Gatekeeper"

    helm repo add --force-update gatekeeper https://open-policy-agent.github.io/gatekeeper/charts
    helm repo update

    helm upgrade --install gatekeeper gatekeeper/gatekeeper \
        --namespace gatekeeper-system --create-namespace \
        --set replicas=1 \
        --wait --timeout 3m

    log_info "Gatekeeper installed"

    kubectl -n gatekeeper-system rollout status deployment/gatekeeper-controller-manager --timeout=180s
    kubectl wait --for=condition=Established \
        crd/constrainttemplates.templates.gatekeeper.sh --timeout=120s

    # Create templates, wait for their generated CRDs, then create constraints.
    log_info "Applying Gatekeeper templates..."
    kubectl apply -f "${PROJECT_ROOT}/policies/opa-gatekeeper/constraints.yaml"
    kubectl wait --for=condition=Established \
        crd/denysmbegresses.constraints.gatekeeper.sh \
        crd/denyhostnetworks.constraints.gatekeeper.sh \
        crd/denyexternalingresses.constraints.gatekeeper.sh \
        --timeout=120s
    log_info "Applying Gatekeeper constraints..."
    kubectl apply -f "${PROJECT_ROOT}/policies/opa-gatekeeper/constraints-only.yaml"
}

# ============================================================================
# Step 7: Install Kafka (Strimzi)
# ============================================================================
install_kafka() {
    log_step "Step 7: Installing Kafka (Strimzi Operator)"

    kubectl get namespace sentinel >/dev/null 2>&1 || kubectl create namespace sentinel

    kubectl apply -f 'https://strimzi.io/install/0.40.0?namespace=sentinel'

    # Wait for Strimzi operator
    kubectl -n sentinel wait --for=condition=Ready pods -l name=strimzi-cluster-operator --timeout=180s

    # Create Kafka cluster
    cat <<EOF | kubectl apply -f -
apiVersion: kafka.strimzi.io/v1beta2
kind: Kafka
metadata:
  name: kafka
  namespace: sentinel
spec:
  kafka:
    version: 3.7.0
    replicas: 1
    listeners:
      - name: plain
        port: 9092
        type: internal
        tls: false
    storage:
      type: ephemeral
    config:
      offsets.topic.replication.factor: 1
      transaction.state.log.replication.factor: 1
      transaction.state.log.min.isr: 1
  zookeeper:
    replicas: 1
    storage:
      type: ephemeral
EOF

    log_info "Waiting for Kafka cluster readiness..."
    kubectl -n sentinel wait --for=condition=Ready kafka/kafka --timeout=300s

    # Create topics
    for topic in sentinel-telemetry sentinel-telemetry-normalized sentinel-alerts; do
        if [ "$topic" = "sentinel-telemetry" ]; then
            topic_name="sentinel.telemetry"
        elif [ "$topic" = "sentinel-telemetry-normalized" ]; then
            topic_name="sentinel.telemetry.normalized"
        else
            topic_name="sentinel.alerts"
        fi
        cat <<EOF | kubectl apply -f -
apiVersion: kafka.strimzi.io/v1beta2
kind: KafkaTopic
metadata:
  name: ${topic}
  namespace: sentinel
  labels:
    strimzi.io/cluster: kafka
spec:
  topicName: ${topic_name}
  partitions: 3
  replicas: 1
EOF
    done

    log_info "Kafka topics created"
}

# ============================================================================
# Step 8: Install ClickHouse
# ============================================================================
install_clickhouse() {
    log_step "Step 8: Installing ClickHouse"

    # Install ClickHouse operator
    kubectl apply -f https://raw.githubusercontent.com/Altinity/clickhouse-operator/master/deploy/operator/clickhouse-operator-install-bundle.yaml
    kubectl wait --for=condition=Established \
        crd/clickhouseinstallations.clickhouse.altinity.com --timeout=180s

    # Create ClickHouse instance
    cat <<EOF | kubectl apply -f -
apiVersion: clickhouse.altinity.com/v1
kind: ClickHouseInstallation
metadata:
  name: clickhouse
  namespace: sentinel
spec:
  configuration:
    clusters:
      - name: sentinel
        layout:
          shardsCount: 1
          replicasCount: 1
    users:
      default/networks/ip: "::/0"
  defaults:
    templates:
      dataVolumeClaimTemplate: data-volume
  templates:
    volumeClaimTemplates:
      - name: data-volume
        spec:
          accessModes:
            - ReadWriteOnce
          resources:
            requests:
              storage: 10Gi
EOF

    kubectl apply -f "${PROJECT_ROOT}/deploy/manifests/clickhouse-service.yaml"
    kubectl create configmap sentinel-clickhouse-schema \
        --namespace sentinel \
        --from-file=init.sql="${PROJECT_ROOT}/deploy/clickhouse/init.sql" \
        --dry-run=client -o yaml | kubectl apply -f -

    log_info "Waiting for ClickHouse service endpoints..."
    for attempt in $(seq 1 60); do
        endpoint="$(kubectl -n sentinel get endpoints clickhouse \
            -o jsonpath='{.subsets[0].addresses[0].ip}' 2>/dev/null || true)"
        if [ -n "$endpoint" ]; then
            break
        fi
        sleep 5
    done
    if [ -z "${endpoint:-}" ]; then
        log_error "ClickHouse did not publish a ready service endpoint"
        return 1
    fi

    kubectl -n sentinel delete job sentinel-clickhouse-init --ignore-not-found=true
    cat <<EOF | kubectl apply -f -
apiVersion: batch/v1
kind: Job
metadata:
  name: sentinel-clickhouse-init
  namespace: sentinel
spec:
  backoffLimit: 3
  activeDeadlineSeconds: 300
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: schema
          image: clickhouse/clickhouse-server:23.8
          command:
            - /bin/sh
            - -c
            - |
              until clickhouse-client --host clickhouse --query 'SELECT 1' >/dev/null 2>&1; do sleep 2; done
              clickhouse-client --host clickhouse --multiquery < /schema/init.sql
          volumeMounts:
            - name: schema
              mountPath: /schema
              readOnly: true
      volumes:
        - name: schema
          configMap:
            name: sentinel-clickhouse-schema
EOF
    kubectl -n sentinel wait --for=condition=Complete job/sentinel-clickhouse-init --timeout=300s
    log_info "ClickHouse initialized with telemetry, alert, remediation, and DNS tables"
}

# ============================================================================
# Install Prometheus and Grafana
# ============================================================================
install_observability() {
    log_step "Installing Prometheus and Grafana"
    helm repo add --force-update prometheus-community https://prometheus-community.github.io/helm-charts
    helm repo update
    helm upgrade --install sentinel-observability \
        prometheus-community/kube-prometheus-stack \
        --namespace observability --create-namespace \
        --values "${PROJECT_ROOT}/deploy/observability/kube-prometheus-values.yaml" \
        --set-file "grafana.dashboards.default.sentinelcloud.json=${PROJECT_ROOT}/deploy/grafana/dashboards/sentinelcloud-overview.json" \
        --wait --timeout 10m
    log_info "Prometheus and Grafana installed"
}

# ============================================================================
# Step 9: Deploy SecurityAlert CRD
# ============================================================================
install_crd() {
    log_step "Step 9: Installing SecurityAlert CRD"
    kubectl apply -f "${PROJECT_ROOT}/deploy/manifests/securityalert-crd.yaml"
    kubectl wait --for=condition=Established \
        crd/securityalerts.sentinel.io --timeout=120s
    kubectl create configmap sentinel-remediate-playbook \
        --namespace sentinel \
        --from-file=remediate_pod.yml="${PROJECT_ROOT}/deploy/ansible/remediate_pod.yml" \
        --dry-run=client -o yaml | kubectl apply -f -
    log_info "SecurityAlert CRD installed"
}

# ============================================================================
# Step 10: Deploy Cilium Network Policies
# ============================================================================
install_network_policies() {
    log_step "Step 10: Applying Cilium Network Policies"
    kubectl get namespace medical >/dev/null 2>&1 || kubectl create namespace medical
    kubectl apply -f "${PROJECT_ROOT}/policies/cilium/baseline-policies.yaml"
    log_info "Cilium network policies applied"
}

# ============================================================================
# Main
# ============================================================================
main() {
    echo -e "\n${GREEN}╔════════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║  SentinelCloud-Advanced Infrastructure Setup          ║${NC}"
    echo -e "${GREEN}║  eBPF-Driven Autonomous Cyber-Resilience              ║${NC}"
    echo -e "${GREEN}╚════════════════════════════════════════════════════════╝${NC}\n"

    install_k3s
    install_helm
    kubectl get namespace sentinel >/dev/null 2>&1 || kubectl create namespace sentinel
    kubectl get namespace medical >/dev/null 2>&1 || kubectl create namespace medical
    install_cilium
    install_tetragon
    install_inspektor_gadget
    install_kata
    install_falco
    install_gatekeeper
    install_kafka
    install_clickhouse
    install_observability
    install_crd
    install_network_policies

    echo -e "\n${GREEN}╔════════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║  Infrastructure setup complete!                        ║${NC}"
    echo -e "${GREEN}║                                                        ║${NC}"
    echo -e "${GREEN}║  Next steps:                                           ║${NC}"
    echo -e "${GREEN}║  1. Build and push the SentinelCloud service images   ║${NC}"
    echo -e "${GREEN}║  2. Create sentinel-backend-secrets in sentinel        ║${NC}"
    echo -e "${GREEN}║  3. helm upgrade --install sentinel ./deploy/sentinel-chart -n sentinel ║${NC}"
    echo -e "${GREEN}║  4. Run bash scripts/verify_stack.sh                  ║${NC}"
    echo -e "${GREEN}╚════════════════════════════════════════════════════════╝${NC}\n"
}

main "$@"

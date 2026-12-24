# SentinelCloud-Advanced
## eBPF-Driven Autonomous Cyber-Resilience for Medical Microservices

## Overview
SentinelCloud-Advanced is a cyber-resilience platform that protects critical medical microservices against advanced threats such as ransomware, lateral movement, and data exfiltration. It combines two independently-recorded detection systems — a MITRE-mapped signature rule engine and an online streaming ML model (HalfSpaceTrees + HMM) — with real-time telemetry, causal root-cause diagnosis, and autonomous remediation using the MAPE-K control loop.

Real Falco/eBPF and HTTP-log telemetry is available when those integrations are configured. The PC2 client is a separate demo path: it submits synthetic event records to the API and does not execute attack commands, scan networks, encrypt files, or transfer data.

The system operates in three modes:
- **LIVE**: Full Kubernetes cluster with real infrastructure (Tetragon, Kafka, ClickHouse, Cilium).
- **LAB**: Local Docker Compose environment with real services and containerized dependencies. Container restart policies recover from process exits; Docker-based incident remediation is opt-in and requires the dedicated override file.
- **DEV**: Single-machine development mode with in-process ML. Docker remediation is disabled by default.

## Architecture
See [docs/architecture.md](docs/architecture.md) for detailed design and diagrams.

## Quick Start

### Prerequisites
- Python 3.11+
- Node.js 18+
- Docker & Docker Compose (for LAB mode)

### DEV Mode (No Docker)
1. Set up backend virtual environment and dependencies:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r backend/requirements.txt
   ```

2. Install frontend dependencies:
   ```bash
   npm install
   ```

3. Launch both backend and frontend using the unified developer runner:
   ```bash
   ./scripts/dev-start.sh
   # or
   ./start_range.sh
   ```

4. Access the dashboard:
   - **Command Center**: [http://localhost:3000](http://localhost:3000)
   - **Backend API**: [http://localhost:5050](http://localhost:5050)
   - **API Docs**: [http://localhost:5050/docs](http://localhost:5050/docs)
   - Default credentials: `admin` / `sentinel-admin-2026`

---

### LAB Mode (Docker Compose)
1. Ensure Docker is running.
2. Start the complete lab environment:
   ```bash
   ./scripts/lab-start.sh
   ```
   This launches:
   - Zookeeper (:2181), Kafka (:9092), ClickHouse (:8123, :9000)
   - Medical microservices: vitals (:5000), drug-dispenser (:5001), ehr (:5002), billing (:5003)
   - Intelligence services: anomaly-detector (:8080), diagnosis (:8081), MAPE-K controller (:8083)
   - SentinelCloud backend (:5050)

3. Check health across all services:
   ```bash
   ./scripts/health-check.sh
   ```

   For this local-only simulation, the default web logins are `admin` /
   `sentinel-admin-2026` for both SentinelCloud and Grafana. The `.env` file
   uses a private random JWT key; do not reuse these demo passwords on a
   network-facing deployment.

   Kafka routes raw telemetry to the backend and processed telemetry to the
   standalone streaming detector. The detector stores its results separately
   from telemetry events to avoid duplicate dashboard log rows. The local
   MAPE-K controller runs in explicit simulation mode: it records a remediation
   result but does not change Kubernetes or Docker workloads.

4. Stop all services when finished:
   ```bash
   ./scripts/stop-all.sh
   ```

---

## Running Tests

Execute the automated test suite with pytest:

```bash
# Unit tests
pytest tests/unit -v

# API tests
pytest tests/api -v

# Integration tests (skips automatically if services are offline)
pytest -m integration tests/integration -v

# Run all non-integration tests
pytest -m "not integration" -v
```

---

## Running Telemetry Simulations

The PC2 client submits synthetic telemetry records for detection demonstrations. It does not perform the behavior described by the scenario names:

```bash
python testing/pc2_client.py --list-scenarios
```

Use only against your own SentinelCloud backend. The test client authenticates and posts event JSON; it does not scan or control the named service.

---

## Project Structure

```text
sentinel-cloud/
├── backend/          # FastAPI + Socket.IO backend (auth, ML pipeline, routes)
├── app/              # Next.js 15 Resilience Dashboard (React, Tailwind v4)
├── components/       # Shared UI components (metric cards, telemetry table, etc.)
├── services/
│   ├── medical/      # Medical microservices (vitals, ehr, drug-dispenser, billing)
│   ├── intelligence/ # Streaming anomaly detector & diagnosis service
│   └── orchestrator/ # MAPE-K remediation controller
├── testing/          # Lab testing harness and attack scenarios
├── tests/            # Automated test suite (unit, api, integration)
├── deploy/           # Kubernetes manifests & Helm charts
├── policies/         # Cilium, Falco, OPA Gatekeeper policies
├── scripts/          # Control scripts (dev-start, lab-start, health-check, stop-all)
├── docker-compose.yml# Complete local LAB stack
├── docs/             # Technical and architectural documentation
└── README.md
```

## Two-PC Hybrid Demo: Render + Private Docker Lab

Use Render for a public presentation of the dashboard and simulated telemetry. Keep real Docker control on PC1 in a private lab. PC2's client only posts synthetic telemetry; it never runs the attack described by a scenario name. Do not expose Docker, the Docker socket, or the medical-service ports to the Internet.

### Public Render demo (simulation only)

The `render.yaml` blueprint creates a backend and a Next.js dashboard. Connect the repository in Render as a Blueprint and review both services. Set unique `SENTINEL_ADMIN_USER` and `SENTINEL_ADMIN_PASSWORD` values when prompted; the JWT key is generated. The backend CORS origin is limited to the dashboard's Render hostname. The free services have ephemeral storage: logs, SQLite data, and backups may disappear on restart or redeploy. Docker/Kubernetes remediation is disabled on Render.

After both services deploy, open the dashboard URL and log in with the credentials you set in Render. From PC2, use the backend's HTTPS URL with the client (see below). This route demonstrates telemetry ingestion and detection only; it cannot restart PC1's containers.

### Private PC1 lab (real container restart is opt-in)

1. On PC1, start Docker Desktop / the Docker Engine and create `.env` from `.env.example`:
   ```powershell
   Copy-Item .env.example .env
   ```
   Replace the placeholder admin password and secret key. Keep `SENTINEL_BIND_IP=127.0.0.1` for local-only access, or set it to PC1's VPN interface IP if PC2 must reach the lab backend.
2. Start the dashboard and backend using the project's Windows or Linux setup. For the Docker lab, use:
   ```powershell
   docker compose up -d --build
   ```
   Start the frontend separately with `npm run dev`; open `http://localhost:3000` on PC1. Backend health is at `http://localhost:5050/api/health`.
3. Compose publishes its other service ports only to PC1's loopback interface. If PC2 needs the backend, use a VPN (for example, a private mesh VPN) and restrict PC1's firewall to that VPN interface/address. Do not port-forward the backend or medical-service ports from the Internet.
4. By default, Compose restarts containers when their main process exits; an unhealthy status alone does not trigger a restart. Incident-driven Docker stop/restart actions are also disabled. To opt into those actions on a dedicated, disposable lab machine only, start with the override:
   ```powershell
   docker compose -f docker-compose.yml -f docker-compose.remediation.yml up -d --build
   ```
   This gives the backend Docker socket access, which is effectively administrator control of the Docker host. Never use this override on Render, a personal workstation with valuable containers, or an Internet-exposed backend. If the socket is unavailable, real remediation is not enabled; do not treat a recorded/simulated action as a restarted container.

### PC2 telemetry client

Install Python 3 and `requests` on PC2. For the public demo, set the URL to the Render backend's HTTPS URL. For private container remediation, use PC1's VPN IP and port `5050` (HTTP is protected by the VPN tunnel):

```powershell
python -m pip install requests
python testing/pc2_client.py --pc1-url https://sentinel-cloud-backend.onrender.com --check
python testing/pc2_client.py --pc1-url https://sentinel-cloud-backend.onrender.com --scenario recon --target-pod vitals
```

The client prompts for the admin password without echoing it. Replace the sample Render hostname with the actual backend URL shown in your Render dashboard. To target PC1's private lab, substitute `http://<PC1-VPN-IP>:5050`. `--check` verifies connectivity; scenarios submit synthetic event JSON and can invoke configured remediation only on the private lab where the Docker override is enabled. Confirm a real restart with the PC1 dashboard and `docker compose ps`; a PC2 scenario report alone is not proof of container recovery.

### Database backups and restore

In the Docker Compose lab, the backend creates an online SQLite snapshot and a native ClickHouse snapshot every 15 minutes by default (configurable with `DATABASE_BACKUP_INTERVAL_MINUTES`); it retains verified snapshots for 7 days by default (`DATABASE_BACKUP_RETENTION_DAYS`). The Recovery page also supports manual creation and restore. SQLite integrity and snapshot hashes are checked before restore. Before replacing databases, restore creates a fresh recovery point and attempts to roll back to it if either database restore fails.

SQLite data and backup indexes persist in the `backend_data` volume; ClickHouse data persists in `clickhouse_data`; both snapshot files are stored in the separate `database_backups` volume. Preserve all three by avoiding `docker compose down -v`. These volumes are still on the same host and disk: copy or replicate backups off-host for real disaster recovery. The service-level golden-baseline restore restores fixture files and is separate from database restore. Render's ephemeral filesystem is not a durable backup target; do not rely on it for retained recovery points.

---

## Operating Environment & Telemetry Notes

- **Anomaly scores**: The live score is an empirical percentile against accepted live/HTTP-log baseline scores, not a probability. The model warms up on 100 real baseline events by default; scores remain uncalibrated during warm-up. Synthetic demo events, replay traffic, rule-confirmed alerts, and high-scoring outliers do not train the baseline. After warm-up, the model learns in batches of 64 accepted events and refreshes the reference scores after each update, preventing model drift from making routine traffic look anomalous. The default alert threshold is the 99th percentile (`ANOMALY_THRESHOLD=0.99`).

- **macOS Development**:
  Linux kernel eBPF probes and Cilium/Tetragon kernel hooks require a Linux host. On macOS, the platform runs in `DEV` mode: telemetry ingestion (Falco webhook, HTTP log tailing), real ML streaming anomaly detection (HalfSpaceTrees + HMM), rule-engine detection, root-cause diagnosis, and MAPE-K lifecycle logic all execute in-process. Kernel-level syscall capture is provided by running Falco in a Linux VM (e.g., UTM) with the medical services in Docker — see `deploy/utm-setup.md`.
- **Linux / Kubernetes Deployment**:
  In a Linux or Kubernetes cluster, Falco (or Tetragon via the Kafka forwarder) streams kernel-level events into the same ingestion pipeline.
- **K3s stack setup**:
  On Ubuntu 22.04, `deploy/setup-infrastructure.sh` installs K3s without Flannel,
  Cilium 1.20.6 with WireGuard and SPIRE-backed mutual authentication, Tetragon,
  Inspektor Gadget, Kata, Falco/Falcosidekick, Gatekeeper, Strimzi Kafka,
  ClickHouse, Prometheus, and Grafana. Build and publish the service images,
  create the `sentinel-backend-secrets` Kubernetes Secret from protected files
  (`secret-key`, `admin-user`, and `admin-password`), then install
  `deploy/sentinel-chart` into the `sentinel` namespace. Kata needs compatible
  host virtualization and a ready Kata runtime on the node hosting EHR.
  The current Windows LAB runs the application stack in Docker Desktop; it does
  not run K3s, Kata, Cilium, SPIRE, Falco, or kernel eBPF probes. The K3s setup
  script and manifests are a separate Ubuntu deployment path. `DNSInspectionPolicy`
  remains declarative only: no DNSObelisk controller or enforcement is installed.
- **Local observability**:
  Docker Compose provides Prometheus at `http://localhost:9090` and Grafana at
  `http://localhost:3001`; set `GRAFANA_ADMIN_PASSWORD` in `.env`. Run
  `bash scripts/verify_stack.sh` for health/schema checks. Adding
  `--synthetic` sends a clearly labeled port-445 telemetry record for the local
  EHR simulation, then checks detection, diagnosis, simulated MAPE-K logging,
  and the database-backup scheduler. It does not open a network connection or
  change a workload; MAPE-K simulation mode must be enabled.
- **Event Provenance**:
  All events are explicitly labeled in the UI and data model:
  - `http` (API Test / PC2): Injected by the external authorized test client or lab scenario runner
  - `http_log`: Tailed from the real JSON access logs of the running medical services (Flask services emit structured logs; the backend tails and abstracts HTTP to syscall semantics)
  - `falco`: Real kernel-level syscall events captured by Falco's eBPF probe on a Linux host/VM and delivered to the backend via authenticated webhook
  - `synthetic`: Clearly-labeled baseline warm-up events emitted only during the online model's cold-start period; they stop after 500 events and never claim to be live
  - `replay` / `lab_test`: Deterministic benchmark replay and lab-injected events

---

## Telemetry Sources: What Is Real vs. What Is Simulated

This platform is honest about where every event comes from:

### 1. Kernel-level telemetry: Falco + eBPF (LIVE)
On a Linux host or VM, [Falco](https://falco.org/) runs with its modern eBPF
probe and captures real syscall activity (`execve`, `connect`, `rename`,
`sendto`, `openat`, ...) inside the medical microservice containers. Alerts
are POSTed as JSON to this backend's `/api/falco/webhook`, converted into
`TelemetryEvent` objects (`source=falco`, `data_mode=live`), and processed by
the same pipeline as all other telemetry. Custom rules in
`policies/falco/sentinel_rules.yaml` cover the attack scenarios used in
testing. See `deploy/utm-setup.md` for the reference setup.

### 2. Application-level telemetry: structured HTTP access logs (LIVE)
The four medical services (`ehr`, `vitals`, `drug-dispenser`, `billing`) emit
structured JSON access logs. The backend's log tailer
(`backend/pipeline/log_tail.py`) follows these files in real time, converts
each request into a `TelemetryEvent` (`source=http_log`), and abstracts
HTTP method+path into syscall semantics (`GET /record` -> `sys_read`,
`POST /record` -> `sys_write`, `DELETE` -> `sys_unlink`, ...). The companion
traffic generator (`simulation/benign_traffic_generator.py`) drives real HTTP
requests against the service endpoints — including an `--mode attack` that
issues anomalous request patterns — so this telemetry path is exercised with
real, end-to-end HTTP traffic.

### 3. Synthetic baseline warm-up (SYNTHETIC, opt-in, off by default)
Online models can optionally receive an initial distribution before scoring
novel events. A clearly-labeled synthetic generator can emit baseline clinical
templates (`data_mode=synthetic`) for the first 500 events, then stop — enable
with `SENTINEL_SYNTHETIC_WARMUP_ENABLED=true` for cold-start research only.
By default it is **off**: the model trains purely on live Falco + HTTP
traffic, so no synthetic asterisk attaches to the evaluation. These events,
when enabled, are never presented as live traffic.

### 4. Scenario telemetry (lab test / PC2 client)
The PC2 client and lab scenario runner submit labeled event records to exercise
detection. The PC2 client does not execute the scenario actions. The traffic
generator's `--mode attack` produces anomalous HTTP request patterns against
the configured local services; it is separate from the PC2 telemetry client.

### Detection: two separate, independently-recorded systems
- **Signature rule engine** (`backend/pipeline/rule_engine.py`): deterministic,
  named rules (`RANSOM_001`, `SHELL_001`, `LATERAL_001`, `RECON_001`,
  `EXFIL_001`, `BACKDOOR_001`, `BRUTE_001`), each mapped to a MITRE ATT&CK
  technique. Rule matches never alter the ML score.
- **Online ML** (`backend/pipeline/detector.py`): HalfSpaceTrees (streaming
  anomaly detection) + HMM sequence scoring, returning the calibrated
  empirical baseline percentile with no hardcoded score overrides.
Every detection record stores which system fired (`RULE_MATCH`, `ML_ANOMALY`,
`BOTH`, or `NONE`) and the matching rule id / MITRE technique.

### MAPE-K remediation
Docker remediation is disabled by default. In the private Compose lab, the
opt-in `docker-compose.remediation.yml` override mounts the Docker socket and
allows the backend to stop/restart matching containers and wait for health.
That socket grants administrator-level control of the Docker host. Without an
accessible matching container, the orchestrator reports failure rather than
claiming recovery. Render keeps Docker and Kubernetes remediation disabled.

### Datasets: future work, not live telemetry
ADFA-LD and MIMIC-III are **not** currently wired into the live pipeline. The
`simulation/dataset_replay/` engine exists as an offline evaluation harness
with placeholder sample records; connecting real benchmark datasets is
explicitly future work. No claim of "replayed authentic benchmark records"
being present in the live traffic path should be made until that integration
is implemented and validated with the real datasets.

## Security & Resilience Guarantees
- **Authentication**: JWT with bcrypt hashing and role-based access.
- **Observability**: Prometheus metrics at `/metrics` and structured JSON logs.
- **Safety**: Safety boundary validation via `SAFETY_ALLOWED_CIDRS` (`safety.py`).
- **Honest Metrics**: Real MTTD/MTTR calculations based on event timestamps (no mocked or random values).

## License
Proprietary — Developed for research and demonstration purposes.

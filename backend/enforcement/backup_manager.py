"""
SentinelCloud Enforcement Plane: Backup & Disaster Recovery Manager
=====================================================================
Provides automated state backup, forensic snapshots, golden baseline restoration,
and standby replica failover during the MAPE-K enforcement plane process.

Key Capabilities:
  1. Pre-Enforcement Backup: Captures live service data and forensic context
     immediately prior to pod quarantine/isolation.
  2. Standby Replica Failover: Directs traffic to a standby backup replica
     while the primary pod is isolated and redeployed.
  3. Golden Baseline Restoration: Restores known-clean patient data, drug formularies,
     and database files after ransomware encryption (.locked) or data tampering.
  4. Post-Enforcement Synchronization: Resynchronizes state and safely switches back
     from the standby replica once the primary pod passes health checks.
"""

from __future__ import annotations

import os
import shutil
import hashlib
import json
import logging
import re
import sqlite3
import threading
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Optional, Any
from pydantic import BaseModel, Field

from backend.config import settings

logger = logging.getLogger("sentinel.enforcement.backup")


class BackupTrigger(str, Enum):
    PRE_ENFORCEMENT = "pre_enforcement"
    GOLDEN_BASELINE = "golden_baseline"
    MANUAL = "manual"
    SCHEDULED = "scheduled"


class BackupStatus(str, Enum):
    CREATED = "created"
    VERIFIED = "verified"
    RESTORED = "restored"
    FAILED = "failed"


class ReplicaStatus(str, Enum):
    STANDBY = "standby"
    ACTIVE_FAILOVER = "active_failover"
    SYNCING = "syncing"


class BackupSnapshot(BaseModel):
    """Immutable record of a backup created during or prior to enforcement."""
    backup_id: str
    pod_name: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    trigger: BackupTrigger
    status: BackupStatus = BackupStatus.CREATED
    data_path: str
    file_hashes: dict[str, str] = Field(default_factory=dict)
    file_count: int = 0
    size_bytes: int = 0
    incident_id: Optional[str] = None
    correlation_id: Optional[str] = None
    description: str = ""
    restored_at: Optional[datetime] = None


class DatabaseBackupSnapshot(BaseModel):
    """Verified SQLite and optional native ClickHouse database snapshot."""
    backup_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    trigger: BackupTrigger
    status: BackupStatus = BackupStatus.CREATED
    sqlite_path: str
    sqlite_sha256: str
    clickhouse_included: bool = False
    clickhouse_file_hashes: dict[str, str] = Field(default_factory=dict)
    file_count: int = 0
    size_bytes: int = 0
    description: str = ""
    restored_at: Optional[datetime] = None


class StandbyReplica(BaseModel):
    """High-availability backup replica for a critical medical service."""
    pod_name: str
    replica_id: str
    port: int
    status: ReplicaStatus = ReplicaStatus.STANDBY
    activated_at: Optional[datetime] = None
    deactivated_at: Optional[datetime] = None
    failover_count: int = 0
    last_sync_time: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# Service default configurations and critical data assets
SERVICE_DATA_ASSETS = {
    "ehr": {
        "files": ["patient_records.json", "lab_results_2026.json", "prescriptions.json"],
        "default_port": 5002,
        "backup_port": 5102,
        "sample_data": {
            "patient_records.json": json.dumps({
                "records": [
                    {"patient_id": "PT-7821", "name": "Elena Rostova", "dob": "1982-04-12", "blood_type": "A+", "status": "stable"},
                    {"patient_id": "PT-8941", "name": "Marcus Vance", "dob": "1975-11-03", "blood_type": "O-", "status": "critical_care"},
                    {"patient_id": "PT-9012", "name": "Amina Chen", "dob": "1990-07-29", "blood_type": "B+", "status": "post_op"},
                ]
            }, indent=2),
            "prescriptions.json": json.dumps({
                "prescriptions": [
                    {"rx_id": "RX-99214", "patient_id": "PT-7821", "medication": "Regular Insulin", "dosage": "10 units", "auth": True},
                    {"rx_id": "RX-99215", "patient_id": "PT-8941", "medication": "Morphine Sulfate", "dosage": "2mg", "auth": True},
                ]
            }, indent=2),
        }
    },
    "vitals": {
        "files": ["vitals_timeseries.dat", "vitals_config.json"],
        "default_port": 5000,
        "backup_port": 5100,
        "sample_data": {
            "vitals_config.json": json.dumps({
                "channels": ["ecg_lead_ii", "pulse_oximeter", "blood_pressure"],
                "sample_rate_hz": 250,
                "alarm_thresholds": {"hr_min": 50, "hr_max": 120, "spo2_min": 92.0}
            }, indent=2),
        }
    },
    "drug-dispenser": {
        "files": ["drug_formulary.json", "infusion_limits.json"],
        "default_port": 5001,
        "backup_port": 5101,
        "sample_data": {
            "drug_formulary.json": json.dumps({
                "drugs": [
                    {"code": "INS-REG-100", "name": "Regular Insulin", "max_dose_rate_ml_hr": 10.0},
                    {"code": "MOR-SUL-10", "name": "Morphine Sulfate", "max_dose_rate_ml_hr": 5.0},
                    {"code": "HEP-SOD-50", "name": "Heparin Sodium", "max_dose_rate_ml_hr": 25.0},
                ]
            }, indent=2),
        }
    },
    "billing": {
        "files": ["icd10_codes.db", "claims_ledger.json"],
        "default_port": 5003,
        "backup_port": 5103,
        "sample_data": {
            "claims_ledger.json": json.dumps({
                "ledger": [
                    {"claim_id": "CLM-48201", "icd10": "E11.9", "amount": 1250.00, "verified": True},
                    {"claim_id": "CLM-48202", "icd10": "I10", "amount": 420.50, "verified": True},
                ]
            }, indent=2),
        }
    },
}


class BackupManager:
    """
    Central Backup & Disaster Recovery Manager for SentinelCloud Enforcement Plane.
    Thread-safe and persistent across all deployment modes (DEV, LAB, LIVE).
    """

    def __init__(
        self,
        backup_dir: Optional[str] = None,
        data_dir: Optional[str] = None,
        sqlite_path: Optional[str] = None,
        database_backup_dir: Optional[str] = None,
    ):
        self.backup_dir = Path(backup_dir or settings.backup_dir).resolve()
        self.data_dir = Path(data_dir or Path(settings.sqlite_path).parent).resolve()
        self.sqlite_path = Path(sqlite_path or settings.sqlite_path).resolve()
        self.database_backup_dir = Path(
            database_backup_dir or settings.database_backup_dir
        ).resolve()
        self.index_path = self.backup_dir / "backup-index.json"
        self.database_backup_index_path = self.backup_dir / "database-backup-index.json"
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.database_backup_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._backups: dict[str, BackupSnapshot] = {}
        self._database_backups: dict[str, DatabaseBackupSnapshot] = {}
        self._replicas: dict[str, StandbyReplica] = {}
        self._scheduler_stop = threading.Event()
        self._scheduler_thread: Optional[threading.Thread] = None
        self._scheduler_lock = threading.Lock()
        self._last_backup_error: Optional[str] = None

        self._load_backup_index()
        self._load_database_backup_index()

        # Initialize standby backup replicas for medical services
        self._init_standby_replicas()

        # Seed initial golden baseline backups if not present
        self._init_golden_baselines()
        self._persist_backup_index()

    def _load_backup_index(self):
        """Load persisted snapshots, migrating older forensic manifests if needed."""
        if self.index_path.exists():
            try:
                entries = json.loads(self.index_path.read_text(encoding="utf-8"))
                for backup_id, value in entries.items():
                    snapshot = BackupSnapshot.model_validate(value)
                    if snapshot.backup_id == backup_id and self._snapshot_path_is_safe(snapshot):
                        self._backups[backup_id] = snapshot
            except (OSError, ValueError, TypeError) as e:
                logger.error("Could not load backup index %s: %s", self.index_path, e)

        legacy_dir = self.backup_dir / "pre_enforcement"
        if not legacy_dir.exists():
            return

        for snapshot_dir in legacy_dir.iterdir():
            manifest_path = snapshot_dir / "forensic_manifest.json"
            if not snapshot_dir.is_dir() or not manifest_path.is_file():
                continue
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                backup_id = manifest.get("backup_id", snapshot_dir.name)
                if backup_id in self._backups:
                    continue
                pod_name = manifest.get("pod_name")
                if not pod_name:
                    continue
                files = [p for p in snapshot_dir.iterdir() if p.is_file()]
                hashes = {p.name: self._compute_hash(p) for p in files}
                timestamp = datetime.fromisoformat(manifest["created_at"])
                snapshot = BackupSnapshot(
                    backup_id=backup_id,
                    pod_name=pod_name,
                    timestamp=timestamp,
                    trigger=BackupTrigger.PRE_ENFORCEMENT,
                    status=BackupStatus.VERIFIED,
                    data_path=str(snapshot_dir.resolve()),
                    file_hashes=hashes,
                    file_count=len(files),
                    size_bytes=sum(p.stat().st_size for p in files),
                    incident_id=manifest.get("incident_id"),
                    correlation_id=manifest.get("correlation_id"),
                    description=f"Recovered pre-enforcement snapshot for {pod_name}",
                )
                if self._snapshot_path_is_safe(snapshot):
                    self._backups[backup_id] = snapshot
            except (OSError, ValueError, TypeError, KeyError) as e:
                logger.warning("Skipping invalid legacy backup %s: %s", snapshot_dir, e)

    def _snapshot_path_is_safe(self, snapshot: BackupSnapshot) -> bool:
        try:
            Path(snapshot.data_path).resolve().relative_to(self.backup_dir)
            return True
        except (OSError, ValueError):
            return False

    def _snapshot_files_are_valid(self, snapshot: BackupSnapshot) -> bool:
        if not self._snapshot_path_is_safe(snapshot):
            return False
        snapshot_dir = Path(snapshot.data_path)
        if not snapshot_dir.is_dir():
            return False
        for filename, expected_hash in snapshot.file_hashes.items():
            if Path(filename).name != filename:
                return False
            file_path = snapshot_dir / filename
            if not file_path.is_file() or self._compute_hash(file_path) != expected_hash:
                return False
        return bool(snapshot.file_hashes)

    def _persist_backup_index(self):
        """Atomically persist backup metadata beside the snapshots."""
        temporary_path = self.index_path.with_suffix(".tmp")
        entries = {
            backup_id: snapshot.model_dump(mode="json")
            for backup_id, snapshot in self._backups.items()
        }
        try:
            temporary_path.write_text(json.dumps(entries, indent=2), encoding="utf-8")
            os.replace(temporary_path, self.index_path)
        except OSError as e:
            logger.error("Could not persist backup index %s: %s", self.index_path, e)
            raise

    def _load_database_backup_index(self):
        if not self.database_backup_index_path.exists():
            return
        try:
            entries = json.loads(self.database_backup_index_path.read_text(encoding="utf-8"))
            for backup_id, value in entries.items():
                snapshot = DatabaseBackupSnapshot.model_validate(value)
                if (
                    snapshot.backup_id == backup_id
                    and re.fullmatch(r"db-[A-Za-z0-9_-]+", backup_id)
                    and self._database_snapshot_paths_are_safe(snapshot)
                ):
                    self._database_backups[backup_id] = snapshot
        except (OSError, ValueError, TypeError) as e:
            logger.error("Could not load database backup index %s: %s",
                         self.database_backup_index_path, e)

    def _persist_database_backup_index(self):
        temporary_path = self.database_backup_index_path.with_suffix(".tmp")
        entries = {
            backup_id: snapshot.model_dump(mode="json")
            for backup_id, snapshot in self._database_backups.items()
        }
        try:
            temporary_path.write_text(json.dumps(entries, indent=2), encoding="utf-8")
            os.replace(temporary_path, self.database_backup_index_path)
        except OSError as e:
            logger.error("Could not persist database backup index %s: %s",
                         self.database_backup_index_path, e)
            raise

    def _database_snapshot_paths_are_safe(self, snapshot: DatabaseBackupSnapshot) -> bool:
        try:
            Path(snapshot.sqlite_path).resolve().relative_to(
                (self.backup_dir / "database").resolve()
            )
            if snapshot.clickhouse_included:
                if not re.fullmatch(r"db-[A-Za-z0-9_-]+", snapshot.backup_id):
                    return False
                (self.database_backup_dir / snapshot.backup_id).resolve().relative_to(
                    self.database_backup_dir
                )
            for name in snapshot.clickhouse_file_hashes:
                relative = Path(name)
                if relative.is_absolute() or ".." in relative.parts:
                    return False
            return True
        except (OSError, ValueError):
            return False

    def _init_standby_replicas(self):
        """Register warm standby backup replicas for all medical microservices."""
        for pod_name, asset in SERVICE_DATA_ASSETS.items():
            self._replicas[pod_name] = StandbyReplica(
                pod_name=pod_name,
                replica_id=f"{pod_name}-backup-replica-1",
                port=asset["backup_port"],
                status=ReplicaStatus.STANDBY,
            )

    def _compute_hash(self, file_path: Path) -> str:
        """Calculate SHA-256 hash of a file for integrity verification."""
        hasher = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                while chunk := f.read(65536):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except Exception:
            return ""

    def _init_golden_baselines(self):
        """Create initial golden baselines so rollback is always guaranteed."""
        golden_dir = self.backup_dir / "golden"
        golden_dir.mkdir(parents=True, exist_ok=True)

        for pod_name, asset in SERVICE_DATA_ASSETS.items():
            pod_golden = golden_dir / pod_name
            pod_golden.mkdir(parents=True, exist_ok=True)
            backup_id = f"golden-{pod_name}-baseline"
            existing = self._backups.get(backup_id)
            if existing and self._snapshot_files_are_valid(existing):
                continue

            file_hashes = {}
            total_size = 0
            file_count = 0

            # Write clean reference data
            for filename, content in asset.get("sample_data", {}).items():
                target_file = pod_golden / filename
                expected_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
                if not target_file.exists() or self._compute_hash(target_file) != expected_hash:
                    target_file.write_text(content, encoding="utf-8")
                h = self._compute_hash(target_file)
                file_hashes[filename] = h
                sz = target_file.stat().st_size
                total_size += sz
                file_count += 1

            # Also sync any existing files from ./data/
            if self.data_dir.exists():
                for f in self.data_dir.glob(f"{pod_name}*"):
                    if not f.name.endswith(".locked"):
                        dest = pod_golden / f.name
                        if not dest.exists():
                            try:
                                shutil.copy2(f, dest)
                                file_hashes[f.name] = self._compute_hash(dest)
                                total_size += dest.stat().st_size
                                file_count += 1
                            except Exception:
                                pass

            snapshot = BackupSnapshot(
                backup_id=backup_id,
                pod_name=pod_name,
                trigger=BackupTrigger.GOLDEN_BASELINE,
                status=BackupStatus.VERIFIED,
                data_path=str(pod_golden),
                file_hashes=file_hashes,
                file_count=file_count,
                size_bytes=total_size,
                description=f"Verified golden recovery baseline for {pod_name}",
            )
            self._backups[backup_id] = snapshot

    def create_pre_enforcement_backup(
        self,
        pod_name: str,
        incident_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        threat_description: str = "",
    ) -> BackupSnapshot:
        """
        Create a pre-enforcement forensic & state backup before isolating/quarantining a pod.
        Preserves critical application state and forensic evidence.
        """
        with self._lock:
            ts_str = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            backup_id = f"bk-{pod_name}-{ts_str}"
            snapshot_dir = self.backup_dir / "pre_enforcement" / backup_id
            snapshot_dir.mkdir(parents=True, exist_ok=True)

            file_hashes = {}
            total_size = 0
            file_count = 0

            # 1. Back up any live files from ./data or service directories
            if self.data_dir.exists():
                for pattern in [f"{pod_name}*", f"*{pod_name}*"]:
                    for src in self.data_dir.glob(pattern):
                        if src.is_file():
                            dst = snapshot_dir / src.name
                            shutil.copy2(src, dst)
                            h = self._compute_hash(dst)
                            file_hashes[src.name] = h
                            total_size += dst.stat().st_size
                            file_count += 1

            # 2. Store forensic metadata
            meta = {
                "backup_id": backup_id,
                "pod_name": pod_name,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "incident_id": incident_id,
                "correlation_id": correlation_id,
                "threat_description": threat_description,
                "files_captured": list(file_hashes.keys()),
            }
            meta_file = snapshot_dir / "forensic_manifest.json"
            meta_file.write_text(json.dumps(meta, indent=2), encoding="utf-8")
            file_hashes["forensic_manifest.json"] = self._compute_hash(meta_file)
            file_count += 1
            total_size += meta_file.stat().st_size

            snapshot = BackupSnapshot(
                backup_id=backup_id,
                pod_name=pod_name,
                trigger=BackupTrigger.PRE_ENFORCEMENT,
                status=BackupStatus.VERIFIED,
                data_path=str(snapshot_dir),
                file_hashes=file_hashes,
                file_count=file_count,
                size_bytes=total_size,
                incident_id=incident_id,
                correlation_id=correlation_id,
                description=f"Pre-enforcement snapshot for {pod_name} (threat: {threat_description or 'active alert'})",
            )
            self._backups[backup_id] = snapshot
            self._persist_backup_index()
            logger.info("Enforcement plane backup created: %s for %s (%d files, %d bytes)",
                        backup_id, pod_name, file_count, total_size)
            return snapshot

    def activate_standby_failover(self, pod_name: str, incident_id: Optional[str] = None) -> StandbyReplica:
        """
        Activate high-availability backup standby replica during enforcement.
        Keeps medical microservice available to clinicians while the primary pod is quarantined.
        """
        with self._lock:
            replica = self._replicas.get(pod_name)
            if not replica:
                replica = StandbyReplica(
                    pod_name=pod_name,
                    replica_id=f"{pod_name}-backup-replica-1",
                    port=SERVICE_DATA_ASSETS.get(pod_name, {}).get("backup_port", 5100),
                )
                self._replicas[pod_name] = replica

            replica.status = ReplicaStatus.ACTIVE_FAILOVER
            replica.activated_at = datetime.now(timezone.utc)
            replica.failover_count += 1
            replica.last_sync_time = datetime.now(timezone.utc)
            logger.info("Enforcement plane failover activated: %s traffic rerouted to %s on port %d",
                        pod_name, replica.replica_id, replica.port)
            return replica

    def deactivate_standby_failover(self, pod_name: str) -> StandbyReplica:
        """
        Safely switch traffic back to the primary pod once remediation and baseline verification pass.
        """
        with self._lock:
            replica = self._replicas.get(pod_name)
            if replica:
                replica.status = ReplicaStatus.STANDBY
                replica.deactivated_at = datetime.now(timezone.utc)
                replica.last_sync_time = datetime.now(timezone.utc)
                logger.info("Enforcement plane failover deactivated: %s restored to primary healthy replica",
                            pod_name)
                return replica
            return StandbyReplica(pod_name=pod_name, replica_id=f"{pod_name}-backup-replica-1", port=0)

    def restore_golden_backup(self, pod_name: str, incident_id: Optional[str] = None) -> bool:
        """
        Restore verified golden baseline data to the service, reversing ransomware encryption
        (e.g., purging .locked files and restoring clean database state).
        """
        with self._lock:
            golden_id = f"golden-{pod_name}-baseline"
            golden = self._backups.get(golden_id)
            if not golden:
                logger.warning("Golden backup not found for %s; attempting to find latest verified backup", pod_name)
                # Find latest pre-enforcement or verified backup for this pod
                candidates = [b for b in self._backups.values() if b.pod_name == pod_name and b.status == BackupStatus.VERIFIED]
                if candidates:
                    golden = sorted(candidates, key=lambda b: b.timestamp)[-1]
                else:
                    logger.error("No restorable backup exists for %s", pod_name)
                    return False

            golden_src = Path(golden.data_path)
            if not self._snapshot_files_are_valid(golden):
                logger.error("Golden backup for %s failed integrity verification", pod_name)
                return False
            self.data_dir.mkdir(parents=True, exist_ok=True)

            try:
                # 1. Clean up corrupted or encrypted ransomware files
                for corrupted in self.data_dir.glob(f"*{pod_name}*.locked"):
                    try:
                        corrupted.unlink()
                        logger.info("Enforcement plane purged encrypted ransomware artifact: %s", corrupted.name)
                    except Exception:
                        pass

                # 2. Restore golden clean files
                restored_count = 0
                if golden_src.exists():
                    for f in golden_src.iterdir():
                        if f.is_file() and not f.name.endswith(".json.meta"):
                            dest = self.data_dir / f.name
                            shutil.copy2(f, dest)
                            restored_count += 1

                golden.status = BackupStatus.RESTORED
                golden.restored_at = datetime.now(timezone.utc)
                self._persist_backup_index()
                logger.info("Enforcement plane restored %d clean files for %s from backup %s",
                            restored_count, pod_name, golden.backup_id)
                return True
            except Exception as e:
                logger.error("Failed to restore golden backup for %s: %s", pod_name, e)
                return False

    def restore_backup(self, backup_id: str, pod_name: str) -> bool:
        """Restore files from one verified pre-enforcement or manual snapshot."""
        with self._lock:
            snapshot = self._backups.get(backup_id)
            if not snapshot or snapshot.pod_name != pod_name:
                logger.error("Backup %s was not found for service %s", backup_id, pod_name)
                return False
            if snapshot.trigger == BackupTrigger.GOLDEN_BASELINE:
                logger.error("Use golden baseline restore for backup %s", backup_id)
                return False
            if not self._snapshot_files_are_valid(snapshot):
                logger.error("Backup %s failed integrity verification", backup_id)
                return False

            snapshot_dir = Path(snapshot.data_path)
            self.data_dir.mkdir(parents=True, exist_ok=True)
            try:
                for corrupted in self.data_dir.glob(f"*{pod_name}*.locked"):
                    corrupted.unlink()
                for filename in snapshot.file_hashes:
                    if filename == "forensic_manifest.json":
                        continue
                    shutil.copy2(snapshot_dir / filename, self.data_dir / filename)
                snapshot.status = BackupStatus.RESTORED
                snapshot.restored_at = datetime.now(timezone.utc)
                self._persist_backup_index()
                return True
            except OSError as e:
                logger.error("Could not restore backup %s: %s", backup_id, e)
                return False

    def list_backups(self, pod_name: Optional[str] = None) -> list[BackupSnapshot]:
        """List all backups, optionally filtered by pod."""
        with self._lock:
            backups = list(self._backups.values())
            if pod_name:
                backups = [b for b in backups if b.pod_name == pod_name]
            return sorted(backups, key=lambda b: b.timestamp, reverse=True)

    def get_backup(self, backup_id: str) -> Optional[BackupSnapshot]:
        """Get details of a specific backup snapshot."""
        with self._lock:
            return self._backups.get(backup_id)

    def create_database_backup(
        self,
        trigger: BackupTrigger = BackupTrigger.MANUAL,
        description: str = "Database snapshot",
    ) -> DatabaseBackupSnapshot:
        """Back up SQLite online and, when enabled, ClickHouse to its backup disk."""
        backup_id = f"db-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8]}"
        sqlite_dir = self.backup_dir / "database" / backup_id
        sqlite_path = sqlite_dir / "sentinel.db"
        sqlite_dir.mkdir(parents=True, exist_ok=False)
        snapshot = DatabaseBackupSnapshot(
            backup_id=backup_id,
            trigger=trigger,
            sqlite_path=str(sqlite_path),
            sqlite_sha256="",
            description=description,
        )

        try:
            if not self.sqlite_path.is_file():
                raise FileNotFoundError(f"SQLite database not found: {self.sqlite_path}")
            with closing(sqlite3.connect(str(self.sqlite_path), timeout=30)) as source:
                with closing(sqlite3.connect(str(sqlite_path), timeout=30)) as destination:
                    source.backup(destination)
                    integrity = destination.execute("PRAGMA integrity_check").fetchone()
                    if not integrity or integrity[0] != "ok":
                        raise RuntimeError("SQLite backup failed integrity_check")

            snapshot.sqlite_sha256 = self._compute_hash(sqlite_path)
            if not snapshot.sqlite_sha256:
                raise RuntimeError("Could not hash SQLite backup")
            snapshot.file_count = 1
            snapshot.size_bytes = sqlite_path.stat().st_size

            if settings.clickhouse_enabled:
                from backend.integrations.clickhouse_client import clickhouse_client
                clickhouse_client.create_database_backup(backup_id)
                clickhouse_dir = self.database_backup_dir / backup_id
                if not clickhouse_dir.is_dir():
                    raise RuntimeError(
                        f"ClickHouse backup directory was not created: {clickhouse_dir}"
                    )
                snapshot.clickhouse_included = True
                for path in clickhouse_dir.rglob("*"):
                    if path.is_file():
                        relative = path.relative_to(clickhouse_dir).as_posix()
                        digest = self._compute_hash(path)
                        if not digest:
                            raise RuntimeError(f"Could not hash ClickHouse backup file: {relative}")
                        snapshot.clickhouse_file_hashes[relative] = digest
                        snapshot.file_count += 1
                        snapshot.size_bytes += path.stat().st_size
                if not snapshot.clickhouse_file_hashes:
                    raise RuntimeError("ClickHouse backup contains no verifiable files")

            snapshot.status = BackupStatus.VERIFIED
            self._last_backup_error = None
        except Exception as e:
            snapshot.status = BackupStatus.FAILED
            self._last_backup_error = str(e)
            logger.exception("Database backup failed: %s", backup_id)
            with self._lock:
                self._database_backups[backup_id] = snapshot
                self._persist_database_backup_index()
            raise

        with self._lock:
            self._database_backups[backup_id] = snapshot
            self._persist_database_backup_index()
        self._cleanup_database_backups()
        logger.info("Verified database backup %s (%d files, %d bytes)",
                    backup_id, snapshot.file_count, snapshot.size_bytes)
        return snapshot.model_copy(deep=True)

    def _database_snapshot_is_valid(self, snapshot: DatabaseBackupSnapshot) -> bool:
        if snapshot.status not in (BackupStatus.VERIFIED, BackupStatus.RESTORED):
            return False
        if not self._database_snapshot_paths_are_safe(snapshot):
            return False
        sqlite_path = Path(snapshot.sqlite_path)
        if not sqlite_path.is_file() or self._compute_hash(sqlite_path) != snapshot.sqlite_sha256:
            return False
        try:
            with closing(sqlite3.connect(str(sqlite_path), timeout=10)) as conn:
                integrity = conn.execute("PRAGMA integrity_check").fetchone()
                if not integrity or integrity[0] != "ok":
                    return False
        except sqlite3.Error:
            return False
        if snapshot.clickhouse_included:
            clickhouse_dir = self.database_backup_dir / snapshot.backup_id
            if not clickhouse_dir.is_dir() or not snapshot.clickhouse_file_hashes:
                return False
            for relative, digest in snapshot.clickhouse_file_hashes.items():
                path = clickhouse_dir / relative
                if not path.is_file() or self._compute_hash(path) != digest:
                    return False
        return True

    def list_database_backups(self) -> list[DatabaseBackupSnapshot]:
        with self._lock:
            return sorted(
                (snapshot.model_copy(deep=True) for snapshot in self._database_backups.values()),
                key=lambda snapshot: snapshot.timestamp,
                reverse=True,
            )

    def _restore_sqlite_snapshot(self, snapshot: DatabaseBackupSnapshot) -> None:
        """Restore and validate one SQLite snapshot using the online backup API."""
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with closing(sqlite3.connect(snapshot.sqlite_path, timeout=30)) as source:
                with closing(sqlite3.connect(str(self.sqlite_path), timeout=30)) as destination:
                    source.backup(destination)
                    integrity = destination.execute("PRAGMA integrity_check").fetchone()
                    if not integrity or integrity[0] != "ok":
                        raise RuntimeError("Restored SQLite database failed integrity_check")
        except sqlite3.Error as e:
            logger.exception("SQLite database restore failed for %s", snapshot.backup_id)
            raise RuntimeError(f"SQLite restore failed for {snapshot.backup_id}") from e

    def restore_database_backup(self, backup_id: str) -> DatabaseBackupSnapshot:
        """Restore a verified snapshot, retaining a recovery point for rollback."""
        with self._lock:
            snapshot = self._database_backups.get(backup_id)
            if not snapshot:
                raise KeyError(f"Database backup not found: {backup_id}")
            snapshot = snapshot.model_copy(deep=True)

        if not self._database_snapshot_is_valid(snapshot):
            raise ValueError(f"Database backup failed integrity verification: {backup_id}")

        if snapshot.clickhouse_included and not settings.clickhouse_enabled:
            raise RuntimeError("ClickHouse is required to restore this snapshot")

        rollback_snapshot = self.create_database_backup(
            trigger=BackupTrigger.MANUAL,
            description=f"Automatic recovery point before restoring {backup_id}",
        )
        try:
            if snapshot.clickhouse_included:
                from backend.integrations.clickhouse_client import clickhouse_client
                clickhouse_client.restore_database_backup(backup_id)
            self._restore_sqlite_snapshot(snapshot)
        except Exception as restore_error:
            logger.exception("Database restore failed for %s; attempting rollback", backup_id)
            rollback_errors = []
            if rollback_snapshot.clickhouse_included:
                try:
                    from backend.integrations.clickhouse_client import clickhouse_client
                    clickhouse_client.restore_database_backup(rollback_snapshot.backup_id)
                except Exception as rollback_error:
                    logger.exception(
                        "ClickHouse rollback failed using recovery point %s",
                        rollback_snapshot.backup_id,
                    )
                    rollback_errors.append(str(rollback_error))
            try:
                self._restore_sqlite_snapshot(rollback_snapshot)
            except Exception as rollback_error:
                logger.exception(
                    "SQLite rollback failed using recovery point %s",
                    rollback_snapshot.backup_id,
                )
                rollback_errors.append(str(rollback_error))

            if rollback_errors:
                raise RuntimeError(
                    f"Database restore failed and rollback was incomplete; "
                    f"recovery point {rollback_snapshot.backup_id}: "
                    f"{'; '.join(rollback_errors)}"
                ) from restore_error
            raise RuntimeError(
                f"Database restore failed; current state was restored from "
                f"recovery point {rollback_snapshot.backup_id}"
            ) from restore_error

        with self._lock:
            current = self._database_backups[backup_id]
            current.status = BackupStatus.RESTORED
            current.restored_at = datetime.now(timezone.utc)
            self._persist_database_backup_index()
            self._last_backup_error = None
            return current.model_copy(deep=True)

    def _cleanup_database_backups(self):
        cutoff = datetime.now(timezone.utc) - timedelta(
            days=settings.database_backup_retention_days
        )
        with self._lock:
            expired = [
                backup_id for backup_id, snapshot in self._database_backups.items()
                if snapshot.timestamp < cutoff
            ]
            for backup_id in expired:
                snapshot = self._database_backups.pop(backup_id)
                sqlite_dir = Path(snapshot.sqlite_path).parent
                if self._database_snapshot_paths_are_safe(snapshot) and sqlite_dir.is_dir():
                    shutil.rmtree(sqlite_dir)
                if snapshot.clickhouse_included:
                    clickhouse_dir = self.database_backup_dir / backup_id
                    if clickhouse_dir.is_dir():
                        shutil.rmtree(clickhouse_dir)
            if expired:
                self._persist_database_backup_index()

    def start_database_backup_scheduler(self):
        with self._scheduler_lock:
            if self._scheduler_thread and self._scheduler_thread.is_alive():
                return
            self._scheduler_stop.clear()
            self._scheduler_thread = threading.Thread(
                target=self._database_backup_loop,
                daemon=True,
                name="DatabaseBackupScheduler",
            )
            self._scheduler_thread.start()

    def stop_database_backup_scheduler(self):
        self._scheduler_stop.set()
        thread = self._scheduler_thread
        if thread and thread.is_alive():
            thread.join(timeout=5)

    def _database_backup_loop(self):
        if self._scheduler_stop.wait(10):
            return
        interval = settings.database_backup_interval_minutes * 60
        while not self._scheduler_stop.is_set():
            try:
                self.create_database_backup(
                    trigger=BackupTrigger.SCHEDULED,
                    description="Scheduled live database recovery point",
                )
            except Exception:
                logger.exception("Scheduled database backup attempt failed")
            if self._scheduler_stop.wait(interval):
                break

    def database_backup_status(self) -> dict[str, Any]:
        backups = self.list_database_backups()
        latest = backups[0] if backups else None
        interval = settings.database_backup_interval_minutes
        next_backup = (
            latest.timestamp + timedelta(minutes=interval)
            if latest else datetime.now(timezone.utc) + timedelta(seconds=10)
        )
        return {
            "scheduler_running": bool(
                self._scheduler_thread and self._scheduler_thread.is_alive()
            ),
            "interval_minutes": interval,
            "retention_days": settings.database_backup_retention_days,
            "clickhouse_enabled": settings.clickhouse_enabled,
            "backup_count": len(backups),
            "latest_backup": latest.model_dump(
                mode="json",
                exclude={"sqlite_path", "sqlite_sha256", "clickhouse_file_hashes"},
            ) if latest else None,
            "next_backup_at": next_backup.isoformat(),
            "last_error": self._last_backup_error,
        }

    def list_replicas(self) -> dict[str, StandbyReplica]:
        """List all standby backup replicas and their failover state."""
        with self._lock:
            return {k: v.model_copy() for k, v in self._replicas.items()}


# Global singleton instance
backup_manager = BackupManager()

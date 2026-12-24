"""
Unit tests for SentinelCloud Enforcement Plane Backup & Disaster Recovery Manager.
"""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3

import pytest
from backend.config import settings
from backend.enforcement.backup_manager import (
    BackupManager, BackupSnapshot, StandbyReplica,
    BackupTrigger, BackupStatus, ReplicaStatus
)


@pytest.fixture
def tmp_backup_manager(tmp_path):
    bm = BackupManager(
        backup_dir=str(tmp_path / "backups"),
        data_dir=str(tmp_path / "data"),
    )
    return bm


def test_backup_manager_init(tmp_backup_manager):
    """Test BackupManager initializes golden baselines and standby replicas."""
    replicas = tmp_backup_manager.list_replicas()
    assert "ehr" in replicas
    assert "vitals" in replicas
    assert "drug-dispenser" in replicas
    assert "billing" in replicas

    assert replicas["ehr"].status == ReplicaStatus.STANDBY

    backups = tmp_backup_manager.list_backups()
    assert len(backups) >= 4  # Golden baselines seeded for all 4 services
    ehr_golden = tmp_backup_manager.get_backup("golden-ehr-baseline")
    assert ehr_golden is not None
    assert ehr_golden.trigger == BackupTrigger.GOLDEN_BASELINE
    assert ehr_golden.status == BackupStatus.VERIFIED


def test_pre_enforcement_backup_creation(tmp_backup_manager):
    """Test creating a pre-enforcement snapshot prior to pod quarantine."""
    snapshot = tmp_backup_manager.create_pre_enforcement_backup(
        pod_name="ehr",
        incident_id="inc-test-101",
        correlation_id="corr-test-101",
        threat_description="Unauthorized shell spawn (/bin/bash)",
    )

    assert snapshot.backup_id.startswith("bk-ehr-")
    assert snapshot.pod_name == "ehr"
    assert snapshot.trigger == BackupTrigger.PRE_ENFORCEMENT
    assert snapshot.status == BackupStatus.VERIFIED
    assert snapshot.incident_id == "inc-test-101"
    assert snapshot.file_count >= 1

    # Verify backup is listed
    listed = tmp_backup_manager.list_backups(pod_name="ehr")
    assert any(b.backup_id == snapshot.backup_id for b in listed)


def test_standby_replica_failover_and_sync(tmp_backup_manager):
    """Test activating standby replica during enforcement and deactivating upon recovery."""
    replica = tmp_backup_manager.activate_standby_failover("ehr", incident_id="inc-test-102")
    assert replica.status == ReplicaStatus.ACTIVE_FAILOVER
    assert replica.failover_count == 1
    assert replica.activated_at is not None

    # Check list_replicas reflects active failover
    current_replicas = tmp_backup_manager.list_replicas()
    assert current_replicas["ehr"].status == ReplicaStatus.ACTIVE_FAILOVER

    # Deactivate and sync back to primary
    restored_replica = tmp_backup_manager.deactivate_standby_failover("ehr")
    assert restored_replica.status == ReplicaStatus.STANDBY
    assert restored_replica.deactivated_at is not None


def test_golden_backup_restoration(tmp_backup_manager, tmp_path):
    """Test restoring clean golden data and purging ransomware .locked artifacts."""
    # Create fake live data dir with a ransomware .locked file
    live_data = tmp_backup_manager.data_dir
    live_data.mkdir(parents=True, exist_ok=True)
    locked_file = live_data / "ehr_records.json.locked"
    locked_file.write_text("ENCRYPTED DATA", encoding="utf-8")

    assert locked_file.exists()

    # Perform golden restore
    ok = tmp_backup_manager.restore_golden_backup("ehr")
    assert ok is True

    # .locked file should be purged
    assert not locked_file.exists()


def test_backup_index_survives_manager_restart(tmp_backup_manager):
    snapshot = tmp_backup_manager.create_pre_enforcement_backup(
        pod_name="ehr",
        threat_description="unit test",
    )

    restarted = BackupManager(
        backup_dir=str(tmp_backup_manager.backup_dir),
        data_dir=str(tmp_backup_manager.data_dir),
    )

    restored_record = restarted.get_backup(snapshot.backup_id)
    assert restored_record is not None
    assert restored_record.file_count == snapshot.file_count


def test_selected_snapshot_restores_only_its_service(tmp_backup_manager):
    live_data = tmp_backup_manager.data_dir
    live_data.mkdir(parents=True, exist_ok=True)
    source_file = live_data / "ehr_records.json"
    source_file.write_text("known-good", encoding="utf-8")

    snapshot = tmp_backup_manager.create_pre_enforcement_backup(
        pod_name="ehr",
        threat_description="unit test",
    )
    source_file.write_text("changed", encoding="utf-8")
    unrelated_locked_file = live_data / "billing_records.json.locked"
    unrelated_locked_file.write_text("preserve", encoding="utf-8")

    assert tmp_backup_manager.restore_backup(snapshot.backup_id, "ehr") is True
    assert source_file.read_text(encoding="utf-8") == "known-good"
    assert unrelated_locked_file.exists()


def test_database_backup_restores_sqlite_online(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "clickhouse_enabled", False)
    database_path = tmp_path / "live.db"
    with sqlite3.connect(database_path) as conn:
        conn.execute("CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT)")
        conn.execute("INSERT INTO records(value) VALUES ('before')")

    manager = BackupManager(
        backup_dir=str(tmp_path / "backups"),
        data_dir=str(tmp_path / "data"),
        sqlite_path=str(database_path),
        database_backup_dir=str(tmp_path / "database-backups"),
    )
    snapshot = manager.create_database_backup(description="unit-test")
    assert snapshot.status == BackupStatus.VERIFIED
    assert snapshot.clickhouse_included is False
    assert manager._database_snapshot_is_valid(snapshot)

    with sqlite3.connect(database_path) as conn:
        conn.execute("UPDATE records SET value = 'after'")

    restored = manager.restore_database_backup(snapshot.backup_id)
    with sqlite3.connect(database_path) as conn:
        value = conn.execute("SELECT value FROM records WHERE id = 1").fetchone()[0]

    assert value == "before"
    assert restored.status == BackupStatus.RESTORED


def test_database_backup_integrity_blocks_restore(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "clickhouse_enabled", False)
    database_path = tmp_path / "live.db"
    with sqlite3.connect(database_path) as conn:
        conn.execute("CREATE TABLE records (value TEXT)")
        conn.execute("INSERT INTO records VALUES ('before')")

    manager = BackupManager(
        backup_dir=str(tmp_path / "backups"),
        data_dir=str(tmp_path / "data"),
        sqlite_path=str(database_path),
        database_backup_dir=str(tmp_path / "database-backups"),
    )
    snapshot = manager.create_database_backup()
    Path(snapshot.sqlite_path).write_bytes(b"corrupted")

    with pytest.raises(ValueError, match="integrity verification"):
        manager.restore_database_backup(snapshot.backup_id)


def test_database_restore_rolls_back_to_pre_restore_snapshot_on_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "clickhouse_enabled", False)
    database_path = tmp_path / "live.db"
    with sqlite3.connect(database_path) as conn:
        conn.execute("CREATE TABLE records (value TEXT)")
        conn.execute("INSERT INTO records VALUES ('target snapshot')")

    manager = BackupManager(
        backup_dir=str(tmp_path / "backups"),
        data_dir=str(tmp_path / "data"),
        sqlite_path=str(database_path),
        database_backup_dir=str(tmp_path / "database-backups"),
    )
    target = manager.create_database_backup()
    with sqlite3.connect(database_path) as conn:
        conn.execute("UPDATE records SET value = 'current state'")

    restore_snapshot = manager._restore_sqlite_snapshot

    def fail_target_restore(snapshot):
        if snapshot.backup_id == target.backup_id:
            raise RuntimeError("simulated restore failure")
        return restore_snapshot(snapshot)

    monkeypatch.setattr(manager, "_restore_sqlite_snapshot", fail_target_restore)
    with pytest.raises(RuntimeError, match="current state was restored"):
        manager.restore_database_backup(target.backup_id)

    with sqlite3.connect(database_path) as conn:
        value = conn.execute("SELECT value FROM records").fetchone()[0]
    recovery_points = [
        snapshot for snapshot in manager.list_database_backups()
        if snapshot.description.startswith("Automatic recovery point")
    ]

    assert value == "current state"
    assert len(recovery_points) == 1


def test_database_backup_retention_removes_expired_failed_snapshots(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "clickhouse_enabled", False)
    monkeypatch.setattr(settings, "database_backup_retention_days", 1)
    database_path = tmp_path / "live.db"
    with sqlite3.connect(database_path) as conn:
        conn.execute("CREATE TABLE records (value TEXT)")
        conn.execute("INSERT INTO records VALUES ('data')")

    manager = BackupManager(
        backup_dir=str(tmp_path / "backups"),
        data_dir=str(tmp_path / "data"),
        sqlite_path=str(database_path),
        database_backup_dir=str(tmp_path / "database-backups"),
    )
    snapshot = manager.create_database_backup()
    failed_snapshot = manager._database_backups[snapshot.backup_id]
    failed_snapshot.status = BackupStatus.FAILED
    failed_snapshot.timestamp = datetime.now(timezone.utc) - timedelta(days=2)
    snapshot_dir = Path(failed_snapshot.sqlite_path).parent

    manager._cleanup_database_backups()

    assert all(
        item.backup_id != snapshot.backup_id
        for item in manager.list_database_backups()
    )
    assert not snapshot_dir.exists()

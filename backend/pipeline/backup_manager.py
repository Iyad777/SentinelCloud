"""
SentinelCloud Backup Manager
============================
Manages scheduled and on-demand backups of medical microservice data.
Provides clean pre-attack restore points for MAPE-K remediation in LIVE mode.
"""

import asyncio
import logging
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Optional

import httpx

from backend.config import settings

logger = logging.getLogger("sentinel.pipeline.backup_manager")


class BackupRecord:
    def __init__(
        self,
        backup_id: str,
        pod_name: str,
        timestamp: datetime,
        record_count: int,
        status: str = "completed",
        details: Optional[dict] = None,
    ):
        self.backup_id = backup_id
        self.pod_name = pod_name
        self.timestamp = timestamp
        self.record_count = record_count
        self.status = status
        self.details = details or {}

    def model_dump(self) -> dict:
        return {
            "backup_id": self.backup_id,
            "pod_name": self.pod_name,
            "timestamp": self.timestamp.isoformat(),
            "record_count": self.record_count,
            "status": self.status,
            "details": self.details,
        }


class BackupManager:
    def __init__(self):
        self.service_urls: dict[str, str] = {
            "vitals": settings.vitals_url,
            "drug-dispenser": settings.drug_dispenser_url,
            "ehr": settings.ehr_url,
            "billing": settings.billing_url,
        }

        self.backups: deque[BackupRecord] = deque(maxlen=1000)

        self._scheduler_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self.interval_seconds = getattr(settings, "backup_interval_seconds", 300)

        self._client: Optional[httpx.AsyncClient] = None

        logger.info(
            "BackupManager initialized: interval=%ds, services=%s",
            self.interval_seconds,
            list(self.service_urls.keys()),
        )

    def start(self):
        if self._scheduler_thread and self._scheduler_thread.is_alive():
            logger.warning("Backup scheduler already running")
            return
        self._stop_event.clear()
        self._scheduler_thread = threading.Thread(target=self._scheduler_loop, daemon=True)
        self._scheduler_thread.start()
        logger.info("Backup scheduler started")

    def stop(self):
        self._stop_event.set()
        if self._scheduler_thread:
            self._scheduler_thread.join(timeout=5)
        logger.info("Backup scheduler stopped")

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=10.0)
        return self._client

    def _scheduler_loop(self):
        logger.info("Backup scheduler loop running (interval=%ds)", self.interval_seconds)
        while not self._stop_event.is_set():
            self._stop_event.wait(self.interval_seconds)
            if self._stop_event.is_set():
                break
            try:
                asyncio.run(self._run_scheduled_backups())
            except Exception as e:
                logger.error("Scheduled backup cycle failed: %s", e)

    async def _run_scheduled_backups(self):
        client = await self._get_client()
        for pod_name, base_url in self.service_urls.items():
            try:
                resp = await client.post(f"{base_url}/backup", timeout=10.0)
                if resp.status_code == 200:
                    data = resp.json()
                    self._record_backup(
                        backup_id=f"bk_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{pod_name}",
                        pod_name=pod_name,
                        timestamp=datetime.now(timezone.utc),
                        record_count=data.get("record_count", data.get("dispense_count", 0)),
                        status="completed",
                        details=data,
                    )
                    logger.info("Scheduled backup for %s: %d records", pod_name, data.get("record_count", data.get("dispense_count", 0)))
                else:
                    logger.warning("Backup for %s returned HTTP %s", pod_name, resp.status_code)
            except Exception as e:
                logger.error("Scheduled backup for %s failed: %s", pod_name, e)

    def _record_backup(
        self,
        backup_id: str,
        pod_name: str,
        timestamp: datetime,
        record_count: int,
        status: str,
        details: dict,
    ):
        record = BackupRecord(
            backup_id=backup_id,
            pod_name=pod_name,
            timestamp=timestamp,
            record_count=record_count,
            status=status,
            details=details,
        )
        self.backups.appendleft(record)
        logger.debug("Recorded backup %s for %s", backup_id, pod_name)

    def list_backups(self, pod_name: Optional[str] = None) -> list[dict]:
        result = []
        for b in self.backups:
            if pod_name is None or b.pod_name == pod_name:
                result.append(b.model_dump())
        return result

    def get_latest_clean_backup(
        self, pod_name: str, before_timestamp: datetime
    ) -> Optional[BackupRecord]:
        best: Optional[BackupRecord] = None
        for b in self.backups:
            if b.pod_name != pod_name:
                continue
            if b.timestamp < before_timestamp:
                if best is None or b.timestamp > best.timestamp:
                    best = b
        if best:
            logger.info(
                "Found clean backup %s for %s at %s (before %s)",
                best.backup_id,
                pod_name,
                best.timestamp.isoformat(),
                before_timestamp.isoformat(),
            )
        else:
            logger.warning(
                "No clean backup found for %s before %s", pod_name, before_timestamp.isoformat()
            )
        return best

    async def create_backup(self, pod_name: str) -> Optional[BackupRecord]:
        base_url = self.service_urls.get(pod_name)
        if not base_url:
            logger.error("Unknown service: %s", pod_name)
            return None
        client = await self._get_client()
        try:
            resp = await client.post(f"{base_url}/backup", timeout=10.0)
            if resp.status_code == 200:
                data = resp.json()
                record = BackupRecord(
                    backup_id=f"bk_ondemand_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{pod_name}",
                    pod_name=pod_name,
                    timestamp=datetime.now(timezone.utc),
                    record_count=data.get("record_count", data.get("dispense_count", 0)),
                    status="completed",
                    details=data,
                )
                self._record_backup(
                    backup_id=record.backup_id,
                    pod_name=record.pod_name,
                    timestamp=record.timestamp,
                    record_count=record.record_count,
                    status=record.status,
                    details=record.details,
                )
                logger.info("On-demand backup for %s: %d records", pod_name, record.record_count)
                return record
            logger.error("On-demand backup for %s failed: HTTP %s", pod_name, resp.status_code)
            return None
        except Exception as e:
            logger.error("On-demand backup for %s failed: %s", pod_name, e)
            return None

    async def restore_backup(self, pod_name: str, backup: BackupRecord) -> dict:
        base_url = self.service_urls.get(pod_name)
        if not base_url:
            return {"status": "error", "error": f"Unknown service: {pod_name}"}
        client = await self._get_client()
        try:
            resp = await client.post(f"{base_url}/restore", timeout=15.0)
            if resp.status_code == 200:
                data = resp.json()
                logger.info("Restore for %s from backup %s: %s", pod_name, backup.backup_id, data.get("status"))
                return {"status": "restored", "pod_name": pod_name, "backup_id": backup.backup_id, "details": data}
            return {"status": "error", "error": f"Restore returned HTTP {resp.status_code}", "details": resp.text}
        except Exception as e:
            logger.error("Restore for %s from backup %s failed: %s", pod_name, backup.backup_id, e)
            return {"status": "error", "error": str(e)}

    def status(self) -> dict:
        return {
            "scheduler_running": self._scheduler_thread is not None and self._scheduler_thread.is_alive(),
            "interval_seconds": self.interval_seconds,
            "total_backups": len(self.backups),
            "services": list(self.service_urls.keys()),
            "latest_backups": [b.model_dump() for b in list(self.backups)[:10]],
        }


backup_manager = BackupManager()
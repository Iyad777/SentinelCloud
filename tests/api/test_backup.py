import pytest
from fastapi.testclient import TestClient
from backend.main import fastapi_app

client = TestClient(fastapi_app)


def get_token():
    resp = client.post("/api/auth/login", json={"username": "admin", "password": "sentinel-admin-2026"})
    return resp.json()["token"]


def test_list_backups():
    token = get_token()
    resp = client.get("/api/backup/list", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    data = resp.json()
    assert "backups" in data
    assert "total" in data
    assert data["total"] >= 4  # Golden baselines exist


def test_list_replicas():
    token = get_token()
    resp = client.get("/api/backup/replicas", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    data = resp.json()
    assert "replicas" in data
    assert "ehr" in data["replicas"]
    assert "vitals" in data["replicas"]


def test_create_and_get_backup():
    token = get_token()
    headers = {"Authorization": f"Bearer {token}"}
    create_resp = client.post(
        "/api/backup/create",
        headers=headers,
        json={"pod_name": "vitals", "description": "API Test Backup"}
    )
    assert create_resp.status_code == 200
    created = create_resp.json()
    assert created["status"] == "created"
    backup_id = created["backup"]["backup_id"]

    get_resp = client.get(f"/api/backup/{backup_id}", headers=headers)
    assert get_resp.status_code == 200
    detail = get_resp.json()
    assert detail["backup_id"] == backup_id
    assert detail["pod_name"] == "vitals"


def test_restore_backup():
    token = get_token()
    headers = {"Authorization": f"Bearer {token}"}
    restore_resp = client.post(
        "/api/backup/restore",
        headers=headers,
        json={"pod_name": "ehr"}
    )
    assert restore_resp.status_code == 200
    assert restore_resp.json()["status"] == "restored"

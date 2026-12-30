from fastapi.testclient import TestClient

from api import db
from api.main import app
from scanners.normalize import normalize_bandit, normalize_checkov


def test_normalize_bandit_and_checkov():
    bandit_sample = {
        "results": [
            {
                "test_id": "B105",
                "issue_severity": "MEDIUM",
                "filename": "api/main.py",
                "line_number": 42,
                "issue_text": "Possible hardcoded password",
            }
        ]
    }
    checkov_sample = {
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_AWS_19",
                    "severity": "HIGH",
                    "file_path": "infra/terraform/bad_storage.tf",
                    "resource": "aws_s3_bucket.demo_bucket",
                    "check_name": "Ensure S3 bucket is encrypted",
                }
            ]
        }
    }

    items = normalize_bandit(bandit_sample) + normalize_checkov(checkov_sample)
    assert len(items) == 2
    assert items[0]["scanner"] == "bandit"
    assert items[1]["scanner"] == "checkov"


def test_ingest_and_approve_flow(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test_control_plane.db")
    client = TestClient(app)

    assert client.get("/health").status_code == 200

    payload = [
        {
            "scanner": "checkov",
            "rule_id": "CKV_AWS_19",
            "severity": "HIGH",
            "resource": "infra/terraform/bad_storage.tf:aws_s3_bucket.demo_bucket",
            "message": "Ensure all data stored in the S3 bucket is securely encrypted",
        }
    ]
    ingest_res = client.post("/findings/ingest", json=payload)
    assert ingest_res.status_code == 200
    assert ingest_res.json() == {"inserted": 1}

    findings = client.get("/findings").json()
    finding_id = findings[0]["id"]
    assert findings[0]["status"] == "OPEN"

    approve_res = client.post(f"/findings/{finding_id}/approve")
    assert approve_res.status_code == 200
    assert approve_res.json()["status"] == "APPROVED"
def test_duplicate_ingest_is_ignored(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "dedup_test.db")
    client = TestClient(app)

    payload = [
        {
            "scanner": "bandit",
            "rule_id": "B105",
            "severity": "MEDIUM",
            "resource": "api/main.py:42",
            "message": "Possible hardcoded password string detected",
        }
    ]
    first = client.post("/findings/ingest", json=payload)
    second = client.post("/findings/ingest", json=payload)

    assert first.json() == {"inserted": 1}
    assert second.json() == {"inserted": 0}
    assert len(client.get("/findings").json()) == 1

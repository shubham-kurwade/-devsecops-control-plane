import json
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel

from api import db

app = FastAPI(title="DevSecOps Control Plane API", version="0.2.0")


class FindingIn(BaseModel):
    scanner: str
    rule_id: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"]
    resource: str
    message: str


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/findings")
def get_findings(status: str | None = Query(default=None)) -> list[dict]:
    return db.list_findings(status=status)


@app.post("/findings/ingest")
def ingest_findings(findings: list[FindingIn]) -> dict[str, int]:
    count = db.insert_findings([f.model_dump() for f in findings])
    return {"inserted": count}


@app.post("/findings/import-file")
def import_file(path: str = "reports/normalized.json") -> dict[str, int]:
    target = Path(path)
    if not target.exists():
        raise HTTPException(status_code=404, detail=f"File not found: {path}")
    data = json.loads(target.read_text(encoding="utf-8-sig"))
    if not isinstance(data, list):
        raise HTTPException(status_code=400, detail="Expected a JSON list")
    count = db.insert_findings(data)
    return {"inserted": count}


@app.post("/findings/{finding_id}/approve")
def approve_finding(finding_id: int) -> dict:
    updated = db.set_status(finding_id, "APPROVED")
    if not updated:
        raise HTTPException(status_code=404, detail="Finding not found")
    return updated


@app.post("/findings/{finding_id}/reject")
def reject_finding(finding_id: int) -> dict:
    updated = db.set_status(finding_id, "REJECTED")
    if not updated:
        raise HTTPException(status_code=404, detail="Finding not found")
    return updated

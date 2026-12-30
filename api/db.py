import hashlib
import sqlite3
from pathlib import Path
from typing import Any

DB_PATH = Path("reports/control_plane.db")


def get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _fingerprint(f: dict[str, Any]) -> str:
    raw = "|".join(
        [
            str(f.get("scanner", "")).strip().lower(),
            str(f.get("rule_id", "")).strip().upper(),
            str(f.get("resource", "")).strip(),
            str(f.get("message", "")).strip(),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def init_db() -> None:
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT UNIQUE,
                scanner TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                resource TEXT NOT NULL,
                message TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN'
            )
            """
        )
        conn.commit()


def insert_findings(findings: list[dict[str, Any]]) -> int:
    init_db()
    inserted = 0
    with get_conn() as conn:
        for f in findings:
            fp = _fingerprint(f)
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO findings
                    (fingerprint, scanner, rule_id, severity, resource, message, status)
                VALUES (?, ?, ?, ?, ?, ?, 'OPEN')
                """,
                (
                    fp,
                    f["scanner"],
                    f["rule_id"],
                    f["severity"],
                    f["resource"],
                    f["message"],
                ),
            )
            inserted += cur.rowcount
        conn.commit()
    return inserted


def list_findings(status: str | None = None) -> list[dict[str, Any]]:
    init_db()
    with get_conn() as conn:
        if status:
            rows = conn.execute(
                "SELECT * FROM findings WHERE status = ? ORDER BY id DESC",
                (status.upper(),),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM findings ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


def set_status(finding_id: int, status: str) -> dict[str, Any] | None:
    init_db()
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE findings SET status = ? WHERE id = ?",
            (status.upper(), finding_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            return None
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    return dict(row) if row else None

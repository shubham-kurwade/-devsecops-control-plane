import argparse
import json
from pathlib import Path
from typing import Any


def load_json(path: Path) -> Any:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def normalize_bandit(data: dict[str, Any]) -> list[dict[str, Any]]:
    findings = []
    for item in data.get("results", []):
        findings.append(
            {
                "scanner": "bandit",
                "rule_id": item.get("test_id", "UNKNOWN"),
                "severity": str(item.get("issue_severity", "UNKNOWN")).upper(),
                "resource": f"{item.get('filename', '')}:{item.get('line_number', '')}",
                "message": item.get("issue_text", ""),
            }
        )
    return findings


def normalize_checkov(data: Any) -> list[dict[str, Any]]:
    blocks = data if isinstance(data, list) else [data]
    findings = []
    for block in blocks:
        failed = block.get("results", {}).get("failed_checks", [])
        for item in failed:
            findings.append(
                {
                    "scanner": "checkov",
                    "rule_id": item.get("check_id", "UNKNOWN"),
                    "severity": str(item.get("severity") or "MEDIUM").upper(),
                    "resource": f"{item.get('file_path', '')}:{item.get('resource', '')}",
                    "message": item.get("check_name", ""),
                }
            )
    return findings


def main() -> None:
    parser = argparse.ArgumentParser(description="Normalize security scanner JSON outputs.")
    parser.add_argument("--bandit", type=Path, default=Path("reports/bandit.json"))
    parser.add_argument("--checkov", type=Path, default=Path("reports/checkov.json"))
    parser.add_argument("--out", type=Path, default=Path("reports/normalized.json"))
    args = parser.parse_args()

    findings = normalize_bandit(load_json(args.bandit)) + normalize_checkov(load_json(args.checkov))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    print(f"Normalized {len(findings)} findings -> {args.out}")


if __name__ == "__main__":
    main()

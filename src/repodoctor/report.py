from __future__ import annotations

import json
from .scanner import ScanResult


def to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\\n"


def to_text(result: ScanResult) -> str:
    summary = result.to_dict()["summary"]
    lines = [
        f"RepoDoctor report: {result.root}",
        f"Files scanned: {result.files_scanned}",
        f"Findings: {summary['high']} high, {summary['medium']} medium, {summary['low']} low",
    ]
    if result.config_file:
        lines.append(f"Config: {result.config_file}")
    if result.scan_limit_reached:
        lines.append("Warning: file scan limit reached; results may be incomplete.")
    lines.append("")
    if not result.findings:
        lines.append("No findings.")
    for finding in result.findings:
        location = f"{finding.path}:{finding.line}" if finding.line else finding.path
        lines.append(f"[{finding.severity.upper():6}] {finding.rule_id} {location}")
        lines.append(f"         {finding.message}")
    return "\\n".join(lines) + "\\n"


def to_sarif(result: ScanResult) -> str:
    rules = {}
    results = []
    for finding in result.findings:
        rules.setdefault(finding.rule_id, {
            "id": finding.rule_id,
            "name": finding.rule_id.replace(".", " "),
            "shortDescription": {"text": finding.message},
        })
        item = {
            "ruleId": finding.rule_id,
            "level": {"high": "error", "medium": "warning", "low": "note"}[finding.severity],
            "message": {"text": finding.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.path},
                    **({"region": {"startLine": finding.line}} if finding.line else {}),
                }
            }],
        }
        results.append(item)
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "RepoDoctor",
                "version": "0.2.0",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\\n"

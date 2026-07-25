"""Maschinenlesbarer JSON-Report fuer ``check`` (CI-Integration)."""

from __future__ import annotations

import json

from sbom_guard import DISCLAIMER
from sbom_guard.checker import CheckResult


def render_json(result: CheckResult, source: str) -> str:
    """Serialisiert das Ergebnis als JSON-String."""
    payload = {
        "tool": "sbom-guard",
        "source": source,
        "specVersion": result.spec_version,
        "rulesRun": result.rules_run,
        "passed": result.passed,
        "summary": {
            "errors": len(result.errors),
            "warnings": len(result.warnings),
            "total": len(result.findings),
        },
        "findings": [
            {
                "ruleId": f.rule_id,
                "section": f.section,
                "severity": f.severity.value,
                "path": f.path,
                "component": f.component,
                "message": f.message,
            }
            for f in result.findings
        ],
        "disclaimer": DISCLAIMER,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)

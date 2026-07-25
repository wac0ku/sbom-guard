"""Fuehrt die Regeln der gewaehlten Spec-Version gegen ein SBOM aus."""

from __future__ import annotations

from dataclasses import dataclass

from sbom_guard.model import Bom
from sbom_guard.rules import Finding, Severity, get_rules


@dataclass
class CheckResult:
    """Ergebnis eines ``check``-Laufs."""

    spec_version: str
    findings: list[Finding]
    rules_run: int

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.severity is Severity.ERROR]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity is Severity.WARNING]

    @property
    def passed(self) -> bool:
        """Kein Fehler-Befund -> bestanden (Warnungen lassen CI gruen)."""
        return not self.errors


def run_checks(bom: Bom, spec_version: str) -> CheckResult:
    rules = get_rules(spec_version)
    findings: list[Finding] = []
    for rule in rules:
        findings.extend(rule.check(bom))
    return CheckResult(spec_version=spec_version, findings=findings, rules_run=len(rules))

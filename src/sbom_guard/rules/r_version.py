"""Regel: Version der Komponente vorhanden.

BSI TR-03183-2 v2.1.0 §5.2.2 (Table 3) fuehrt "Component version" als Required-
Datenfeld je Komponente: der vom Ersteller vergebene Bezeichner; ist keiner
vergeben, MUSS es das Aenderungsdatum der Datei als RFC-3339-Zeitpunkt sein.
In CycloneDX 1.6 ist das ``.version`` (§8.2, Table 9).

Geprueft wird, dass ``version`` vorhanden und nicht leer ist. Dass Semantic
oder Calendar Versioning verwendet werden "SHOULD", ist ein kleingeschriebenes
Soll der TR (Table 3) und wird nicht geprueft; ebenso nicht, ob ein Wert der
Ersatzwert (Aenderungsdatum) ist.
"""

from __future__ import annotations

from sbom_guard.model import Component
from sbom_guard.rules.base import ComponentRule, Finding, Severity, register


@register
class ComponentVersionRule(ComponentRule):
    id = "TR-COMP-VERSION"
    section = "TR-03183-2 v2.1.0, §5.2.2 (Component version)"
    title = "Version der Komponente vorhanden"
    severity = Severity.ERROR
    spec_versions = frozenset({"2.1.0"})

    def check_component(self, component: Component, path: str) -> list[Finding]:
        if component.version is not None and component.version.strip():
            return []
        return [
            Finding(
                rule_id=self.id,
                section=self.section,
                severity=self.severity,
                message=(
                    f"Komponente '{component.name}' hat keine Version. TR-03183-2 "
                    "verlangt den vom Ersteller vergebenen Versionsbezeichner, "
                    "ersatzweise das Aenderungsdatum der Datei (RFC 3339)."
                ),
                path=f"{path}.version",
                component=component.name or None,
            )
        ]

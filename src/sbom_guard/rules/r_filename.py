"""Regel: Dateiname der Komponente vorhanden.

BSI TR-03183-2 v2.1.0 fuehrt "Filename of the component" als Required-Datenfeld
fuer **jede** Komponente (§5.2.2, Table 3) -- nicht nur fuer das primaere
Artefakt. In CycloneDX wird der Dateiname ueber die BSI-Property-Taxonomie als
``bsi:component:filename`` transportiert (§8.2, Table 9).

Hinweis: Rein logische Komponenten (§3.2.2) besitzen ggf. keinen Dateinamen;
diese Unterscheidung ist noch nicht implementiert (bekannte Limitierung).
"""

from __future__ import annotations

from sbom_guard.model import Component
from sbom_guard.rules.base import (
    ComponentRule,
    Finding,
    Severity,
    register,
)


@register
class FilenameRule(ComponentRule):
    id = "TR-FILENAME"
    section = "TR-03183-2 v2.1.0, §5.2.2 (Filename of the component)"
    title = "Dateiname der Komponente vorhanden"
    severity = Severity.ERROR
    spec_versions = frozenset({"2.1.0"})

    include_primary = True
    include_components = True

    def check_component(self, component: Component, path: str) -> list[Finding]:
        if component.filename:
            return []
        return [
            Finding(
                rule_id=self.id,
                section=self.section,
                severity=self.severity,
                message=(
                    f"Komponente '{component.name}' hat keinen Dateinamen. "
                    "TR-03183-2 verlangt ihn je Komponente als Property "
                    "bsi:component:filename."
                ),
                path=f'{path}.properties[name="bsi:component:filename"]',
                component=component.name or None,
            )
        ]

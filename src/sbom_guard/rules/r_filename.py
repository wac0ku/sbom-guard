"""Regel: Dateiname des Deployment-Artefakts vorhanden.

BSI TR-03183-2 verlangt fuer das Deployment-Artefakt die Angabe des
Dateinamens (``Filename``). Er wird in CycloneDX ueber die
BSI-Property-Taxonomie als Property transportiert (siehe Parser).

Die Regel greift nur fuer das primaere Artefakt (``metadata.component``),
nicht fuer transitive Dependencies.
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
    section = "TR-03183-2 v2.1.0, 5.2.1 (Filename)"
    title = "Dateiname des Deployment-Artefakts vorhanden"
    severity = Severity.ERROR
    spec_versions = frozenset({"2.1.0"})

    include_primary = True
    include_components = False

    def check_component(self, component: Component, path: str) -> list[Finding]:
        if component.filename:
            return []
        return [
            Finding(
                rule_id=self.id,
                section=self.section,
                severity=self.severity,
                message=(
                    f"Das primaere Artefakt '{component.name}' hat keinen "
                    "Dateinamen (Filename). TR-03183-2 verlangt ihn fuer das "
                    "Deployment-Artefakt."
                ),
                path=f"{path}.filename",
                component=component.name or None,
            )
        ]

"""Regel: Lizenz als SPDX-Identifier statt Freitext.

BSI TR-03183-2 verlangt Lizenzangaben als SPDX-Identifier (bzw. gueltigen
SPDX-Ausdruck), nicht als Freitext-Namen oder Lizenztext. Nur so ist die
Lizenz maschinell eindeutig auswertbar.

Fallback bei unbekannter Lizenz (ScanCode LicenseDB) folgt in ``enrich`` --
diese Regel meldet nur den Ist-Zustand.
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
class SpdxLicenseIdRule(ComponentRule):
    id = "TR-LIC-SPDX"
    section = "TR-03183-2 v2.1.0, §5.2.2 (Distribution licences) / §6.1"
    title = "Lizenz als SPDX-Identifier angegeben"
    severity = Severity.ERROR
    spec_versions = frozenset({"2.1.0"})

    def check_component(self, component: Component, path: str) -> list[Finding]:
        if not component.licenses:
            return [
                Finding(
                    rule_id=self.id,
                    section=self.section,
                    severity=self.severity,
                    message=(
                        f"Komponente '{component.name}' hat keine Lizenzangabe. "
                        "TR-03183-2 verlangt eine Lizenz als SPDX-Identifier."
                    ),
                    path=f"{path}.licenses",
                    component=component.name or None,
                )
            ]

        findings: list[Finding] = []
        for i, lic in enumerate(component.licenses):
            if lic.is_spdx_id:
                continue
            descriptor = lic.name or ("<Lizenztext>" if lic.text else "<leer>")
            findings.append(
                Finding(
                    rule_id=self.id,
                    section=self.section,
                    severity=self.severity,
                    message=(
                        f"Komponente '{component.name}' gibt die Lizenz als "
                        f"Freitext an ('{descriptor}') statt als SPDX-Identifier."
                    ),
                    path=f"{path}.licenses[{i}]",
                    component=component.name or None,
                )
            )
        return findings

"""Regel: Name der Komponente vorhanden.

BSI TR-03183-2 v2.1.0 §5.2.2 (Table 3) fuehrt "Component name" als Required-
Datenfeld je Komponente: der vom Ersteller vergebene Name; ist keiner vergeben,
MUSS es der tatsaechliche Dateiname sein. In CycloneDX 1.6 ist das ``.name``
(optional zusaetzlich ``.group``; §8.2, Table 9).

Geprueft wird, dass ``name`` vorhanden und nicht leer ist. Ob ein vorhandener
Name der vom Ersteller vergebene oder der ersatzweise Dateiname ist, laesst
sich aus dem SBOM nicht entscheiden und wird nicht geprueft.
"""

from __future__ import annotations

from sbom_guard.model import Component
from sbom_guard.rules.base import ComponentRule, Finding, Severity, register


@register
class ComponentNameRule(ComponentRule):
    id = "TR-COMP-NAME"
    section = "TR-03183-2 v2.1.0, §5.2.2 (Component name)"
    title = "Name der Komponente vorhanden"
    severity = Severity.ERROR
    spec_versions = frozenset({"2.1.0"})

    def check_component(self, component: Component, path: str) -> list[Finding]:
        if component.name.strip():
            return []
        hint = (
            f" Der Dateiname '{component.filename}' kaeme ersatzweise in Frage."
            if component.filename
            else ""
        )
        return [
            Finding(
                rule_id=self.id,
                section=self.section,
                severity=self.severity,
                message=(
                    "Eine Komponente hat keinen Namen. TR-03183-2 verlangt den "
                    "vom Ersteller vergebenen Namen, ersatzweise den Dateinamen." + hint
                ),
                path=f"{path}.name",
                component=component.bom_ref,
            )
        ]

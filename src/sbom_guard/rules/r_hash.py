"""Regel: SHA-512-Hash des Artefakts vorhanden.

BSI TR-03183-2 verlangt fuer das Deployment-Artefakt einen kryptografischen
Hash; SHA-512 ist die geforderte Funktion. Ohne Hash laesst sich eine
Komponente nicht eindeutig einer Produktversion zuordnen -- die Voraussetzung
fuer die 24-Stunden-Meldepflicht.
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
class Sha512HashRule(ComponentRule):
    id = "TR-HASH-512"
    section = "TR-03183-2 v2.1.0, 5.2.1 (Hashwert)"
    title = "SHA-512-Hash der Komponente vorhanden"
    severity = Severity.ERROR
    spec_versions = frozenset({"2.1.0"})

    def check_component(self, component: Component, path: str) -> list[Finding]:
        if component.hash_by_alg("SHA-512") is not None:
            return []
        return [
            Finding(
                rule_id=self.id,
                section=self.section,
                severity=self.severity,
                message=(
                    f"Komponente '{component.name}' hat keinen SHA-512-Hash. "
                    "TR-03183-2 verlangt SHA-512 fuer das Artefakt."
                ),
                path=f"{path}.hashes",
                component=component.name or None,
            )
        ]

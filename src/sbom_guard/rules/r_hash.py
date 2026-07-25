"""Regel: SHA-512-Hash des auslieferbaren Artefakts vorhanden.

BSI TR-03183-2 v2.1.0 fuehrt "Hash value of the deployable component" als
Required-Datenfeld je Komponente (§5.2.2). Der Hash MUSS SHA-512 sein und
wird in CycloneDX unter ``externalReferences[type="distribution"].hashes``
verortet (§8.2, Table 9) -- nicht in den komponenten-eigenen ``hashes``.

Ohne diesen Hash laesst sich eine Komponente nicht eindeutig einer
Produktversion zuordnen -- die Voraussetzung fuer die 24-Stunden-Meldepflicht.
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
    section = "TR-03183-2 v2.1.0, §5.2.2 (Hash value of the deployable component)"
    title = "SHA-512-Hash des auslieferbaren Artefakts vorhanden"
    severity = Severity.ERROR
    spec_versions = frozenset({"2.1.0"})

    def check_component(self, component: Component, path: str) -> list[Finding]:
        if component.deployable_hash_by_alg("SHA-512") is not None:
            return []
        return [
            Finding(
                rule_id=self.id,
                section=self.section,
                severity=self.severity,
                message=(
                    f"Komponente '{component.name}' hat keinen SHA-512-Hash des "
                    "auslieferbaren Artefakts. TR-03183-2 verlangt SHA-512 unter "
                    'externalReferences[type="distribution"].hashes.'
                ),
                path=f'{path}.externalReferences[type="distribution"].hashes',
                component=component.name or None,
            )
        ]

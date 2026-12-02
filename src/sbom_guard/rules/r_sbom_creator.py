"""Regel: Ersteller des SBOMs (E-Mail oder URL).

BSI TR-03183-2 v2.1.0 §5.2.1 (Table 2) fuehrt "Creator of the SBOM" als
Required-Datenfeld: E-Mail-Adresse der Stelle, die das SBOM erstellt hat; ohne
E-Mail MUSS es eine URL sein. In CycloneDX 1.6 liegt das Feld in
``metadata.manufacturer`` (``contact[].email`` XOR ``url``, §8.2, Table 8).

Bewusst *nicht* akzeptiert: ``metadata.authors`` und das veraltete
``metadata.manufacture`` -- die TR bildet das Feld nur auf
``metadata.manufacturer`` ab.
"""

from __future__ import annotations

from sbom_guard.model import Bom
from sbom_guard.rules._creator import creator_problem
from sbom_guard.rules.base import Finding, Rule, Severity, register


@register
class SbomCreatorRule(Rule):
    id = "TR-SBOM-CREATOR"
    section = "TR-03183-2 v2.1.0, §5.2.1 (Creator of the SBOM)"
    title = "Ersteller des SBOMs (E-Mail oder URL) angegeben"
    severity = Severity.ERROR
    spec_versions = frozenset({"2.1.0"})

    def check(self, bom: Bom) -> list[Finding]:
        problem = creator_problem(bom.manufacturer)
        if problem is None:
            return []
        return [
            Finding(
                rule_id=self.id,
                section=self.section,
                severity=self.severity,
                message=(
                    f"Die Ersteller-Angabe des SBOMs {problem}. TR-03183-2 verlangt "
                    "die E-Mail-Adresse des Erstellers, ersatzweise eine URL, in "
                    "metadata.manufacturer."
                ),
                path="metadata.manufacturer",
            )
        ]

"""Regel: SBOM-Formatversion aktuell (CycloneDX >= 1.6 / SPDX >= 3.0.1).

BSI TR-03183-2 v2.1.0 hat die geforderten Formatversionen angehoben: SBOMs in
CycloneDX < 1.6 bzw. SPDX < 3.0.1 gelten nicht mehr als konform. Diese Regel
prueft die Version des jeweiligen Eingangsformats gegen das Minimum.

Dies ist eine BOM-Level-Regel: sie greift genau einmal fuer das gesamte
Dokument, nicht je Komponente.
"""

from __future__ import annotations

from sbom_guard.model import Bom
from sbom_guard.rules.base import Finding, Rule, Severity, register

# Minimale Formatversion je SBOM-Format nach TR-03183-2 v2.1.0.
_MIN_VERSIONS: dict[str, tuple[int, ...]] = {
    "CycloneDX": (1, 6),
    "SPDX": (3, 0, 1),
}

# Feldpfad der Versionsangabe je Format.
_VERSION_PATH: dict[str, str] = {
    "CycloneDX": "specVersion",
    "SPDX": "spdxVersion",
}


def _version_tuple(raw: str) -> tuple[int, ...]:
    """Parst eine Formatversion tolerant zu einem Zahlen-Tupel.

    Beispiele: ``"1.6" -> (1, 6)``, ``"SPDX-3.0.1" -> (3, 0, 1)``. Ein
    fuehrendes ``SPDX-``-Praefix wird entfernt; nicht-numerische Segmente
    beenden die Auswertung.
    """
    s = raw.strip()
    if "-" in s:
        s = s.rsplit("-", 1)[1]
    parts: list[int] = []
    for segment in s.split("."):
        digits = "".join(ch for ch in segment if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


@register
class SpecVersionRule(Rule):
    id = "TR-SPEC-VERSION"
    section = "TR-03183-2 v2.1.0, 5.1 (SBOM-Formatversion)"
    title = "SBOM-Formatversion aktuell (CycloneDX >= 1.6 / SPDX >= 3.0.1)"
    severity = Severity.ERROR
    spec_versions = frozenset({"2.1.0"})

    def check(self, bom: Bom) -> list[Finding]:
        minimum = _MIN_VERSIONS.get(bom.spec)
        if minimum is None:
            # Unbekanntes Format: nicht Gegenstand dieser Regel.
            return []

        path = _VERSION_PATH.get(bom.spec, "specVersion")
        min_str = ".".join(str(p) for p in minimum)

        actual = _version_tuple(bom.spec_version)
        if not actual:
            return [
                Finding(
                    rule_id=self.id,
                    section=self.section,
                    severity=self.severity,
                    message=(
                        f"SBOM enthaelt keine erkennbare {bom.spec}-Formatversion. "
                        f"TR-03183-2 verlangt mindestens {bom.spec} {min_str}."
                    ),
                    path=path,
                )
            ]

        if actual < minimum:
            return [
                Finding(
                    rule_id=self.id,
                    section=self.section,
                    severity=self.severity,
                    message=(
                        f"SBOM nutzt {bom.spec} {bom.spec_version}; TR-03183-2 "
                        f"verlangt mindestens {bom.spec} {min_str}."
                    ),
                    path=path,
                )
            ]
        return []

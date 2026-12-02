"""Regel: Vollstaendigkeit der Abhaengigkeitsaufzaehlung angegeben.

BSI TR-03183-2 v2.1.0 §5.2.2 (Table 3), "Dependencies on other components":
*"Furthermore, the completeness of this enumeration MUST be clearly
indicated."* In CycloneDX 1.6 wird das ueber ``compositions[]`` mit
``aggregate`` = ``complete`` | ``incomplete`` | ``unknown`` und den Listen
``assemblies`` bzw. ``dependencies`` ausgedrueckt (§8.2, Table 9: "compositions
are only used to describe the completeness of dependencies and assemblies").

Die Regel prueft je Komponente (inkl. der primaeren), ob eine Composition sie
ueber ``dependencies`` oder ``assemblies`` (bom-ref) bzw. ein ``ref``-Feld
erfasst.

Entscheidungen, wo die TR offen laesst:

* Keine Composition erfasst die Komponente, oder ``aggregate`` ist
  ``not_specified``: **Fehler** -- die Angabe fehlt, das MUST ist verletzt.
* ``aggregate`` = ``unknown`` oder ein anderer, in der TR nicht genannter Wert
  (z. B. ``incomplete_first_party_only``): **Warnung** -- die TR nennt
  ``unknown`` in der Mapping-Tabelle, sagt aber nicht, ob "clearly indicated"
  damit erfuellt ist.
* Eine Composition ganz ohne ``ref``, ``assemblies`` und ``dependencies``
  (Aussage ueber das gesamte BOM): gilt als erfassend, aber nur als
  **Warnung**, weil die TR Geltungsbereich und Schreibweise offen laesst.
* Der Wortlaut der TR (Table 9) zeigt ``"ref": ...`` in der Composition. Das
  CycloneDX-1.6-Schema kennt dort kein ``ref`` (nur ``bom-ref`` als eigene Id).
  ``ref`` wird deshalb akzeptiert, wenn es im Dokument steht, aber nicht
  verlangt; die schema-konforme Form ist die Nennung in ``dependencies``.
"""

from __future__ import annotations

from sbom_guard.model import Bom, Component, Composition
from sbom_guard.rules.base import Finding, Rule, Severity, register
from sbom_guard.rules.r_dependencies import components_with_paths

_CLEAR = frozenset({"complete", "incomplete"})
_ABSENT = "not_specified"


def _covers(comp: Composition, ref: str) -> bool:
    return comp.ref == ref or ref in comp.dependencies or ref in comp.assemblies


def _is_global(comp: Composition) -> bool:
    return comp.ref is None and not comp.dependencies and not comp.assemblies


@register
class DependencyCompletenessRule(Rule):
    id = "TR-DEP-COMPLETENESS"
    section = "TR-03183-2 v2.1.0, §5.2.2 (Dependencies on other components, completeness)"
    title = "Vollstaendigkeit der Abhaengigkeitsaufzaehlung angegeben"
    severity = Severity.ERROR
    spec_versions = frozenset({"2.1.0"})

    def _finding(self, severity: Severity, message: str, component: Component) -> Finding:
        return Finding(
            rule_id=self.id,
            section=self.section,
            severity=severity,
            message=message,
            path="compositions",
            component=component.name or None,
        )

    def check(self, bom: Bom) -> list[Finding]:
        findings: list[Finding] = []
        has_global = any(_is_global(c) for c in bom.compositions)
        for component, _path in components_with_paths(bom):
            ref = component.bom_ref
            specific = [c for c in bom.compositions if ref and _covers(c, ref)]
            findings.extend(self._check_one(component, specific, has_global))
        return findings

    def _check_one(
        self, component: Component, specific: list[Composition], has_global: bool
    ) -> list[Finding]:
        name = component.name
        if not specific and not has_global:
            return [
                self._finding(
                    Severity.ERROR,
                    f"Komponente '{name}' hat keine Vollstaendigkeitsangabe. TR-03183-2 "
                    "verlangt, die Vollstaendigkeit der Abhaengigkeitsaufzaehlung klar "
                    "anzugeben (compositions mit aggregate complete/incomplete).",
                    component,
                )
            ]
        if not specific:
            return [
                self._finding(
                    Severity.WARNING,
                    f"Die Vollstaendigkeit fuer '{name}' ergibt sich nur aus einer "
                    "Composition ohne ref/assemblies/dependencies (gesamtes BOM). Die TR "
                    "laesst offen, ob das je Komponente genuegt; besser: die bom-ref in "
                    "compositions[].dependencies nennen.",
                    component,
                )
            ]
        aggregates = {c.aggregate or _ABSENT for c in specific}
        if aggregates & _CLEAR:
            return []
        if aggregates == {_ABSENT}:
            return [
                self._finding(
                    Severity.ERROR,
                    f"Die Composition fuer '{name}' hat aggregate 'not_specified' und "
                    "gibt die Vollstaendigkeit damit nicht an.",
                    component,
                )
            ]
        shown = ", ".join(sorted(aggregates - {_ABSENT}))
        return [
            self._finding(
                Severity.WARNING,
                f"Die Composition fuer '{name}' hat aggregate '{shown}'. Die TR laesst "
                "offen, ob das die Vollstaendigkeit 'klar' angibt; erwartet sind "
                "complete oder incomplete.",
                component,
            )
        ]

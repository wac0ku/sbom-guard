"""Regel: Abhaengigkeiten der Komponente aufgezaehlt.

BSI TR-03183-2 v2.1.0 §5.2.2 (Table 3) fuehrt "Dependencies on other
components" als Required-Datenfeld je Komponente: Aufzaehlung aller Komponenten,
von denen die Komponente direkt abhaengt oder die sie enthaelt. In CycloneDX
1.6 liegt das in ``dependencies[]`` (``ref`` + ``dependsOn``; §8.2, Table 9).
Der Hinweis der Tabelle (aus der CycloneDX-Spezifikation): Komponenten ohne
eigene Abhaengigkeiten MUESSEN als leeres Element im Graphen stehen.

Diese Regel prueft den *Graphen* je Komponente (inkl. der primaeren): hat die
Komponente ein ``bom-ref`` und einen ``dependencies``-Eintrag dazu? Fehlt
eines von beiden, ist das ein Fehler. Ein ``dependsOn``-Verweis auf ein bom-ref,
das im Dokument nicht vorkommt, ist eine Warnung: die TR sagt dazu nichts, die
CycloneDX-Spezifikation verlangt aufloesbare Referenzen.

Die Vollstaendigkeitsangabe ("completeness ... MUST be clearly indicated") ist
Gegenstand von ``TR-DEP-COMPLETENESS``.

Bekannte Limitierung: verschachtelte ``components[].components`` werden nicht
als eigene Komponenten geprueft (gilt fuer alle Regeln, siehe Mapping-Dokument);
ihre bom-refs gelten aber als aufloesbar.
"""

from __future__ import annotations

from sbom_guard.model import Bom, Component
from sbom_guard.rules.base import Finding, Rule, Severity, register


def components_with_paths(bom: Bom) -> list[tuple[Component, str]]:
    """Primaere Komponente und ``components[]`` mit ihrem Feldpfad."""
    found: list[tuple[Component, str]] = []
    if bom.primary_component is not None:
        found.append((bom.primary_component, "metadata.component"))
    found.extend((c, f"components[{i}]") for i, c in enumerate(bom.components))
    return found


@register
class DependenciesRule(Rule):
    id = "TR-DEPENDENCIES"
    section = "TR-03183-2 v2.1.0, §5.2.2 (Dependencies on other components)"
    title = "Abhaengigkeiten der Komponente im dependencies-Graphen aufgezaehlt"
    severity = Severity.ERROR
    spec_versions = frozenset({"2.1.0"})

    def _finding(
        self, severity: Severity, message: str, path: str, component: Component
    ) -> Finding:
        return Finding(
            rule_id=self.id,
            section=self.section,
            severity=severity,
            message=message,
            path=path,
            component=component.name or None,
        )

    def check(self, bom: Bom) -> list[Finding]:
        findings: list[Finding] = []
        graph = bom.dependencies
        for component, path in components_with_paths(bom):
            ref = component.bom_ref
            if not ref:
                findings.append(
                    self._finding(
                        self.severity,
                        f"Komponente '{component.name}' hat kein bom-ref und kann "
                        "daher nicht im dependencies-Graphen stehen.",
                        f"{path}.bom-ref",
                        component,
                    )
                )
                continue
            if graph is None or ref not in graph:
                findings.append(
                    self._finding(
                        self.severity,
                        f"Komponente '{component.name}' steht nicht im dependencies-"
                        "Graphen. TR-03183-2 verlangt ihre Abhaengigkeiten; ohne "
                        "eigene Abhaengigkeiten als Eintrag mit leerem dependsOn.",
                        "dependencies",
                        component,
                    )
                )
                continue
            for i, target in enumerate(graph[ref]):
                if target not in bom.all_refs:
                    findings.append(
                        self._finding(
                            Severity.WARNING,
                            f"Komponente '{component.name}' haengt von '{target}' ab, "
                            "das als bom-ref im SBOM nicht vorkommt.",
                            f'dependencies[ref="{ref}"].dependsOn[{i}]',
                            component,
                        )
                    )
        return findings

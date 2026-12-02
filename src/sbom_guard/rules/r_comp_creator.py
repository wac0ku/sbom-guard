"""Regel: Ersteller der Komponente (E-Mail oder URL).

BSI TR-03183-2 v2.1.0 §5.2.2 (Table 3) fuehrt "Component creator" als
Required-Datenfeld **je Komponente**: E-Mail-Adresse der Stelle, die die
Komponente erstellt und ggf. pflegt; ohne E-Mail MUSS es eine URL sein. In
CycloneDX 1.6 liegt das Feld in ``.manufacturer`` (``contact[].email`` XOR
``url``, §8.2, Table 9). Der *Creator* ist nach §3.2.9 vom *Supplier*
(``supplier``) zu unterscheiden; ``supplier`` und ``author(s)`` genuegen daher
nicht.
"""

from __future__ import annotations

from sbom_guard.model import Component
from sbom_guard.rules._creator import creator_problem
from sbom_guard.rules.base import ComponentRule, Finding, Severity, register


@register
class ComponentCreatorRule(ComponentRule):
    id = "TR-COMP-CREATOR"
    section = "TR-03183-2 v2.1.0, §5.2.2 (Component creator)"
    title = "Ersteller der Komponente (E-Mail oder URL) angegeben"
    severity = Severity.ERROR
    spec_versions = frozenset({"2.1.0"})

    def check_component(self, component: Component, path: str) -> list[Finding]:
        problem = creator_problem(component.manufacturer)
        if problem is None:
            return []
        return [
            Finding(
                rule_id=self.id,
                section=self.section,
                severity=self.severity,
                message=(
                    f"Die Ersteller-Angabe der Komponente '{component.name}' {problem}. "
                    "TR-03183-2 verlangt die E-Mail-Adresse des Erstellers, "
                    "ersatzweise eine URL, in manufacturer."
                ),
                path=f"{path}.manufacturer",
                component=component.name or None,
            )
        ]

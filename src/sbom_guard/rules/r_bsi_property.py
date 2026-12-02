"""Regeln: BSI-Properties executable, archive und structured.

BSI TR-03183-2 v2.1.0 §5.2.2 (Table 3) fuehrt "Executable property", "Archive
property" und "Structured property" als Required-Datenfelder je Komponente.
CycloneDX 1.6 kennt sie nicht; sie werden ueber die BSI-Property-Taxonomie als
``properties[name="bsi:component:..."]`` transportiert (§8.2, Table 9).

Wertebereich laut TR (Table 3) und Taxonomie v0.1.2 (exakte Schreibweise,
einschliesslich Leerzeichen in ``no archive``):

* ``bsi:component:executable``: ``executable`` | ``non-executable``
* ``bsi:component:archive``:    ``archive`` | ``no archive``
* ``bsi:component:structured``: ``structured`` | ``unstructured``

Die Taxonomie verlangt zudem: *MUST occur exactly once per component* -- ein
doppeltes Vorkommen ist daher ein Fehler. Nicht geprueft wird, ob der Wert
zum tatsaechlichen Artefakt passt (das Artefakt liegt nicht vor).
"""

from __future__ import annotations

from sbom_guard.model import Component
from sbom_guard.rules.base import ComponentRule, Finding, Severity, register


class _BsiFlagPropertyRule(ComponentRule):
    """Gemeinsame Logik: Property fehlt, kommt mehrfach vor oder hat falschen Wert."""

    property_name: str
    allowed: tuple[str, ...]
    field_label: str
    spec_versions = frozenset({"2.1.0"})
    severity = Severity.ERROR

    def check_component(self, component: Component, path: str) -> list[Finding]:
        field_path = f'{path}.properties[name="{self.property_name}"]'
        values = component.property_values.get(self.property_name, [])
        allowed = " | ".join(f'"{v}"' for v in self.allowed)
        if not values:
            message = (
                f"Komponente '{component.name}' hat keine {self.field_label}. "
                f"TR-03183-2 verlangt die Property {self.property_name} "
                f"(Werte: {allowed})."
            )
        elif len(values) > 1:
            message = (
                f"Komponente '{component.name}' fuehrt {self.property_name} "
                f"{len(values)}-mal auf; die BSI-Taxonomie verlangt genau ein Vorkommen."
            )
        elif values[0] not in self.allowed:
            message = (
                f"Komponente '{component.name}' hat den ungueltigen Wert "
                f"'{values[0]}' fuer {self.property_name} (erlaubt: {allowed})."
            )
        else:
            return []
        return [
            Finding(
                rule_id=self.id,
                section=self.section,
                severity=self.severity,
                message=message,
                path=field_path,
                component=component.name or None,
            )
        ]


@register
class ExecutablePropertyRule(_BsiFlagPropertyRule):
    id = "TR-PROP-EXECUTABLE"
    section = "TR-03183-2 v2.1.0, §5.2.2 (Executable property)"
    title = "Executable-Property der Komponente gesetzt"
    property_name = "bsi:component:executable"
    allowed = ("executable", "non-executable")
    field_label = "Executable-Property"


@register
class ArchivePropertyRule(_BsiFlagPropertyRule):
    id = "TR-PROP-ARCHIVE"
    section = "TR-03183-2 v2.1.0, §5.2.2 (Archive property)"
    title = "Archive-Property der Komponente gesetzt"
    property_name = "bsi:component:archive"
    allowed = ("archive", "no archive")
    field_label = "Archive-Property"


@register
class StructuredPropertyRule(_BsiFlagPropertyRule):
    id = "TR-PROP-STRUCTURED"
    section = "TR-03183-2 v2.1.0, §5.2.2 (Structured property)"
    title = "Structured-Property der Komponente gesetzt"
    property_name = "bsi:component:structured"
    allowed = ("structured", "unstructured")
    field_label = "Structured-Property"

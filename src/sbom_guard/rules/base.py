"""Regel-Basisklassen, Findings und Registry.

Regeln sind Daten, keine verstreuten if-Statements: jede Regel ist eine
Klasse mit stabiler ``id``, einer TR-03183-2-Abschnittsreferenz, einer
Severity und den Spec-Versionen der Norm, fuer die sie gilt. Die Registry
liefert die passenden Regeln fuer eine gewaehlte ``--spec-version``.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import StrEnum

from sbom_guard.model import Bom, Component


class Severity(StrEnum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


@dataclass(frozen=True)
class Finding:
    """Ein einzelner Regelbefund an einem konkreten Feldpfad."""

    rule_id: str
    section: str
    severity: Severity
    message: str
    path: str
    component: str | None = None


class Rule(ABC):
    """Basisklasse aller Regeln.

    Attribute:
        id: stabiler Kurzbezeichner (z. B. ``TR-HASH-512``).
        section: Referenz auf den TR-03183-2-Abschnitt.
        title: menschenlesbarer Titel.
        severity: Standard-Severity der von der Regel erzeugten Findings.
        spec_versions: Norm-Versionen, fuer die die Regel gilt.
    """

    id: str
    section: str
    title: str
    severity: Severity
    spec_versions: frozenset[str]

    @abstractmethod
    def check(self, bom: Bom) -> list[Finding]:
        """Prueft das gesamte SBOM und liefert alle Befunde."""


class ComponentRule(Rule):
    """Regel, die je Komponente prueft.

    Iteriert ueber das primaere Artefakt und/oder die Dependencies und ruft
    fuer jede zutreffende Komponente :meth:`check_component` auf. Der Feldpfad
    (``metadata.component`` bzw. ``components[i]``) wird automatisch gesetzt.
    """

    include_primary: bool = True
    include_components: bool = True

    def applies_to(self, component: Component) -> bool:
        """Ob die Regel fuer diese konkrete Komponente greift."""
        return True

    @abstractmethod
    def check_component(self, component: Component, path: str) -> list[Finding]:
        """Prueft eine einzelne Komponente am gegebenen Feldpfad."""

    def check(self, bom: Bom) -> list[Finding]:
        findings: list[Finding] = []
        if self.include_primary and bom.primary_component is not None:
            comp = bom.primary_component
            if self.applies_to(comp):
                findings.extend(self.check_component(comp, "metadata.component"))
        if self.include_components:
            for i, comp in enumerate(bom.components):
                if self.applies_to(comp):
                    findings.extend(self.check_component(comp, f"components[{i}]"))
        return findings


# --- Registry -------------------------------------------------------------

_REGISTRY: list[Rule] = []


def register(rule_cls: type[Rule]) -> type[Rule]:
    """Klassendekorator: registriert eine Regel-Instanz in der Registry."""
    _REGISTRY.append(rule_cls())
    return rule_cls


def get_rules(spec_version: str) -> list[Rule]:
    """Alle Regeln, die fuer die gegebene TR-03183-2-Version gelten."""
    return [r for r in _REGISTRY if spec_version in r.spec_versions]


def all_rules() -> list[Rule]:
    return list(_REGISTRY)

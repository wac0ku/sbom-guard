"""Regel-Registry fuer TR-03183-2-Feldpruefungen.

Der Import der einzelnen Regelmodule registriert die Regeln ueber den
``@register``-Dekorator in der zentralen Registry. Neue Regeln nur hier
importieren, dann sind sie automatisch aktiv.
"""

from __future__ import annotations

# Registrierung durch Import (Reihenfolge = Report-Reihenfolge).
from sbom_guard.rules import r_filename, r_hash, r_license  # noqa: E402,F401
from sbom_guard.rules.base import (
    ComponentRule,
    Finding,
    Rule,
    Severity,
    all_rules,
    get_rules,
    register,
)

__all__ = [
    "ComponentRule",
    "Finding",
    "Rule",
    "Severity",
    "all_rules",
    "get_rules",
    "register",
]

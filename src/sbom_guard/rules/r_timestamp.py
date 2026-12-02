"""Regel: Zeitstempel der SBOM-Erstellung.

BSI TR-03183-2 v2.1.0 §5.2.1 (Table 2) fuehrt "Timestamp" als Required-
Datenfeld: Datum und Uhrzeit der SBOM-Datenzusammenstellung gemaess der
Formatspezifikation. In CycloneDX 1.6 ist das ``metadata.timestamp`` (Format
``date-time``, RFC 3339; §8.2, Table 8).

Fehlt der Zeitstempel oder ist er kein RFC-3339-Zeitpunkt mit Zeitzone, ist das
ein Fehler. Dass UTC nur *empfohlen* wird ("It is recommended ...", kein
GROSSGESCHRIEBENES SHOULD), ergibt lediglich eine Warnung.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sbom_guard.model import Bom
from sbom_guard.rules.base import Finding, Rule, Severity, register

_PATH = "metadata.timestamp"


def _parse_rfc3339(raw: str) -> datetime | None:
    """RFC-3339-``date-time``: Datum, ``T``, Uhrzeit, Zeitzone (``Z`` oder Offset)."""
    value = raw.strip()
    if "T" not in value.upper() or len(value) < 20:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


@register
class TimestampRule(Rule):
    id = "TR-SBOM-TIMESTAMP"
    section = "TR-03183-2 v2.1.0, §5.2.1 (Timestamp)"
    title = "Zeitstempel der SBOM-Erstellung vorhanden (RFC 3339)"
    severity = Severity.ERROR
    spec_versions = frozenset({"2.1.0"})

    def _finding(self, severity: Severity, message: str) -> list[Finding]:
        return [
            Finding(
                rule_id=self.id,
                section=self.section,
                severity=severity,
                message=message,
                path=_PATH,
            )
        ]

    def check(self, bom: Bom) -> list[Finding]:
        if bom.timestamp is None or not bom.timestamp.strip():
            return self._finding(
                self.severity,
                "Das SBOM hat keinen Zeitstempel. TR-03183-2 verlangt "
                "metadata.timestamp (Datum und Uhrzeit der Erstellung).",
            )
        parsed = _parse_rfc3339(bom.timestamp)
        if parsed is None:
            return self._finding(
                self.severity,
                f"Der Zeitstempel '{bom.timestamp}' ist kein RFC-3339-Zeitpunkt "
                "mit Zeitzone (erwartet z. B. 2026-07-25T10:00:00Z).",
            )
        if parsed.utcoffset() != timedelta(0):
            return self._finding(
                Severity.WARNING,
                f"Der Zeitstempel '{bom.timestamp}' ist nicht in UTC. TR-03183-2 "
                'empfiehlt UTC ("Zulu"-Zeit); das ist keine verbindliche Anforderung.',
            )
        return []

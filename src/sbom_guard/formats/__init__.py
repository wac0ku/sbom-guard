"""Eingangs-Parser: bilden ein konkretes SBOM-Format auf das interne Modell ab."""

from __future__ import annotations

from pathlib import Path

from sbom_guard.formats.cyclonedx16 import parse_cyclonedx
from sbom_guard.model import Bom


class UnsupportedFormatError(ValueError):
    """Das Eingangs-SBOM hat ein (noch) nicht unterstuetztes Format."""


def parse(data: dict) -> Bom:
    """Erkennt das Format eines geladenen SBOM-Dokuments und parst es.

    Aktuell wird nur CycloneDX (JSON) unterstuetzt. SPDX folgt spaeter.
    """
    if data.get("bomFormat") == "CycloneDX" or "specVersion" in data:
        return parse_cyclonedx(data)
    if data.get("spdxVersion"):
        raise UnsupportedFormatError("SPDX-Eingaben werden in v0.1 noch nicht unterstuetzt.")
    raise UnsupportedFormatError(
        "Unbekanntes SBOM-Format: weder CycloneDX- noch SPDX-Marker gefunden."
    )


def parse_file(path: str | Path) -> Bom:
    """Laedt eine SBOM-JSON-Datei und parst sie ins interne Modell."""
    import json

    text = Path(path).read_text(encoding="utf-8")
    data = json.loads(text)
    return parse(data)


__all__ = ["UnsupportedFormatError", "parse", "parse_file", "parse_cyclonedx"]

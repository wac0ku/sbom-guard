"""Report-Ausgabe fuer ``check`` in verschiedenen Formaten."""

from __future__ import annotations

from sbom_guard.report.json_report import render_json
from sbom_guard.report.text import render_text

__all__ = ["render_text", "render_json"]

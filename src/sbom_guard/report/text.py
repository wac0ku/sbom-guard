"""Menschenlesbarer Text-/Terminal-Report via rich."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from sbom_guard import DISCLAIMER
from sbom_guard.checker import CheckResult
from sbom_guard.rules import Severity

_SEVERITY_STYLE = {
    Severity.ERROR: "bold red",
    Severity.WARNING: "yellow",
    Severity.INFO: "cyan",
}


def render_text(result: CheckResult, source: str, console: Console | None = None) -> None:
    """Gibt den Report farbig auf die Konsole aus."""
    console = console or Console()

    console.print(
        f"[bold]sbom-guard check[/bold]  ({source})  gegen BSI TR-03183-2 v{result.spec_version}"
    )
    console.print(f"{result.rules_run} Regel(n) ausgefuehrt.\n")

    if not result.findings:
        console.print("[bold green]OK[/bold green] - keine Befunde.\n")
    else:
        table = Table(show_lines=False, expand=False)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Regel", no_wrap=True)
        table.add_column("Feldpfad", no_wrap=True)
        table.add_column("Abschnitt", no_wrap=True)
        table.add_column("Meldung")

        for f in result.findings:
            style = _SEVERITY_STYLE.get(f.severity, "")
            table.add_row(
                f"[{style}]{f.severity.value.upper()}[/{style}]",
                f.rule_id,
                f.path,
                f.section,
                f.message,
            )
        console.print(table)
        console.print()

    n_err = len(result.errors)
    n_warn = len(result.warnings)
    summary_style = "bold green" if result.passed else "bold red"
    verdict = "BESTANDEN" if result.passed else "NICHT BESTANDEN"
    console.print(
        f"[{summary_style}]{verdict}[/{summary_style}]  ({n_err} Fehler, {n_warn} Warnung(en))"
    )
    console.print(f"\n[dim]{DISCLAIMER}[/dim]")

"""sbom-guard Kommandozeile.

sbom-guard erzeugt SBOMs nicht neu, sondern validiert, reichert an und
archiviert sie gegen die Feldanforderungen aus BSI TR-03183-2 v2.1.0.
"""

from __future__ import annotations

import sys
from enum import StrEnum
from pathlib import Path
from typing import TextIO

import typer
from rich.console import Console

from sbom_guard import DEFAULT_SPEC_VERSION, DISCLAIMER, __version__
from sbom_guard.checker import run_checks
from sbom_guard.formats import UnsupportedFormatError, parse_file
from sbom_guard.report import render_json, render_text

app = typer.Typer(
    name="sbom-guard",
    help=(
        "Validiert, reichert an und archiviert SBOMs gegen die "
        "Feldanforderungen aus BSI TR-03183-2 v2.1.0.\n\n" + DISCLAIMER
    ),
    no_args_is_help=True,
    add_completion=False,
)


# Zeichen, die der Report schreibt und die enge Kodierungen (alte Windows-Konsole,
# PYTHONIOENCODING=ascii) nicht kennen: Abschnittszeichen und Auslassungspunkte.
_REPORT_ZEICHEN = "§…"


def ausgabe_absichern(*streams: TextIO) -> None:
    """Stellt Ströme, die den Report nicht kodieren können, auf UTF-8 mit Ersatzzeichen um.

    Sonst bricht ``check`` auf einer engen Konsole mit einem Kodierungsfehler ab,
    statt seinen Befund zu melden; der Exit-Code muss für CI verlässlich bleiben.
    """
    for stream in streams:
        try:
            _REPORT_ZEICHEN.encode(stream.encoding or "ascii")
        except (UnicodeEncodeError, LookupError):
            reconfigure = getattr(stream, "reconfigure", None)
            if reconfigure is not None:
                reconfigure(encoding="utf-8", errors="replace")


ausgabe_absichern(sys.stdout, sys.stderr)
console = Console()
err_console = Console(stderr=True)


class OutputFormat(StrEnum):
    text = "text"
    json = "json"
    sarif = "sarif"


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"sbom-guard {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    _version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Version anzeigen und beenden.",
    ),
) -> None:
    """sbom-guard: SBOM-Feldpruefung nach BSI TR-03183-2."""


@app.command()
def check(
    sbom: Path = typer.Argument(
        ...,
        exists=True,
        dir_okay=False,
        readable=True,
        help="Pfad zur SBOM-JSON-Datei (CycloneDX).",
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.text, "--format", "-f", help="Ausgabeformat."
    ),
    spec_version: str = typer.Option(
        DEFAULT_SPEC_VERSION,
        "--spec-version",
        help="TR-03183-2-Version, gegen die geprueft wird.",
    ),
) -> None:
    """Validiert ein SBOM gegen TR-03183-2. Exit-Code != 0 bei Fehlern (CI)."""
    try:
        bom = parse_file(sbom)
    except UnsupportedFormatError as exc:
        err_console.print(f"[bold red]Fehler:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc
    except (ValueError, OSError) as exc:
        err_console.print(f"[bold red]Konnte SBOM nicht laden:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    result = run_checks(bom, spec_version)

    if output_format is OutputFormat.text:
        render_text(result, source=str(sbom), console=console)
    elif output_format is OutputFormat.json:
        console.print_json(render_json(result, source=str(sbom)))
    elif output_format is OutputFormat.sarif:
        err_console.print(
            "[yellow]SARIF-Ausgabe ist fuer ein spaeteres Release geplant. "
            "Bitte --format text oder json verwenden.[/yellow]"
        )
        raise typer.Exit(code=2)

    raise typer.Exit(code=0 if result.passed else 1)


_PLANNED = (
    "Dieser Befehl ist Teil des Scopes, aber noch nicht implementiert. "
    "v0.1 liefert zunaechst 'check'."
)


@app.command()
def enrich(
    sbom: Path = typer.Argument(..., help="Pfad zur SBOM-JSON-Datei."),
) -> None:
    """Ergaenzt SHA-512, Filename, SPDX-IDs und fehlende Pflichtfelder."""
    err_console.print(f"[yellow]{_PLANNED}[/yellow]")
    raise typer.Exit(code=2)


@app.command()
def gen(
    project: Path = typer.Option(Path("."), "--project", help="Projektverzeichnis."),
) -> None:
    """Wrapper: cyclonedx-py/syft -> enrich -> check."""
    err_console.print(f"[yellow]{_PLANNED}[/yellow]")
    raise typer.Exit(code=2)


@app.command()
def archive(
    sbom: Path = typer.Argument(..., help="Pfad zur SBOM-JSON-Datei."),
    tag: str = typer.Option(..., "--tag", help="Release-Tag, z. B. v1.2.3."),
) -> None:
    """Archiviert ein SBOM content-addressed je Release-Tag."""
    err_console.print(f"[yellow]{_PLANNED}[/yellow]")
    raise typer.Exit(code=2)


if __name__ == "__main__":
    app()

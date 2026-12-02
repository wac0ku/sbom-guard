# sbom-guard — Projektkontext (CLAUDE.md)

> Leitplanken für die Weiterentwicklung. Inkrementell arbeiten, früh committen,
> Tests vor Features. Kein Overengineering. **Vor dem Hinzufügen von Scope
> nachfragen.**

## Problem & Lücke

EU-Softwarehersteller müssen ab **11.09.2026** aktiv ausgenutzte Schwachstellen
binnen 24 h an ENISA/CSIRT melden (Cyber Resilience Act, VO (EU) 2024/2847,
Art. 14). Hauptpflichten inkl. SBOM-Pflicht ab **11.12.2027**. Für die
24-h-Meldung muss man wissen, welche Komponente in welcher Produktversion
steckt → versionierte, konforme SBOMs.

SBOM-**Erzeugung** ist gelöst (Syft, Trivy, cdxgen, cyclonedx-py).
SBOM-**Konformität nach BSI TR-03183-2** ist es nicht. Genau hier setzt
`sbom-guard` an: **validieren, anreichern, archivieren** — nicht neu erzeugen.

Typische Lücken in CI-Defaults: CycloneDX < 1.6 / SPDX < 3.0.1; fehlender
SHA-512-Hash des Deployment-Artefakts; fehlender `Filename`, Boolean-Properties
(`executable`, `archive`); Lizenz als Freitext statt SPDX-Identifier
(Fallback: ScanCode LicenseDB); keine versionierte Archivierung pro Release-Tag.

## Scope MVP (v0.1)

CLI, Python 3.11+, MIT.

```
sbom-guard check   <sbom.json>       # Validierung gegen TR-03183-2 v2.1.0, Exit-Code für CI
sbom-guard enrich  <sbom.json>       # SHA-512, Filename, SPDX-IDs, Pflichtfelder ergänzen
sbom-guard gen     --project .       # Wrapper: cyclonedx-py/syft -> enrich -> check
sbom-guard archive <sbom.json> --tag v1.2.3
```

`check`: Report mit Feldpfad, Regel-Referenz (TR-03183-2-Abschnitt), Severity.
Formate: `--format text|json|sarif`.

### Non-Goals v0.1

Kein eigener Dependency-Scanner (wir wrappen); kein Container-/OS-Package-Support
(nur Python); keine CVE-DB, kein VEX/CSAF (v0.3); kein Web-UI/Auth/DB; **keine**
Aussage über Rechtskonformität.

## Tech-Stack

Packaging **uv** · CLI `typer` · Validierung `pydantic` v2 · Ausgabe `rich` ·
Tests `pytest` + Golden-Files · CI GitHub Actions (3.11/3.12/3.13) · Lint `ruff`.
Geplante Eingangs-Formate: `poetry.lock`, `uv.lock`, `requirements.txt`,
`pylock.toml` (PEP 751).

## Architektur

```
src/sbom_guard/
  model.py        # format-neutrales internes Modell (pydantic)
  formats/        # cyclonedx16.py (-> spdx301.py) -> internes Modell
  rules/          # eine Datei je TR-03183-2-Regel, Registry-Pattern
    base.py           # Rule/ComponentRule ABC: id, section, severity, applies_to, check()
    r_spec_version.py # Formatversion CycloneDX >= 1.6 / SPDX >= 3.0.1 (TR-SPEC-VERSION)
    r_hash.py         # SHA-512 vorhanden          (TR-HASH-512)
    r_license.py      # SPDX-Identifier statt Freitext (TR-LIC-SPDX)
    r_filename.py     # Filename des Artefakts      (TR-FILENAME)
    r_sbom_creator.py # Ersteller des SBOMs         (TR-SBOM-CREATOR)
    r_timestamp.py    # Zeitstempel                 (TR-SBOM-TIMESTAMP)
    r_comp_creator.py # Ersteller je Komponente     (TR-COMP-CREATOR)
    r_name.py / r_version.py          # Name, Version (TR-COMP-NAME, TR-COMP-VERSION)
    r_dependencies.py / r_dep_completeness.py  # Graph + Vollstaendigkeit
    r_bsi_property.py # executable/archive/structured (TR-PROP-*)
  checker.py      # führt Regeln der Spec-Version aus -> CheckResult
  report/         # text.py (rich), json_report.py
  enrich/         # (geplant) Ergänzungslogik mit Audit-Trail
  archive/        # (geplant) content-addressed Storage, Manifest je Tag
```

**Regeln als Daten, nicht verstreute if-Statements.** Registry mit Versions-Tag
(`spec_versions`), `--spec-version 2.1.0` als Flag. Die Norm ändert
Formatversionen (v2.0.0 → v2.1.0), daher versionierte Regeln.

RFC-2119: In TR-03183-2 sind MUST/SHOULD nur normativ in GROSSBUCHSTABEN.

## Haftung — hart einhalten

Nie „CRA-konform" / „Konformität garantiert". Zulässig: *„Prüft SBOMs gegen die
Feldanforderungen aus BSI TR-03183-2 v2.1.0."* Disclaimer in README,
CLI-`--help` und CLI-Output. Vor erstem Verkauf: Gewerbeanmeldung, AGB,
AV-Vertrag.

## Geschäftsmodell (Open Core)

Frei: CLI komplett, lokale Validierung/Anreicherung. Hosted (Polar.sh, Merchant
of Record): Historie, Alerting, Nachweis-Aufbewahrung, Team-Zugang. **Nicht**
über Neuheit positionieren (Wettbewerb: craevidence.com, sbomify.com).

## Referenzen

- BSI TR-03183-2 v2.1.0 (PDF, bsi.bund.de)
- github.com/BSI-Bund/tr-03183-cyclonedx-property-taxonomy
- github.com/interlynk-io/sbomqs (Differenzierung prüfen)

## Aktueller Stand

**Stand v0.2.0:** 14 Regeln, alle 12 Required-Datenfelder (siehe unten), englische README
(`README.de.md` deutsch), Release-Workflow mit Trusted Publishing auf PyPI.

Umgesetzt (v0.1 + v0.2 Phase 0): Repo-Skelett (uv, ruff, pytest, GitHub
Actions), internes Modell + CycloneDX-Parser, die vier Regeln oben,
`sbom-guard check` mit Exit-Code und Text-/JSON-Report, Fixtures (konform/defekt).

**Phase 0 (v0.2) abgeschlossen:** Regeln gegen die Primärquelle (BSI
TR-03183-2 v2.1.0, PDF) verifiziert. `docs/tr-03183-2-mapping.md` ist die
**Single Source of Truth** für die Abdeckung. Korrekturen ggü. v0.1:
- `TR-FILENAME` gilt jetzt je Komponente (§5.2.2), nicht nur primär.
- `TR-HASH-512` prüft `externalReferences[type="distribution"].hashes` (§8.2),
  nicht die komponenten-eigenen `hashes`.
- Alle vier `section`-Referenzen auf die korrekten Abschnitte gesetzt (§4/§5.2.2/§6.1).
- Ehrliche Abdeckung (Stand feat/pflichtfelder): **12 von 12 Required-Datenfeldern**
  (Vorhandensein und Wohlgeformtheit am TR-Feldpfad) + Formatversion (§4); offene
  TR-Stellen sind Warnungen, siehe `docs/tr-03183-2-mapping.md`.

`enrich`/`gen`/`archive` und SARIF sind als CLI-Stubs vorhanden (Exit-Code 2)
und noch nicht implementiert. **Erst grün, dann weitere Regeln.**

### Konventionen

- Neue Regel: Datei `rules/r_<name>.py`, `@register`, in `rules/__init__.py`
  importieren. `id`, `section` (TR-Abschnitt), `severity`, `spec_versions`
  setzen. Test dazu in `tests/test_rules.py`.
- Befehle: `uv run ruff check .`, `uv run ruff format .`, `uv run pytest`.

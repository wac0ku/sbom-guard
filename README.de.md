# sbom-guard

[English](README.md) | **Deutsch**

**Prüft SBOMs gegen die Feldanforderungen aus BSI TR-03183-2 v2.1.0.**

SBOM-*Erzeugung* ist gelöst und kostenlos (Syft, Trivy, cdxgen, cyclonedx-py).
Was fehlt, ist die *Konformität* der erzeugten SBOMs zu den Feldanforderungen
aus **BSI TR-03183-2**. `sbom-guard` erzeugt keine neuen SBOMs, sondern
prüft bestehende und nennt je Feldpfad, was fehlt oder fehlerhaft ist.

> [!IMPORTANT]
> **Haftungshinweis.** `sbom-guard` prüft SBOMs gegen die *Feldanforderungen*
> aus BSI TR-03183-2 v2.1.0. Es trifft **keine** Aussage über Rechts- oder
> CRA-Konformität und ersetzt keine Rechtsberatung.

## Status

v0.2.0 (Alpha). Aktuell implementiert: `sbom-guard check` für **CycloneDX**-JSON.
Die Regeln sind gegen die Primärquelle (BSI TR-03183-2 v2.1.0, PDF von
bsi.bund.de) verifiziert; die vollständige Feld-Abdeckung steht in
[`docs/tr-03183-2-mapping.md`](docs/tr-03183-2-mapping.md).

| Regel-ID            | Anforderung                                            | TR-Abschnitt  |
|---------------------|--------------------------------------------------------|---------------|
| `TR-SPEC-VERSION`   | Formatversion aktuell (CycloneDX ≥ 1.6 / SPDX ≥ 3.0.1) | §4            |
| `TR-HASH-512`       | SHA-512-Hash des auslieferbaren Artefakts vorhanden    | §5.2.2        |
| `TR-LIC-SPDX`       | Lizenz als SPDX-Identifier statt Freitext              | §5.2.2 / §6.1 |
| `TR-FILENAME`       | Dateiname je Komponente vorhanden                      | §5.2.2        |
| `TR-SBOM-CREATOR`   | Ersteller des SBOMs (E-Mail, ersatzweise URL)          | §5.2.1        |
| `TR-SBOM-TIMESTAMP` | Zeitstempel der Erstellung (RFC 3339; UTC nur Warnung) | §5.2.1        |
| `TR-COMP-CREATOR`   | Ersteller je Komponente (E-Mail, ersatzweise URL)      | §5.2.2        |
| `TR-COMP-NAME`      | Name je Komponente vorhanden                           | §5.2.2        |
| `TR-COMP-VERSION`   | Version je Komponente vorhanden                        | §5.2.2        |
| `TR-DEPENDENCIES`   | Komponente steht im `dependencies`-Graphen             | §5.2.2        |
| `TR-DEP-COMPLETENESS` | Vollständigkeit der Abhängigkeiten angegeben         | §5.2.2        |
| `TR-PROP-EXECUTABLE` | `bsi:component:executable` gesetzt und gültig         | §5.2.2        |
| `TR-PROP-ARCHIVE`   | `bsi:component:archive` gesetzt und gültig             | §5.2.2        |
| `TR-PROP-STRUCTURED` | `bsi:component:structured` gesetzt und gültig         | §5.2.2        |

**Ehrliche Abdeckung:** alle 12 Required-Datenfelder aus §5.2.1 und §5.2.2
werden geprüft, dazu die geforderte Formatversion (§4). „Geprüft" heißt: das
Feld ist am CycloneDX-1.6-Feldpfad der TR vorhanden und wohlgeformt, nicht,
dass sein Inhalt stimmt (ob die Version wirklich die des Artefakts ist, ob
`executable` zur Datei passt, ob die Abhängigkeitsliste vollständig *ist*,
lässt sich aus dem SBOM allein nicht beurteilen). Wo die TR offen lässt, ist
der Befund nur eine Warnung (z. B. `aggregate: unknown`, UTC-Empfehlung). Nicht
abgedeckt bleiben die bedingten und optionalen Felder (§5.2.3 bis §5.2.5), die
Unterscheidung „concluded" bei Lizenzen sowie verschachtelte `components[]`.
Einzelheiten und Entscheidungen: [`docs/tr-03183-2-mapping.md`](docs/tr-03183-2-mapping.md).

Die Befehle `enrich`, `gen` und `archive` sind Teil des geplanten Scopes, aber
**noch nicht implementiert** (sie existieren als Stubs und enden mit Exit-Code 2).
Auch die SARIF-Ausgabe ist noch nicht implementiert.

## Installation

```bash
# von PyPI
pip install sbom-guard

# oder als isoliertes Werkzeug
uv tool install sbom-guard

# aus dem Repo (Entwicklung)
git clone https://github.com/wac0ku/sbom-guard
cd sbom-guard
uv sync
uv run sbom-guard --help
```

Voraussetzung: Python 3.11 oder neuer.

## Verwendung

```bash
sbom-guard check <sbom.json>                 # Text-Report, Exit-Code für CI
sbom-guard check <sbom.json> --format json   # maschinenlesbar
sbom-guard check <sbom.json> --spec-version 2.1.0
```

`check` gibt für jeden Befund den **Feldpfad**, die **Regel-Referenz**
(TR-03183-2-Abschnitt) und eine **Severity** aus.

### Exit-Codes

| Code | Bedeutung                                                    |
|------|--------------------------------------------------------------|
| `0`  | Bestanden: kein Fehler-Befund (Warnungen lassen nicht fehlschlagen) |
| `1`  | Mindestens ein Fehler-Befund (für den Einsatz in CI)         |
| `2`  | Eingabe- oder Formatfehler (und die nicht implementierten Stubs) |

### Beispiel

```
$ sbom-guard check tests/fixtures/conformant.cdx.json
sbom-guard check  (tests/fixtures/conformant.cdx.json)  gegen BSI TR-03183-2 v2.1.0
14 Regel(n) ausgefuehrt.

OK - keine Befunde.

BESTANDEN  (0 Fehler, 0 Warnung(en))
```

```
$ sbom-guard check tests/fixtures/broken.cdx.json
...
NICHT BESTANDEN  (69 Fehler, 0 Warnung(en))
```

## Entwicklung

```bash
uv sync
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

Getestet gegen Python 3.11 / 3.12 / 3.13.

## Releasing

Veröffentlicht wird per GitHub Actions
([`release.yml`](.github/workflows/release.yml)), sobald ein Tag `v*` gepusht
wird. Der Workflow führt die CI-Prüfungen aus, baut mit `uv build`, prüft, dass
der Tag gleich `project.version` ist, veröffentlicht per Trusted Publishing auf
PyPI (kein API-Token im Repo) und legt ein GitHub-Release mit den Artefakten an.

1. Version in `pyproject.toml` und `src/sbom_guard/__init__.py` erhöhen,
   `CHANGELOG.md` ergänzen, mergen.
2. Tag setzen und pushen: `git tag v0.2.0 && git push origin v0.2.0`.

Den Trusted Publisher richtet der Maintainer einmalig selbst auf pypi.org ein
(Publishing, „pending publisher" hinzufügen): Projekt `sbom-guard`, Owner
`wac0ku`, Repository `sbom-guard`, Workflow `release.yml`, Environment `pypi`.
Das GitHub-Environment `pypi` muss in den Repo-Einstellungen existieren.

## Roadmap (grob)

- v0.2.0: `check` (CycloneDX) mit allen 12 Required-Feldern der TR, **aktuell**
- als Nächstes: `enrich`, `gen`, `archive`, SARIF-Ausgabe, SPDX-Eingabe, weitere Regeln
- später: CVE/VEX/CSAF

## Lizenz

MIT, siehe [LICENSE](LICENSE).

## Referenzen

- BSI TR-03183-2 v2.1.0 (bsi.bund.de)
- [BSI-Bund/tr-03183-cyclonedx-property-taxonomy](https://github.com/BSI-Bund/tr-03183-cyclonedx-property-taxonomy)
- Änderungsprotokoll: [CHANGELOG.md](CHANGELOG.md)

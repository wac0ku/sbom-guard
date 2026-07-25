# sbom-guard

**Validiert, reichert an und archiviert SBOMs gegen die Feldanforderungen aus
BSI TR-03183-2 v2.1.0.**

SBOM-*Erzeugung* ist gelöst und kostenlos (Syft, Trivy, cdxgen, cyclonedx-py).
Was fehlt, ist die *Konformität* der erzeugten SBOMs zu den Feldanforderungen
aus **BSI TR-03183-2**. `sbom-guard` erzeugt keine neuen SBOMs, sondern
**validiert, reichert an und archiviert** bestehende.

> [!IMPORTANT]
> **Haftungshinweis.** `sbom-guard` prüft SBOMs gegen die *Feldanforderungen*
> aus BSI TR-03183-2 v2.1.0. Es trifft **keine** Aussage über Rechts- oder
> CRA-Konformität und ersetzt keine Rechtsberatung.

## Status

v0.1 (Alpha). Aktuell implementiert: `sbom-guard check` für **CycloneDX**-JSON.
Die Regeln sind gegen die Primärquelle (BSI TR-03183-2 v2.1.0, PDF von
bsi.bund.de) verifiziert — die vollständige Feld-Abdeckung steht in
[`docs/tr-03183-2-mapping.md`](docs/tr-03183-2-mapping.md).

| Regel-ID          | Anforderung                                            | TR-Abschnitt |
|-------------------|--------------------------------------------------------|--------------|
| `TR-SPEC-VERSION` | Formatversion aktuell (CycloneDX ≥ 1.6 / SPDX ≥ 3.0.1) | §4           |
| `TR-HASH-512`     | SHA-512-Hash des auslieferbaren Artefakts vorhanden    | §5.2.2       |
| `TR-LIC-SPDX`     | Lizenz als SPDX-Identifier statt Freitext              | §5.2.2 / §6.1 |
| `TR-FILENAME`     | Dateiname je Komponente vorhanden                      | §5.2.2       |

**Ehrliche Abdeckung:** 3 der 12 Required-Datenfelder (Filename, Distribution
licences, SHA-512-Hash) plus die geforderte Formatversion (§4). Die übrigen
Required-Felder (Creator, Timestamp, Component creator/name/version,
Dependencies, executable/archive/structured property) sind als `todo` im
Mapping dokumentiert.

Die Befehle `enrich`, `gen` und `archive` sind Teil des Scopes, aber noch
nicht implementiert.

## Installation

```bash
# aus dem Repo (Entwicklung)
uv sync
uv run sbom-guard --help
```

## Verwendung

```bash
sbom-guard check <sbom.json>                 # Text-Report, Exit-Code für CI
sbom-guard check <sbom.json> --format json   # maschinenlesbar
sbom-guard check <sbom.json> --spec-version 2.1.0
```

`check` gibt für jeden Befund den **Feldpfad**, die **Regel-Referenz**
(TR-03183-2-Abschnitt) und eine **Severity** aus. Der Exit-Code ist `1`, sobald
ein Fehler-Befund vorliegt (für den Einsatz in CI), `0` wenn bestanden und `2`
bei Eingabe-/Formatfehlern.

### Beispiel

```
$ sbom-guard check tests/fixtures/broken.cdx.json
NICHT BESTANDEN  (19 Fehler, 0 Warnung(en))
```

## Entwicklung

```bash
uv sync
uv run ruff check .
uv run pytest
```

Getestet gegen Python 3.11 / 3.12 / 3.13.

## Roadmap (grob)

- v0.1: `check` (CycloneDX), Regel-Registry, Text-/JSON-Report — **aktuell**
- v0.2: `enrich`, `gen`, `archive`, SARIF-Ausgabe, SPDX-Eingabe, weitere Regeln
- v0.3: CVE/VEX/CSAF

## Lizenz

MIT — siehe [LICENSE](LICENSE).

## Referenzen

- BSI TR-03183-2 v2.1.0 (bsi.bund.de)
- [BSI-Bund/tr-03183-cyclonedx-property-taxonomy](https://github.com/BSI-Bund/tr-03183-cyclonedx-property-taxonomy)

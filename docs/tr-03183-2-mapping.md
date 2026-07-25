# TR-03183-2 v2.1.0 — Feld-Mapping & Abdeckung

> **Single Source of Truth** für die Regel-Abdeckung von `sbom-guard`.
> Basiert auf der Primärquelle: BSI TR-03183-2 *Cyber Resilience Requirements
> for Manufacturers and Products — Part 2: Software Bill of Materials (SBOM)*,
> **Version 2.1.0** (2025-08-20), heruntergeladen von bsi.bund.de.
>
> Jede `section`-Referenz in `src/sbom_guard/rules/` MUSS auf einen Abschnitt
> aus diesem Dokument zeigen. Neue/geänderte Regeln zuerst hier eintragen.

## Requirements-Sprache (§2)

RFC-2119-Schlüsselwörter sind **nur normativ, wenn sie in GROSSBUCHSTABEN**
stehen. Ein kleingeschriebenes „should"/„must" ist keine Anforderung. Alle
unten als *Required* geführten Felder werden im Normtext durch ein
GROSSGESCHRIEBENES **MUST** eingeführt („Each SBOM MUST contain …", „the
following information MUST be provided").

## Formatanforderung (§4 — SBOM formats)

Ein neu erzeugtes/aktualisiertes SBOM **MUST** in JSON oder XML vorliegen und
einer der folgenden Spezifikationen entsprechen:

- **CycloneDX, Version 1.6 oder höher**
- **SPDX, Version 3.0.1 oder höher**

| Anforderung | Kategorie | Regel-ID | Status |
|-------------|-----------|----------|--------|
| Formatversion CycloneDX ≥ 1.6 / SPDX ≥ 3.0.1 (§4) | Required (MUST) | `TR-SPEC-VERSION` | ✅ done |

## Required — SBOM selbst (§5.2.1, Table 2)

| Feld | Beschreibung | Regel-ID | Status |
|------|--------------|----------|--------|
| Creator of the SBOM | E-Mail (oder URL) der erstellenden Stelle | — | ⬜ todo |
| Timestamp | Zeitpunkt der SBOM-Erstellung | — | ⬜ todo |

## Required — je Komponente (§5.2.2, Table 3)

Gilt für **jede** Komponente inkl. der primären (`metadata.component`) und aller
Dependencies (`components[]`).

| Feld | CycloneDX-1.6-Ort (§8.2, Table 9) | Regel-ID | Status |
|------|-----------------------------------|----------|--------|
| Component creator | `.manufacturer` (url XOR contact.email) | — | ⬜ todo |
| Component name | `.name` (+ optional `.group`) | — | ⬜ todo |
| Component version | `.version` | — | ⬜ todo |
| **Filename of the component** | `.properties[name="bsi:component:filename"]` | `TR-FILENAME` | ✅ done |
| Dependencies on other components | `dependencies[]` + Vollständigkeit | — | ⬜ todo |
| **Distribution licences** | `.licenses[].expression` (`acknowledgement:"concluded"`) bzw. `.license.id` | `TR-LIC-SPDX` | ✅ done¹ |
| **Hash value of the deployable component (SHA-512)** | `.externalReferences[type="distribution"].hashes[alg="SHA-512"]` | `TR-HASH-512` | ✅ done |
| Executable property | `.properties[name="bsi:component:executable"]` | — | ⬜ todo |
| Archive property | `.properties[name="bsi:component:archive"]` | — | ⬜ todo |
| Structured property | `.properties[name="bsi:component:structured"]` | — | ⬜ todo |

¹ `TR-LIC-SPDX` prüft Vorhandensein **und** SPDX-Identifier-Form (§6.1). Die
feinere Unterscheidung „distribution/concluded" (`acknowledgement`) ist noch
nicht geprüft — Verfeinerung offen.

## Lizenz-Identifikation (§6.1)

Lizenzen **MUST** per SPDX-Identifier oder SPDX-Ausdruck benannt werden;
Lizenztext **MUST NOT** als Ersatz dienen. Fallback in Reihenfolge:
SPDX-Liste → ScanCode LicenseDB (`LicenseRef-scancode-…`) →
`LicenseRef-<entity>-…`. Referenziert von `TR-LIC-SPDX`.

## Additional — je SBOM / je Komponente (§5.2.3 / §5.2.4)

*„MUST additionally … if it exists"* — bedingt, nicht bedingungslos gefordert.
Aktuell nicht geprüft (later): SBOM-URI; Source code URI; URI of the deployable
form; Other unique identifiers (CPE/purl); Original licences.

## Optional — je Komponente (§5.2.5)

*MAY* — keine Anforderung: Effective licence; Hash des Quellcodes; security.txt-URL.

## Ehrliche Abdeckungsquote

**Required-Datenfelder gesamt: 12** — 2 für das SBOM selbst (§5.2.1) + 10 je
Komponente (§5.2.2).

**Abgedeckt: 3 von 12 (25 %)** — Filename, Distribution licences, Hash (SHA-512).

Zusätzlich abgedeckt: die Formatversions-Anforderung aus §4
(`TR-SPEC-VERSION`), die kein „Datenfeld", aber ein normatives **MUST** ist.

> Zulässige Formulierung: *„Prüft gegen 3 der 12 Required-Datenfelder aus BSI
> TR-03183-2 v2.1.0 sowie die geforderte Formatversion."* Keine Aussage über
> CRA- oder Rechtskonformität.

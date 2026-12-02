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

| Feld | CycloneDX-1.6-Ort (§8.2, Table 8) | Regel-ID | Status |
|------|-----------------------------------|----------|--------|
| Creator of the SBOM | `metadata.manufacturer` (`contact[].email` bzw. ersatzweise `url`) | `TR-SBOM-CREATOR` | ✅ done² |
| Timestamp | `metadata.timestamp` | `TR-SBOM-TIMESTAMP` | ✅ done³ |

## Required — je Komponente (§5.2.2, Table 3)

Gilt für **jede** Komponente inkl. der primären (`metadata.component`) und aller
Dependencies (`components[]`).

| Feld | CycloneDX-1.6-Ort (§8.2, Table 9) | Regel-ID | Status |
|------|-----------------------------------|----------|--------|
| Component creator | `.manufacturer` (`contact[].email` bzw. ersatzweise `url`) | `TR-COMP-CREATOR` | ✅ done² |
| Component name | `.name` (+ optional `.group`) | `TR-COMP-NAME` | ✅ done⁴ |
| Component version | `.version` | `TR-COMP-VERSION` | ✅ done⁴ |
| **Filename of the component** | `.properties[name="bsi:component:filename"]` | `TR-FILENAME` | ✅ done |
| Dependencies on other components | `dependencies[]` (Graph) + `compositions[]` (Vollständigkeit) | `TR-DEPENDENCIES`, `TR-DEP-COMPLETENESS` | ✅ done⁵ |
| **Distribution licences** | `.licenses[].expression` (`acknowledgement:"concluded"`) bzw. `.license.id` | `TR-LIC-SPDX` | ✅ done¹ |
| **Hash value of the deployable component (SHA-512)** | `.externalReferences[type="distribution"].hashes[alg="SHA-512"]` | `TR-HASH-512` | ✅ done |
| Executable property | `.properties[name="bsi:component:executable"]` | `TR-PROP-EXECUTABLE` | ✅ done⁶ |
| Archive property | `.properties[name="bsi:component:archive"]` | `TR-PROP-ARCHIVE` | ✅ done⁶ |
| Structured property | `.properties[name="bsi:component:structured"]` | `TR-PROP-STRUCTURED` | ✅ done⁶ |

¹ `TR-LIC-SPDX` prüft Vorhandensein **und** SPDX-Identifier-Form (§6.1). Die
feinere Unterscheidung „distribution/concluded" (`acknowledgement`) ist noch
nicht geprüft — Verfeinerung offen.

² Genügt: mindestens eine wohlgeformte E-Mail-Adresse (`contact[].email`),
ersatzweise mindestens eine absolute URL (`url`). Sind beide angegeben, ist das
zulässig; das „XOR" der Mapping-Tabelle folgt aus „falls keine E-Mail verfügbar,
dann URL", nicht aus einem Verbot. `manufacturer` darf als Objekt (CycloneDX-
Schema) oder als Array (Schreibweise der TR-Tabelle) vorliegen. **Nicht**
akzeptiert werden `supplier`, `author(s)` und das veraltete `metadata.manufacture`:
die TR bildet „Creator" nur auf `manufacturer` ab und trennt Creator von Vendor/
Supplier (§3.2.9). Ob die Adresse tatsächlich dem Ersteller gehört, ist nicht
prüfbar.

³ Fehlender oder nicht als RFC-3339-`date-time` mit Zeitzone lesbarer Wert =
Fehler. Ein Offset ungleich UTC = **Warnung**, weil die TR UTC nur empfiehlt
(„It is recommended …", kein GROSSGESCHRIEBENES SHOULD).

⁴ Geprüft wird nur Vorhandensein und Nicht-Leerheit. Nicht prüfbar aus dem SBOM:
ob ein Name der Ersteller-Name oder der Ersatz-Dateiname ist, ob eine Version
der Ersatzwert „Änderungsdatum der Datei" (RFC 3339) ist, und ob SemVer/CalVer
verwendet wird (kleingeschriebenes „SHOULD" in Table 3, nicht normativ).

⁵ Zwei Regeln. `TR-DEPENDENCIES`: jede Komponente braucht `bom-ref` und einen
`dependencies[]`-Eintrag (leeres `dependsOn` für Blätter, so verlangt es die
Notiz der TR-Tabelle) = Fehler; ein `dependsOn`-Verweis auf ein unbekanntes
`bom-ref` = Warnung. `TR-DEP-COMPLETENESS`: „completeness … MUST be clearly
indicated" — jede Komponente muss von einer `compositions[]`-Angabe erfasst sein
(über `dependencies`/`assemblies`, oder `ref`, siehe unten). Keine Angabe oder
`aggregate: not_specified` = Fehler; `unknown` oder andere, in der TR nicht
genannte Werte = Warnung; eine BOM-weite Composition ohne Zielangabe = Warnung.
Ob die Aufzählung *tatsächlich* vollständig ist, wird nicht geprüft.

⁶ Zulässige Werte exakt wie in Table 3 und der Taxonomie v0.1.2:
`executable`|`non-executable`, `archive`|`no archive` (mit Leerzeichen),
`structured`|`unstructured`. Fehlt die Property, hat sie einen anderen Wert
(auch abweichende Groß-/Kleinschreibung) oder kommt sie mehr als einmal vor
(Taxonomie: „MUST occur exactly once per component") = Fehler. Ob der Wert zur
Datei passt, ist nicht prüfbar.

### Wo die TR offen lässt oder sich selbst widerspricht

| Stelle | Befund | Entscheidung |
|--------|--------|--------------|
| §8.2, Table 9, „Dependencies": `compositions[].ref` | Das CycloneDX-1.6-Schema kennt in `compositions[]` kein `ref` (nur `bom-ref` als eigene Kennung, `assemblies`, `dependencies`). | `ref` wird akzeptiert, wenn vorhanden; die schema-konforme Form ist die Nennung in `compositions[].dependencies`. Nichts wird *verlangt*, was das Schema nicht kennt. |
| §5.2.2, „completeness … clearly indicated" | Offen, ob `unknown` das erfüllt und ob eine BOM-weite Composition je Komponente genügt. | Warnung, kein Fehler. |
| §8.2, Table 8/9: `manufacturer` als Array | Im CycloneDX-1.6-Schema ist `manufacturer` ein Objekt. | Beide Formen angenommen. |
| §8.2: „XOR" bei E-Mail/URL | Der Normtext (§5.2.1/5.2.2) verlangt nur „E-Mail, falls keine, dann URL". | Beides zusammen ist kein Verstoß. |
| §5.2.5 / Property `bsi:component:effectiveLicence` | Nicht Teil der Pflichtfelder. | Nicht geprüft. |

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

**Abgedeckt: 12 von 12** — Creator, Timestamp, Component creator, name,
version, Filename, Dependencies, Distribution licences, Hash (SHA-512),
executable, archive, structured. „Abgedeckt" bedeutet: Vorhandensein und
Wohlgeformtheit am TR-Feldpfad werden geprüft (siehe Fußnoten), nicht die
inhaltliche Richtigkeit.

Zusätzlich abgedeckt: die Formatversions-Anforderung aus §4
(`TR-SPEC-VERSION`), die kein „Datenfeld", aber ein normatives **MUST** ist.

**Bekannte Lücken:**

- Verschachtelte `components[].components` (CycloneDX) werden nicht als eigene
  Komponenten geprüft; ihre `bom-ref`s gelten nur als auflösbar.
- `TR-LIC-SPDX` unterscheidet nicht nach `acknowledgement: "concluded"`.
- Rein logische Komponenten (§3.2.2) sind von Filename/Hash nicht ausgenommen.
- Nur CycloneDX-JSON; SPDX 3.0.1 wird nicht gelesen. Die Formatgültigkeit
  gegen das JSON-Schema (§4 „valid SBOM") wird nicht geprüft.
- §5.1 (Detailtiefe/rekursive Auflösung) und §5.2.3–§5.2.5 sind nicht geprüft.

> Zulässige Formulierung: *„Prüft gegen alle 12 Required-Datenfelder aus BSI
> TR-03183-2 v2.1.0 (Vorhandensein und Form) sowie die geforderte
> Formatversion."* Keine Aussage über CRA- oder Rechtskonformität.

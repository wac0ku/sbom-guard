"""Parser fuer CycloneDX-JSON (v1.x) auf das interne Modell.

Getestet gegen die von ``cyclonedx-py`` und ``syft`` erzeugte Struktur.
Der Parser ist bewusst tolerant: er akzeptiert auch aeltere specVersions,
damit die Regeln (z. B. "specVersion < 1.6") ueberhaupt greifen koennen.
"""

from __future__ import annotations

from sbom_guard.model import Bom, Component, Hash, License


def _parse_hashes(raw_hashes: list[dict] | None) -> list[Hash]:
    hashes: list[Hash] = []
    for h in raw_hashes or []:
        alg = h.get("alg")
        value = h.get("content") or h.get("value")
        if alg and value:
            hashes.append(Hash(alg=str(alg), value=str(value)))
    return hashes


def _parse_licenses(raw_licenses: list[dict] | None) -> list[License]:
    """CycloneDX-Lizenzen koennen als ``license`` (id/name/text) oder als
    ``expression`` vorliegen. SPDX-Ausdruecke gelten als SPDX-Identifier."""
    licenses: list[License] = []
    for entry in raw_licenses or []:
        if "expression" in entry:
            licenses.append(License(spdx_id=str(entry["expression"])))
            continue
        lic = entry.get("license", {})
        spdx_id = lic.get("id")
        name = lic.get("name")
        text = lic.get("text")
        if isinstance(text, dict):
            text = text.get("content")
        licenses.append(
            License(
                spdx_id=str(spdx_id) if spdx_id else None,
                name=str(name) if name else None,
                text=str(text) if text else None,
            )
        )
    return licenses


def _parse_properties(raw_props: list[dict] | None) -> dict[str, str]:
    props: dict[str, str] = {}
    for p in raw_props or []:
        name = p.get("name")
        if name is not None:
            props[str(name)] = str(p.get("value", ""))
    return props


def _extract_filename(raw_component: dict, properties: dict[str, str]) -> str | None:
    """Ermittelt den Dateinamen des Artefakts.

    CycloneDX hat kein Standard-Feld ``filename`` auf Komponentenebene; die
    BSI-TR-03183-2-Property-Taxonomie transportiert ihn als Property
    ``bsi:component:filename`` (siehe §8.2, Table 9). Wir akzeptieren die
    kanonische Property, ein direktes ``filename``-Feld oder eine Property,
    deren Name ``filename`` ist bzw. auf ``:filename`` endet.
    """
    direct = raw_component.get("filename")
    if direct:
        return str(direct)
    for key, value in properties.items():
        if (key == "filename" or key.endswith(":filename")) and value:
            return value
    return None


def _extract_distribution_hashes(raw_component: dict) -> list[Hash]:
    """Hashes aus ``externalReferences[type="distribution"]``.

    TR-03183-2 verortet den Hash des *auslieferbaren* Artefakts hier
    (§8.2, Table 9), nicht in den komponenten-eigenen ``hashes``.
    """
    hashes: list[Hash] = []
    for ref in raw_component.get("externalReferences", []) or []:
        if ref.get("type") == "distribution":
            hashes.extend(_parse_hashes(ref.get("hashes")))
    return hashes


def _parse_component(raw: dict) -> Component:
    properties = _parse_properties(raw.get("properties"))
    return Component(
        bom_ref=raw.get("bom-ref"),
        type=raw.get("type"),
        name=raw.get("name", ""),
        version=raw.get("version"),
        purl=raw.get("purl"),
        filename=_extract_filename(raw, properties),
        hashes=_parse_hashes(raw.get("hashes")),
        distribution_hashes=_extract_distribution_hashes(raw),
        licenses=_parse_licenses(raw.get("licenses")),
        properties=properties,
    )


def parse_cyclonedx(data: dict) -> Bom:
    """Parst ein CycloneDX-JSON-Dokument in das interne Modell."""
    spec_version = str(data.get("specVersion", ""))

    metadata = data.get("metadata") or {}
    primary_raw = metadata.get("component")
    primary = _parse_component(primary_raw) if primary_raw else None

    components = [_parse_component(c) for c in data.get("components", [])]

    return Bom(
        spec="CycloneDX",
        spec_version=spec_version,
        primary_component=primary,
        components=components,
    )

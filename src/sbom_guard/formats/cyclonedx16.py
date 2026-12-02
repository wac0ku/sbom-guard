"""Parser fuer CycloneDX-JSON (v1.x) auf das interne Modell.

Getestet gegen die von ``cyclonedx-py`` und ``syft`` erzeugte Struktur.
Der Parser ist bewusst tolerant: er akzeptiert auch aeltere specVersions,
damit die Regeln (z. B. "specVersion < 1.6") ueberhaupt greifen koennen.
"""

from __future__ import annotations

from sbom_guard.model import Bom, Component, Composition, Hash, License, Manufacturer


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


def _property_values(raw_props: list[dict] | None) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    for p in raw_props or []:
        name = p.get("name")
        if name is not None:
            values.setdefault(str(name), []).append(str(p.get("value", "")))
    return values


def _as_list(raw: object) -> list:
    """Normalisiert "einzelnes Objekt oder Liste" zu einer Liste.

    TR-03183-2 §8.2 zeigt ``manufacturer`` als Array, das CycloneDX-1.6-Schema
    als Objekt; beide Schreibweisen werden angenommen.
    """
    if raw is None:
        return []
    return raw if isinstance(raw, list) else [raw]


def _parse_manufacturer(raw: object) -> Manufacturer | None:
    """``manufacturer`` -> E-Mail-Adressen (``contact[].email``) und URLs (``url``)."""
    entities = [e for e in _as_list(raw) if isinstance(e, dict)]
    if not entities:
        return None
    emails: list[str] = []
    urls: list[str] = []
    for entity in entities:
        for contact in _as_list(entity.get("contact")):
            if isinstance(contact, dict) and contact.get("email") is not None:
                emails.append(str(contact["email"]))
        urls.extend(str(u) for u in _as_list(entity.get("url")) if u is not None)
    return Manufacturer(emails=emails, urls=urls)


def _collect_refs(raw_components: list[dict] | None, into: set[str]) -> None:
    """Sammelt bom-refs rekursiv, auch aus verschachtelten ``components``."""
    for raw in raw_components or []:
        ref = raw.get("bom-ref")
        if ref:
            into.add(str(ref))
        _collect_refs(raw.get("components"), into)


def _str_list(raw: object) -> list[str]:
    return [str(x) for x in _as_list(raw) if x is not None]


def _parse_compositions(raw: list[dict] | None) -> list[Composition]:
    return [
        Composition(
            aggregate=str(c["aggregate"]) if c.get("aggregate") is not None else None,
            ref=str(c["ref"]) if c.get("ref") is not None else None,
            assemblies=_str_list(c.get("assemblies")),
            dependencies=_str_list(c.get("dependencies")),
        )
        for c in raw or []
        if isinstance(c, dict)
    ]


def _parse_dependencies(raw: list[dict] | None) -> dict[str, list[str]] | None:
    if raw is None:
        return None
    graph: dict[str, list[str]] = {}
    for entry in raw:
        if isinstance(entry, dict) and entry.get("ref"):
            graph.setdefault(str(entry["ref"]), []).extend(_str_list(entry.get("dependsOn")))
    return graph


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
        property_values=_property_values(raw.get("properties")),
        manufacturer=_parse_manufacturer(raw.get("manufacturer")),
    )


def parse_cyclonedx(data: dict) -> Bom:
    """Parst ein CycloneDX-JSON-Dokument in das interne Modell."""
    spec_version = str(data.get("specVersion", ""))

    metadata = data.get("metadata") or {}
    primary_raw = metadata.get("component")
    primary = _parse_component(primary_raw) if primary_raw else None

    components = [_parse_component(c) for c in data.get("components", [])]

    all_refs: set[str] = set()
    _collect_refs([primary_raw] if primary_raw else [], all_refs)
    _collect_refs(data.get("components"), all_refs)

    return Bom(
        spec="CycloneDX",
        spec_version=spec_version,
        timestamp=str(metadata["timestamp"]) if metadata.get("timestamp") is not None else None,
        manufacturer=_parse_manufacturer(metadata.get("manufacturer")),
        primary_component=primary,
        components=components,
        dependencies=_parse_dependencies(data.get("dependencies")),
        compositions=_parse_compositions(data.get("compositions")),
        all_refs=all_refs,
    )

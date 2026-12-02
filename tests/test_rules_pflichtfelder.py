"""Tests der Pflichtfeld-Regeln aus BSI TR-03183-2 v2.1.0 §5.2.1 / §5.2.2.

Je Regel: ein Fall "besteht" und mindestens ein Fall "verletzt" mit geprueftem
Feldpfad, Regel-ID und Severity.
"""

from __future__ import annotations

from sbom_guard.checker import run_checks
from sbom_guard.formats.cyclonedx16 import parse_cyclonedx
from sbom_guard.model import Bom, Component, Composition, Manufacturer
from sbom_guard.rules.base import Finding, Severity

SPEC = "2.1.0"


def _findings(bom: Bom, rule_id: str) -> list[Finding]:
    return [f for f in run_checks(bom, SPEC).findings if f.rule_id == rule_id]


def _bom(**kwargs) -> Bom:
    return Bom(spec="CycloneDX", spec_version="1.6", **kwargs)


def _comp(**kwargs) -> Component:
    base = {"name": "lib", "version": "1", "bom_ref": "lib@1"}
    base.update(kwargs)
    return Component(**base)


def _flag(name: str, *values: str) -> dict[str, list[str]]:
    return {f"bsi:component:{name}": list(values)}


# --- TR-SBOM-CREATOR (§5.2.1) -------------------------------------------


def test_sbom_creator_accepts_email():
    bom = _bom(manufacturer=Manufacturer(emails=["sbom@example.org"]))
    assert _findings(bom, "TR-SBOM-CREATOR") == []


def test_sbom_creator_accepts_url_when_no_email():
    bom = _bom(manufacturer=Manufacturer(urls=["https://example.org/projekt"]))
    assert _findings(bom, "TR-SBOM-CREATOR") == []


def test_sbom_creator_missing():
    (f,) = _findings(_bom(), "TR-SBOM-CREATOR")
    assert f.path == "metadata.manufacturer"
    assert f.severity is Severity.ERROR
    assert "§5.2.1" in f.section


def test_sbom_creator_rejects_malformed_values():
    bom = _bom(manufacturer=Manufacturer(emails=["kein-at-zeichen"], urls=["example.org"]))
    (f,) = _findings(bom, "TR-SBOM-CREATOR")
    assert f.path == "metadata.manufacturer"
    assert f.severity is Severity.ERROR


def test_sbom_creator_from_cyclonedx_accepts_object_and_array_form():
    obj = {"specVersion": "1.6", "metadata": {"manufacturer": {"contact": [{"email": "a@b.de"}]}}}
    arr = {"specVersion": "1.6", "metadata": {"manufacturer": [{"url": ["https://b.de"]}]}}
    assert _findings(parse_cyclonedx(obj), "TR-SBOM-CREATOR") == []
    assert _findings(parse_cyclonedx(arr), "TR-SBOM-CREATOR") == []


def test_sbom_creator_ignores_authors_and_supplier():
    # Die TR bildet das Feld nur auf metadata.manufacturer ab (§8.2, Table 8).
    data = {
        "specVersion": "1.6",
        "metadata": {
            "authors": [{"email": "a@b.de"}],
            "supplier": {"url": ["https://b.de"]},
        },
    }
    assert len(_findings(parse_cyclonedx(data), "TR-SBOM-CREATOR")) == 1


# --- TR-SBOM-TIMESTAMP (§5.2.1) -----------------------------------------


def test_timestamp_accepts_utc():
    assert _findings(_bom(timestamp="2026-07-25T10:00:00Z"), "TR-SBOM-TIMESTAMP") == []


def test_timestamp_missing():
    (f,) = _findings(_bom(), "TR-SBOM-TIMESTAMP")
    assert f.path == "metadata.timestamp"
    assert f.severity is Severity.ERROR


def test_timestamp_rejects_non_rfc3339():
    for raw in ("gestern", "2026-07-25", "2026-07-25T10:00:00"):
        (f,) = _findings(_bom(timestamp=raw), "TR-SBOM-TIMESTAMP")
        assert f.severity is Severity.ERROR, raw
        assert f.path == "metadata.timestamp"


def test_timestamp_non_utc_is_only_a_warning():
    # "It is recommended to only use timestamps in UTC" -- keine MUST-Anforderung.
    (f,) = _findings(_bom(timestamp="2026-07-25T12:00:00+02:00"), "TR-SBOM-TIMESTAMP")
    assert f.severity is Severity.WARNING
    assert f.path == "metadata.timestamp"


# --- TR-COMP-CREATOR (§5.2.2) -------------------------------------------


def test_component_creator_accepts_email_and_url():
    bom = _bom(
        primary_component=_comp(manufacturer=Manufacturer(emails=["dev@example.org"])),
        components=[_comp(name="dep", manufacturer=Manufacturer(urls=["https://dep.example"]))],
    )
    assert _findings(bom, "TR-COMP-CREATOR") == []


def test_component_creator_missing_on_primary_and_dependency():
    bom = _bom(primary_component=_comp(name="app"), components=[_comp(name="dep")])
    findings = _findings(bom, "TR-COMP-CREATOR")
    assert [f.path for f in findings] == [
        "metadata.component.manufacturer",
        "components[0].manufacturer",
    ]
    assert all(f.severity is Severity.ERROR for f in findings)
    assert [f.component for f in findings] == ["app", "dep"]


def test_component_creator_empty_manufacturer_is_a_violation():
    bom = _bom(components=[_comp(manufacturer=Manufacturer())])
    (f,) = _findings(bom, "TR-COMP-CREATOR")
    assert f.path == "components[0].manufacturer"


# --- TR-COMP-NAME (§5.2.2) ----------------------------------------------


def test_component_name_present():
    assert _findings(_bom(components=[_comp()]), "TR-COMP-NAME") == []


def test_component_name_missing_or_blank():
    bom = _bom(
        primary_component=_comp(name=""),
        components=[_comp(name="  ", bom_ref="x@1")],
    )
    findings = _findings(bom, "TR-COMP-NAME")
    assert [f.path for f in findings] == ["metadata.component.name", "components[0].name"]
    assert all(f.severity is Severity.ERROR for f in findings)


def test_component_name_parser_maps_missing_name_to_empty():
    bom = parse_cyclonedx({"specVersion": "1.6", "components": [{"version": "1"}]})
    (f,) = _findings(bom, "TR-COMP-NAME")
    assert f.path == "components[0].name"


# --- TR-COMP-VERSION (§5.2.2) -------------------------------------------


def test_component_version_present():
    assert _findings(_bom(components=[_comp(version="2.1.0")]), "TR-COMP-VERSION") == []


def test_component_version_missing_or_blank():
    bom = _bom(primary_component=_comp(version=None), components=[_comp(version=" ")])
    findings = _findings(bom, "TR-COMP-VERSION")
    assert [f.path for f in findings] == ["metadata.component.version", "components[0].version"]
    assert all(f.severity is Severity.ERROR for f in findings)


# --- TR-DEPENDENCIES (§5.2.2) -------------------------------------------


def test_dependencies_accepts_graph_with_empty_leaf():
    bom = _bom(
        primary_component=_comp(name="app", bom_ref="app"),
        components=[_comp(name="dep", bom_ref="dep")],
        dependencies={"app": ["dep"], "dep": []},
        all_refs={"app", "dep"},
    )
    assert _findings(bom, "TR-DEPENDENCIES") == []


def test_dependencies_missing_graph_entry():
    bom = _bom(
        primary_component=_comp(name="app", bom_ref="app"),
        components=[_comp(name="dep", bom_ref="dep")],
        dependencies={"app": ["dep"]},
        all_refs={"app", "dep"},
    )
    (f,) = _findings(bom, "TR-DEPENDENCIES")
    assert f.path == "dependencies"
    assert f.severity is Severity.ERROR
    assert f.component == "dep"


def test_dependencies_document_without_dependencies_array():
    bom = _bom(components=[_comp()])
    (f,) = _findings(bom, "TR-DEPENDENCIES")
    assert f.path == "dependencies"
    assert f.severity is Severity.ERROR


def test_dependencies_component_without_bom_ref():
    bom = _bom(components=[_comp(bom_ref=None)], dependencies={})
    (f,) = _findings(bom, "TR-DEPENDENCIES")
    assert f.path == "components[0].bom-ref"
    assert f.severity is Severity.ERROR


def test_dependencies_dangling_reference_is_only_a_warning():
    bom = _bom(
        components=[_comp(bom_ref="a")],
        dependencies={"a": ["gibt-es-nicht"]},
        all_refs={"a"},
    )
    (f,) = _findings(bom, "TR-DEPENDENCIES")
    assert f.severity is Severity.WARNING
    assert f.path == 'dependencies[ref="a"].dependsOn[0]'


def test_dependencies_nested_component_ref_counts_as_resolvable():
    data = {
        "specVersion": "1.6",
        "components": [
            {
                "name": "a",
                "version": "1",
                "bom-ref": "a",
                "components": [{"name": "n", "version": "1", "bom-ref": "nested"}],
            }
        ],
        "dependencies": [{"ref": "a", "dependsOn": ["nested"]}],
    }
    assert _findings(parse_cyclonedx(data), "TR-DEPENDENCIES") == []


# --- TR-DEP-COMPLETENESS (§5.2.2) ---------------------------------------


def _dep_bom(*compositions: Composition) -> Bom:
    return _bom(
        components=[_comp(bom_ref="a")],
        dependencies={"a": []},
        all_refs={"a"},
        compositions=list(compositions),
    )


def test_completeness_accepts_complete_and_incomplete():
    for aggregate in ("complete", "incomplete"):
        bom = _dep_bom(Composition(aggregate=aggregate, dependencies=["a"]))
        assert _findings(bom, "TR-DEP-COMPLETENESS") == [], aggregate
    # auch ueber assemblies
    assert (
        _findings(
            _dep_bom(Composition(aggregate="complete", assemblies=["a"])), "TR-DEP-COMPLETENESS"
        )
        == []
    )


def test_completeness_missing_composition_is_error():
    (f,) = _findings(_dep_bom(), "TR-DEP-COMPLETENESS")
    assert f.severity is Severity.ERROR
    assert f.path == "compositions"
    assert f.component == "lib"


def test_completeness_composition_for_other_component_does_not_count():
    (f,) = _findings(
        _dep_bom(Composition(aggregate="complete", dependencies=["b"])), "TR-DEP-COMPLETENESS"
    )
    assert f.severity is Severity.ERROR


def test_completeness_not_specified_is_error():
    (f,) = _findings(
        _dep_bom(Composition(aggregate="not_specified", dependencies=["a"])),
        "TR-DEP-COMPLETENESS",
    )
    assert f.severity is Severity.ERROR


def test_completeness_unknown_is_warning():
    # TR laesst offen, ob "unknown" die Vollstaendigkeit "klar" angibt.
    (f,) = _findings(
        _dep_bom(Composition(aggregate="unknown", dependencies=["a"])), "TR-DEP-COMPLETENESS"
    )
    assert f.severity is Severity.WARNING
    assert f.path == "compositions"


def test_completeness_bom_wide_composition_is_only_a_warning():
    (f,) = _findings(_dep_bom(Composition(aggregate="complete")), "TR-DEP-COMPLETENESS")
    assert f.severity is Severity.WARNING


def test_completeness_accepts_ref_as_written_in_the_tr():
    # TR Table 9 schreibt "ref"; das CycloneDX-1.6-Schema kennt es nicht.
    data = {
        "specVersion": "1.6",
        "components": [{"name": "a", "version": "1", "bom-ref": "a"}],
        "compositions": [{"ref": "a", "aggregate": "complete"}],
    }
    assert _findings(parse_cyclonedx(data), "TR-DEP-COMPLETENESS") == []


# --- TR-PROP-EXECUTABLE / ARCHIVE / STRUCTURED (§5.2.2) ------------------

_FLAGS = [
    ("TR-PROP-EXECUTABLE", "executable", ["executable", "non-executable"]),
    ("TR-PROP-ARCHIVE", "archive", ["archive", "no archive"]),
    ("TR-PROP-STRUCTURED", "structured", ["structured", "unstructured"]),
]


def test_flag_rules_accept_every_allowed_value():
    for rule_id, name, allowed in _FLAGS:
        for value in allowed:
            bom = _bom(components=[_comp(property_values=_flag(name, value))])
            assert _findings(bom, rule_id) == [], (rule_id, value)


def test_flag_rules_missing_property():
    for rule_id, name, _ in _FLAGS:
        bom = _bom(primary_component=_comp(name="app"), components=[_comp()])
        findings = _findings(bom, rule_id)
        assert [f.path for f in findings] == [
            f'metadata.component.properties[name="bsi:component:{name}"]',
            f'components[0].properties[name="bsi:component:{name}"]',
        ], rule_id
        assert all(f.severity is Severity.ERROR for f in findings)


def test_flag_rules_reject_invalid_values():
    # exakte Schreibweise: "no archive" mit Leerzeichen, keine Grossschreibung.
    bad = {
        "TR-PROP-EXECUTABLE": ("executable", ["Executable", "true", ""]),
        "TR-PROP-ARCHIVE": ("archive", ["no-archive", "non-archive", "true"]),
        "TR-PROP-STRUCTURED": ("structured", ["Structured", "unstructure", "false"]),
    }
    for rule_id, (name, values) in bad.items():
        for value in values:
            bom = _bom(components=[_comp(property_values=_flag(name, value))])
            (f,) = _findings(bom, rule_id)
            assert f.severity is Severity.ERROR, (rule_id, value)
            assert f.path == f'components[0].properties[name="bsi:component:{name}"]'


def test_flag_rules_reject_duplicate_property():
    # Taxonomie: "MUST occur exactly once per component".
    for rule_id, name, allowed in _FLAGS:
        bom = _bom(components=[_comp(property_values=_flag(name, allowed[0], allowed[0]))])
        (f,) = _findings(bom, rule_id)
        assert f.severity is Severity.ERROR
        assert "genau ein" in f.message


def test_flag_properties_parsed_from_cyclonedx_keep_duplicates():
    data = {
        "specVersion": "1.6",
        "components": [
            {
                "name": "a",
                "version": "1",
                "properties": [
                    {"name": "bsi:component:archive", "value": "archive"},
                    {"name": "bsi:component:archive", "value": "no archive"},
                ],
            }
        ],
    }
    comp = parse_cyclonedx(data).components[0]
    assert comp.property_values["bsi:component:archive"] == ["archive", "no archive"]
    assert len(_findings(parse_cyclonedx(data), "TR-PROP-ARCHIVE")) == 1


# --- Rueckwaertsverknuepfung zu den Fixtures ----------------------------


def test_fixtures_cover_every_new_rule(conformant_path, broken_path):
    from sbom_guard.formats import parse_file

    new_rules = {
        "TR-SBOM-CREATOR",
        "TR-SBOM-TIMESTAMP",
        "TR-COMP-CREATOR",
        "TR-COMP-NAME",
        "TR-COMP-VERSION",
        "TR-DEPENDENCIES",
        "TR-DEP-COMPLETENESS",
        "TR-PROP-EXECUTABLE",
        "TR-PROP-ARCHIVE",
        "TR-PROP-STRUCTURED",
    }
    ok = run_checks(parse_file(conformant_path), SPEC)
    assert not [f for f in ok.findings if f.rule_id in new_rules]
    broken = run_checks(parse_file(broken_path), SPEC)
    assert new_rules <= {f.rule_id for f in broken.findings}

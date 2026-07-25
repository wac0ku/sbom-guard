from __future__ import annotations

from sbom_guard.formats import parse, parse_file
from sbom_guard.formats.cyclonedx16 import parse_cyclonedx


def test_parse_conformant_structure(conformant_path):
    bom = parse_file(conformant_path)
    assert bom.spec == "CycloneDX"
    assert bom.spec_version == "1.6"
    assert bom.primary_component is not None
    assert bom.primary_component.name == "my-python-service"
    assert len(bom.components) == 5


def test_primary_component_fields(conformant_path):
    bom = parse_file(conformant_path)
    primary = bom.primary_component
    assert primary.filename == "my-python-service-1.4.0.tar.gz"
    assert primary.hash_by_alg("SHA-512") is not None
    assert primary.licenses[0].is_spdx_id


def test_hash_lookup_is_normalized():
    data = {
        "specVersion": "1.6",
        "components": [
            {
                "name": "x",
                "version": "1",
                "hashes": [{"alg": "SHA-512", "content": "a" * 128}],
            }
        ],
    }
    bom = parse_cyclonedx(data)
    comp = bom.components[0]
    # Lookup toleriert Schreibweisen "sha512" / "SHA-512".
    assert comp.hash_by_alg("sha512") is not None
    assert comp.hash_by_alg("SHA256") is None


def test_license_expression_counts_as_spdx():
    data = {
        "specVersion": "1.6",
        "components": [
            {"name": "x", "version": "1", "licenses": [{"expression": "MIT OR Apache-2.0"}]}
        ],
    }
    bom = parse_cyclonedx(data)
    assert bom.components[0].licenses[0].is_spdx_id


def test_filename_from_property_variants():
    data = {
        "specVersion": "1.6",
        "metadata": {
            "component": {
                "name": "app",
                "version": "1",
                "properties": [{"name": "some:filename", "value": "app.whl"}],
            }
        },
    }
    bom = parse(data)
    assert bom.primary_component.filename == "app.whl"

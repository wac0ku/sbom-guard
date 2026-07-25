from __future__ import annotations

from sbom_guard.checker import run_checks
from sbom_guard.formats import parse_file
from sbom_guard.model import Bom, Component, Hash, License
from sbom_guard.rules import Severity, get_rules

SPEC = "2.1.0"


def _rule_ids(findings):
    return {f.rule_id for f in findings}


def test_rules_registered_for_spec():
    ids = {r.id for r in get_rules(SPEC)}
    assert ids == {"TR-SPEC-VERSION", "TR-HASH-512", "TR-LIC-SPDX", "TR-FILENAME"}


def test_conformant_has_no_findings(conformant_path):
    bom = parse_file(conformant_path)
    result = run_checks(bom, SPEC)
    assert result.findings == []
    assert result.passed


def test_broken_triggers_all_rules(broken_path):
    bom = parse_file(broken_path)
    result = run_checks(bom, SPEC)
    assert _rule_ids(result.findings) == {
        "TR-SPEC-VERSION",
        "TR-HASH-512",
        "TR-LIC-SPDX",
        "TR-FILENAME",
    }
    assert not result.passed
    assert all(f.severity is Severity.ERROR for f in result.findings)


def test_hash_rule_reports_missing_sha512():
    bom = Bom(
        spec="CycloneDX",
        spec_version="1.6",
        components=[Component(name="lib", version="1", hashes=[Hash(alg="SHA-256", value="x")])],
    )
    result = run_checks(bom, SPEC)
    hash_findings = [f for f in result.findings if f.rule_id == "TR-HASH-512"]
    assert len(hash_findings) == 1
    assert hash_findings[0].path == "components[0].hashes"


def test_license_rule_flags_freetext_name():
    bom = Bom(
        spec="CycloneDX",
        spec_version="1.6",
        components=[
            Component(name="lib", version="1", licenses=[License(name="Apache License 2.0")])
        ],
    )
    findings = [f for f in run_checks(bom, SPEC).findings if f.rule_id == "TR-LIC-SPDX"]
    assert len(findings) == 1


def test_license_rule_reports_missing_license():
    bom = Bom(spec="CycloneDX", spec_version="1.6", components=[Component(name="lib", version="1")])
    findings = [f for f in run_checks(bom, SPEC).findings if f.rule_id == "TR-LIC-SPDX"]
    assert len(findings) == 1


def test_filename_rule_only_targets_primary():
    # Dependency ohne Filename darf die Filename-Regel nicht ausloesen.
    bom = Bom(
        spec="CycloneDX",
        spec_version="1.6",
        primary_component=Component(name="app", version="1", filename="app.tar.gz"),
        components=[Component(name="dep", version="1")],
    )
    findings = [f for f in run_checks(bom, SPEC).findings if f.rule_id == "TR-FILENAME"]
    assert findings == []


def _spec_findings(bom):
    return [f for f in run_checks(bom, SPEC).findings if f.rule_id == "TR-SPEC-VERSION"]


def test_spec_version_rule_flags_old_cyclonedx():
    bom = Bom(spec="CycloneDX", spec_version="1.4")
    findings = _spec_findings(bom)
    assert len(findings) == 1
    assert findings[0].path == "specVersion"
    assert "1.6" in findings[0].message


def test_spec_version_rule_accepts_current_cyclonedx():
    assert _spec_findings(Bom(spec="CycloneDX", spec_version="1.6")) == []
    # Neuere Versionen bleiben konform.
    assert _spec_findings(Bom(spec="CycloneDX", spec_version="1.6.1")) == []


def test_spec_version_rule_flags_missing_version():
    findings = _spec_findings(Bom(spec="CycloneDX", spec_version=""))
    assert len(findings) == 1
    assert "keine erkennbare" in findings[0].message


def test_spec_version_rule_handles_spdx():
    # SPDX-Praefix wird erkannt; 2.3 < 3.0.1 -> Befund.
    findings = _spec_findings(Bom(spec="SPDX", spec_version="SPDX-2.3"))
    assert len(findings) == 1
    assert findings[0].path == "spdxVersion"
    # SPDX 3.0.1 ist konform.
    assert _spec_findings(Bom(spec="SPDX", spec_version="SPDX-3.0.1")) == []

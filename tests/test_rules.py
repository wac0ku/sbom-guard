from __future__ import annotations

from sbom_guard.checker import run_checks
from sbom_guard.formats import parse_file
from sbom_guard.model import Bom, Component, Hash, License
from sbom_guard.rules import all_rules, get_rules
from sbom_guard.rules.base import Severity

SPEC = "2.1.0"


def _rule_ids(findings):
    return {f.rule_id for f in findings}


def test_rules_registered_for_spec():
    ids = {r.id for r in get_rules(SPEC)}
    assert ids == {
        "TR-SPEC-VERSION",
        "TR-HASH-512",
        "TR-LIC-SPDX",
        "TR-FILENAME",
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


def test_every_rule_carries_traceable_metadata():
    # Wartbarkeit: keine Regel ohne id, Norm-Referenz und Spec-Version.
    # Die section MUSS auf die TR-03183-2 zeigen (Single Source of Truth:
    # docs/tr-03183-2-mapping.md).
    for rule in all_rules():
        assert rule.id, "Regel ohne id"
        assert rule.title, f"{rule.id}: kein title"
        assert rule.section.startswith("TR-03183-2"), f"{rule.id}: ungueltige section"
        assert rule.spec_versions, f"{rule.id}: keine spec_versions"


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
    assert not result.passed
    assert all(f.severity is Severity.ERROR for f in result.findings)


def test_hash_rule_requires_deployable_sha512():
    # Nur ein komponenten-eigener Hash -> reicht NICHT (§8.2: distribution-Ref).
    bom = Bom(
        spec="CycloneDX",
        spec_version="1.6",
        components=[Component(name="lib", version="1", hashes=[Hash(alg="SHA-512", value="x")])],
    )
    result = run_checks(bom, SPEC)
    hash_findings = [f for f in result.findings if f.rule_id == "TR-HASH-512"]
    assert len(hash_findings) == 1
    assert "distribution" in hash_findings[0].path


def test_hash_rule_accepts_distribution_sha512():
    bom = Bom(
        spec="CycloneDX",
        spec_version="1.6",
        components=[
            Component(name="lib", version="1", distribution_hashes=[Hash(alg="SHA-512", value="x")])
        ],
    )
    findings = [f for f in run_checks(bom, SPEC).findings if f.rule_id == "TR-HASH-512"]
    assert findings == []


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


def test_filename_rule_targets_every_component():
    # Filename ist je Komponente required (§5.2.2) -> Dependency ohne
    # Filename loest die Regel aus, das primaere Artefakt mit Filename nicht.
    bom = Bom(
        spec="CycloneDX",
        spec_version="1.6",
        primary_component=Component(name="app", version="1", filename="app.whl"),
        components=[
            Component(name="dep-ok", version="1", filename="dep_ok.whl"),
            Component(name="dep-missing", version="1"),
        ],
    )
    findings = [f for f in run_checks(bom, SPEC).findings if f.rule_id == "TR-FILENAME"]
    assert len(findings) == 1
    assert findings[0].component == "dep-missing"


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

from __future__ import annotations

import json

from typer.testing import CliRunner

from sbom_guard.cli import app

runner = CliRunner()


def test_check_conformant_exit_zero(conformant_path):
    result = runner.invoke(app, ["check", str(conformant_path)])
    assert result.exit_code == 0
    assert "BESTANDEN" in result.stdout


def test_check_broken_exit_one(broken_path):
    result = runner.invoke(app, ["check", str(broken_path)])
    assert result.exit_code == 1
    assert "NICHT BESTANDEN" in result.stdout


def test_check_json_format(broken_path):
    result = runner.invoke(app, ["check", str(broken_path), "--format", "json"])
    assert result.exit_code == 1
    payload = json.loads(result.stdout)
    assert payload["passed"] is False
    assert payload["summary"]["errors"] >= 4
    assert {f["ruleId"] for f in payload["findings"]} == {
        "TR-SPEC-VERSION",
        "TR-HASH-512",
        "TR-LIC-SPDX",
        "TR-FILENAME",
    }


def test_check_sarif_not_yet_supported(conformant_path):
    result = runner.invoke(app, ["check", str(conformant_path), "--format", "sarif"])
    assert result.exit_code == 2


def test_version_flag():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "sbom-guard" in result.stdout


def test_disclaimer_in_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "TR-03183-2" in result.stdout

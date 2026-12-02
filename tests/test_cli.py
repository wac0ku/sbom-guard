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


def test_enge_kodierung_wird_auf_utf8_umgestellt():
    import io

    from sbom_guard.cli import ausgabe_absichern

    eng = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
    weit = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    ausgabe_absichern(eng, weit)
    assert eng.encoding == "utf-8"
    eng.write("§ 5.2.2 …")
    eng.flush()
    assert weit.encoding == "utf-8"


def test_check_auf_enger_konsole_meldet_den_befund(broken_path):
    import os
    import subprocess
    import sys

    umgebung = {**os.environ, "PYTHONIOENCODING": "ascii"}
    lauf = subprocess.run(
        [sys.executable, "-m", "sbom_guard.cli", "check", str(broken_path)],
        capture_output=True,
        env=umgebung,
        check=False,
    )
    assert lauf.returncode == 1, lauf.stderr.decode("utf-8", "replace")
    assert b"UnicodeEncodeError" not in lauf.stderr

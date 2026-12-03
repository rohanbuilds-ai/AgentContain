"""Tests for the minimal `agentcontain validate` CLI surface and exit codes."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from agentcontain.cli import app

runner = CliRunner()
REPO_ROOT = Path(__file__).resolve().parents[2]
STRICT_EXAMPLE = REPO_ROOT / "examples" / "contracts" / "strict_reference.yaml"
RELAXED_EXAMPLE = REPO_ROOT / "examples" / "contracts" / "relaxed_negative_control.yaml"


def test_cli_validate_valid_contracts() -> None:
    res = runner.invoke(app, ["validate", str(STRICT_EXAMPLE)])
    assert res.exit_code == 0
    assert "VALID: strict-container-baseline-v1" in res.stdout

    res_json = runner.invoke(app, ["validate", str(RELAXED_EXAMPLE), "--json"])
    assert res_json.exit_code == 0
    payload = json.loads(res_json.stdout)
    assert payload["valid"] is True
    assert payload["exit_code"] == 0
    assert payload["contract_id"] == "relaxed-negative-control-v1"


def test_cli_validate_missing_and_invalid_contracts_without_traceback(tmp_path: Path) -> None:
    missing = runner.invoke(app, ["validate", str(tmp_path / "missing.yaml")])
    assert missing.exit_code == 2
    assert "Traceback" not in missing.output
    assert "INVALID" in missing.output

    bad_file = tmp_path / "unsafe.yaml"
    bad_file.write_text(
        'schema_version: !!python/object/apply:os.system ["id"]\n',
        encoding="utf-8",
    )
    bad_res = runner.invoke(app, ["validate", str(bad_file), "--json"])
    assert bad_res.exit_code == 2
    assert "Traceback" not in bad_res.output
    err_payload = json.loads(bad_res.stdout)
    assert err_payload["valid"] is False
    assert err_payload["exit_code"] == 2
    assert "unsafe" in err_payload["error"].lower()


def test_cli_advertises_validate_doctor_verify_bench() -> None:
    help_res = runner.invoke(app, ["--help"])
    assert help_res.exit_code == 0
    assert "validate" in help_res.stdout
    assert "doctor" in help_res.stdout
    assert "verify" in help_res.stdout
    assert "bench" in help_res.stdout

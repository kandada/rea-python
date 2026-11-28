from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from rea_mcp.cli.app import app

runner = CliRunner()


def _json(result) -> dict:  # type: ignore[no-untyped-def]
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)


def test_batch1_cli_commands(
    elf_file: Path, pe_file: Path, macho_file: Path, tmp_path: Path
) -> None:
    hardened = _json(runner.invoke(app, ["inspect-binary-hardening", str(elf_file)]))
    assert hardened["normalized_result"]["mitigations"]
    imports = _json(runner.invoke(app, ["inspect-pe-imports", str(pe_file)]))
    assert imports["normalized_result"]["format"] == "pe-imports"
    config = _json(runner.invoke(app, ["inspect-pe-load-config", str(pe_file)]))
    assert config["normalized_result"]["format"] == "pe-load-config"
    overlay = _json(runner.invoke(app, ["inspect-pe-overlay", str(pe_file)]))
    assert overlay["normalized_result"]["format"] == "pe-overlay"
    macho = _json(runner.invoke(app, ["inspect-macho", str(macho_file)]))
    assert macho["normalized_result"]["format"] == "mach-o"

    fdt = tmp_path / "board.dtb"
    from tests.providers.test_upstream68 import _fdt

    fdt.write_bytes(_fdt())
    tree = _json(runner.invoke(app, ["inspect-devicetree", str(fdt)]))
    assert tree["normalized_result"]["format"] == "fdt"

    ips = tmp_path / "crash.ips"
    ips.write_text('{"bug_type":"309","name":"Demo"}', encoding="utf-8")
    report = _json(runner.invoke(app, ["inspect-apple-ips", str(ips)]))
    assert report["normalized_result"]["bug_type"] == "309"


def test_batch1_workflow_commands(tmp_path: Path) -> None:
    discovered = _json(runner.invoke(app, ["discover-tools", "--query", "project"]))
    assert discovered["tools"]
    settings = _json(runner.invoke(app, ["inspect-analysis-settings"]))
    assert settings["analysis_provider"] == "auto"
    guidance = _json(runner.invoke(app, ["search-guidance", "evidence"]))
    assert guidance["sections"]
    section = _json(runner.invoke(app, ["read-guidance-section", guidance["sections"][0]["id"]]))
    assert section["content"]
    contract = tmp_path / "openapi.json"
    contract.write_text(
        json.dumps({"openapi": "3.0.0", "paths": {"/x": {"get": {}}}}), encoding="utf-8"
    )
    inventory = _json(runner.invoke(app, ["inspect-api-contract", str(contract)]))
    assert inventory["endpoint_count"] == 1

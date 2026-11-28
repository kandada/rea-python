import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rea_mcp.cli.app import app

runner = CliRunner()


def test_inspect_binary_layout(elf_file: Path) -> None:
    result = runner.invoke(app, ["inspect-binary-layout", str(elf_file)])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["evidence_id"].startswith("ev_")
    assert payload["normalized_result"]["format"] == "elf"


def test_providers_command() -> None:
    result = runner.invoke(app, ["providers"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert any(provider["id"] == "binary-layout" for provider in payload["providers"])


def test_capabilities_command() -> None:
    result = runner.invoke(app, ["capabilities"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert "inspect_go_binary" in payload["operations"]


def test_missing_target_fails(tmp_path: Path) -> None:
    result = runner.invoke(app, ["inspect-binary-layout", str(tmp_path / "nope")])
    assert result.exit_code == 1


def test_sqlite_command(sqlite_file: Path) -> None:
    result = runner.invoke(app, ["inspect-sqlite-database", str(sqlite_file), "--table", "users"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["normalized_result"]["rows"]


def test_analysis_view_command(tmp_path: Path, elf_file: Path) -> None:
    inspect = runner.invoke(app, ["inspect-binary-layout", str(elf_file)])
    record_path = tmp_path / "record.json"
    record_path.write_text(inspect.stdout, encoding="utf-8")
    view = runner.invoke(app, ["inspect-analysis-view", str(record_path)])
    assert view.exit_code == 0
    payload = json.loads(view.stdout)
    assert payload["kind"] == "record"


def test_doctor_command() -> None:
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert "healthy" in payload
    assert any(entry["id"] == "binary-layout" for entry in payload["providers"])


def test_capture_process_command() -> None:
    import sys

    result = runner.invoke(app, ["capture-process", "--", sys.executable, "-c", "print('hi')"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["stdout"].strip() == "hi"


def test_compare_command(tmp_path: Path, elf_file: Path) -> None:
    first = runner.invoke(app, ["inspect-binary-layout", str(elf_file)])
    left = tmp_path / "left.json"
    right = tmp_path / "right.json"
    left.write_text(first.stdout, encoding="utf-8")
    right.write_text(first.stdout, encoding="utf-8")
    result = runner.invoke(app, ["compare", str(left), str(right)])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["status"] == "unchanged"


def test_import_reference_source_command(source_dir: Path) -> None:
    result = runner.invoke(app, ["import-reference-source", str(source_dir)])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["normalized_result"]["file_count"] >= 2


def test_inspect_plist_command(plist_file: Path) -> None:
    result = runner.invoke(app, ["inspect-plist", str(plist_file)])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["normalized_result"]["plist_format"] == "xml"


def test_managed_members_summary_bundle_and_view(pe_clr_file: Path, tmp_path: Path) -> None:
    bundle = tmp_path / "managed-bundle.json"
    result = runner.invoke(
        app,
        [
            "inspect-managed-members",
            str(pe_clr_file),
            "--type",
            "MyNamespace.MyType",
            "--detail",
            "summary",
            "--evidence-bundle",
            str(bundle),
        ],
    )
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["summary"]["reported_counts"]["methods"] == 1
    assert payload["summary"]["selection"]["unmatched_type_names"] == []
    assert bundle.is_file()

    view = runner.invoke(
        app,
        [
            "inspect-analysis-view",
            str(bundle),
            "--view",
            "managed-members",
            "--collection",
            "methods",
        ],
    )
    assert view.exit_code == 0, view.stdout
    projected = json.loads(view.stdout)
    assert projected["total"] == 1
    assert projected["rows"][0]["name"] == "MyMethod"


def test_cli_output_budget_writes_full_payload(pe_clr_file: Path, tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["--output-budget", "100", "inspect-managed-members", str(pe_clr_file)],
    )
    assert result.exit_code == 0, result.stdout
    payload = json.loads(result.stdout)
    assert payload["truncated"] is True
    assert payload["output_path"]
    assert Path(payload["output_path"]).is_file()
    Path(payload["output_path"]).unlink(missing_ok=True)


def test_doctor_strict_required_failure() -> None:
    result = runner.invoke(
        app,
        ["doctor", "--required", "not-a-provider", "--strict"],
    )
    assert result.exit_code == 1
    payload = json.loads(result.stdout)
    assert payload["healthy_required"] is False
    assert payload["missing_required"] == ["not-a-provider"]


def test_mcp_rejects_unknown_transport() -> None:
    result = runner.invoke(app, ["mcp", "--transport", "socket"])
    assert result.exit_code == 1
    assert "stdio or streamable-http" in result.output


def test_managed_csharp_command_registered() -> None:
    import typer.main

    command = typer.main.get_command(app)
    subcommand = command.commands["decompile-managed-csharp"]
    options = {option for parameter in subcommand.params for option in parameter.opts}
    assert {"--type", "--method", "--offset"} <= options


def test_environment_export_cli(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    evidence = tmp_path / "evidence.json"
    manifest.write_text(
        json.dumps(
            {
                "evidence_id": "ev_manifest",
                "normalized_result": {
                    "kind": "environment-manifest",
                    "parent_evidence_id": "ev_capture",
                    "name": "demo",
                    "tools": [
                        {
                            "name": "health",
                            "method": "GET",
                            "path_template": "/health",
                            "parameters": {},
                            "record_ordinals": [0],
                        }
                    ],
                },
            }
        ),
        encoding="utf-8",
    )
    evidence.write_text(
        json.dumps(
            {
                "evidence_id": "ev_capture",
                "normalized_result": {
                    "kind": "environment-capture",
                    "artifact": {"sha256": "a" * 64},
                    "entries": [
                        {
                            "request": {"method": "GET", "url": "https://x/health"},
                            "response": {
                                "status": 200,
                                "content": {"mimeType": "text/plain", "text": "ok"},
                            },
                        }
                    ],
                },
            }
        ),
        encoding="utf-8",
    )
    output = tmp_path / "bundle"
    result = runner.invoke(
        app,
        ["environment-export", str(manifest), str(evidence), str(output)],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["status"] == "exported"
    assert (output / "envs/demo/Dockerfile").is_file()
    assert (output / "envs/demo/evidence.json").is_file()


def test_completions_cli() -> None:
    result = runner.invoke(app, ["completions", "bash"])
    assert result.exit_code == 0, result.output
    assert "_REA_COMPLETE" in result.stdout


@pytest.mark.skipif(os.name == "nt", reason="requires a POSIX shell fixture")
def test_kuna_raw_image_cli(monkeypatch, tmp_path: Path) -> None:
    log = tmp_path / "kuna-args.txt"
    script = tmp_path / "kuna"
    script.write_text(
        '#!/bin/sh\nprintf \'%s\\n\' "$@" > "$KUNA_ARGS_LOG"\n'
        'echo \'[{"name":"main","address_hex":"0x1000"}]\'\n',
        encoding="utf-8",
    )
    script.chmod(0o755)
    raw = tmp_path / "firmware.bin"
    raw.write_bytes(b"\x90" * 32)
    monkeypatch.setenv("REA_KUNA_COMMAND", str(script))
    monkeypatch.setenv("KUNA_ARGS_LOG", str(log))
    result = runner.invoke(
        app,
        [
            "list-procedures",
            str(raw),
            "--raw-image",
            "--target",
            "x86:LE:64:default",
            "--base",
            "0x100000000",
            "--entry",
            "0x100000010",
            "--provider",
            "kuna",
        ],
    )
    assert result.exit_code == 0, result.output
    arguments = log.read_text(encoding="utf-8").splitlines()
    assert "--raw-image" in arguments
    assert arguments[arguments.index("--target") + 1] == "x86:LE:64:default"
    assert arguments[arguments.index("--entry") + 1] == "0x100000010"


def test_completions_rejects_unknown_shell() -> None:
    result = runner.invoke(app, ["completions", "tcsh"])
    assert result.exit_code == 2
    assert "unsupported shell" in result.output


def test_environment_export_rejects_manifest_parent_mismatch(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    evidence = tmp_path / "evidence.json"
    manifest.write_text(
        json.dumps(
            {
                "evidence_id": "ev_manifest",
                "normalized_result": {
                    "kind": "environment-manifest",
                    "parent_evidence_id": "ev_other",
                    "name": "demo",
                    "tools": [],
                },
            }
        ),
        encoding="utf-8",
    )
    evidence.write_text(
        json.dumps(
            {
                "evidence_id": "ev_capture",
                "normalized_result": {"kind": "environment-capture", "entries": []},
            }
        ),
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        ["environment-export", str(manifest), str(evidence), str(tmp_path / "bundle")],
    )
    assert result.exit_code != 0
    assert "parent Evidence" in result.output


def test_agent_cli_helpers() -> None:
    filtered = runner.invoke(app, ["--filter-output", "providers[0].id", "providers"])
    assert filtered.exit_code == 0, filtered.output
    assert json.loads(filtered.stdout) == {"providers[0].id": "adb"}
    counted = runner.invoke(app, ["--token-count", "providers"])
    assert counted.exit_code == 0
    assert int(counted.stdout.strip()) > 0
    manifest = runner.invoke(app, ["manifest"])
    assert manifest.exit_code == 0
    payload = json.loads(manifest.stdout)
    assert payload["command_count"] >= 290
    assert any(row["name"] == "triage" for row in payload["commands"])
    schema = runner.invoke(app, ["schema", "triage"])
    assert schema.exit_code == 0
    assert json.loads(schema.stdout)["command"] == "triage"


def test_triage_cli(elf_file: Path) -> None:
    result = runner.invoke(app, ["triage", str(elf_file), "--question", "what is this?"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["kind"] == "triage"
    assert payload["target"]["format"] == "elf"
    assert payload["evidence_ids"]


def test_setup_skill_and_opencode_modes(tmp_path: Path) -> None:
    skill_dir = tmp_path / "skills"
    skill = runner.invoke(app, ["setup", "--mode", "skill", "--install-skill", str(skill_dir)])
    assert skill.exit_code == 0, skill.output
    assert (skill_dir / "reverse-engineer-anything/SKILL.md").is_file()
    config = tmp_path / "opencode.json"
    written = runner.invoke(
        app,
        ["setup", "--mode", "core", "--write", str(config), "--toolset", "web"],
    )
    assert written.exit_code == 0, written.output
    payload = json.loads(config.read_text(encoding="utf-8"))
    assert payload["mcp"]["rea"]["type"] == "local"
    assert payload["mcp"]["rea"]["environment"]["REA_MCP_TOOLSET"] == "web"


def test_mcp_cli_defaults_to_core(monkeypatch) -> None:
    import rea_mcp.server.app as server_app

    captured = {}

    def fake_run(session, config) -> None:
        captured["config"] = config

    monkeypatch.setattr(server_app, "run_mcp_server", fake_run)
    result = runner.invoke(app, ["mcp"])
    assert result.exit_code == 0, result.output
    assert captured["config"].mcp_toolset == "core"
    result = runner.invoke(app, ["mcp", "--toolset", "full"])
    assert result.exit_code == 0, result.output
    assert captured["config"].mcp_toolset == "full"


def test_mcp_available_only_option(monkeypatch) -> None:
    import rea_mcp.server.app as server_app

    captured = {}

    def fake_run(session, config) -> None:
        captured["config"] = config

    monkeypatch.setattr(server_app, "run_mcp_server", fake_run)
    result = runner.invoke(app, ["mcp", "--available-only"])
    assert result.exit_code == 0, result.output
    assert captured["config"].mcp_available_only is True


def test_craft_cli_with_fake_builder(tmp_path: Path, monkeypatch) -> None:
    import sys

    builder = tmp_path / "builder.py"
    builder.write_text(
        "import pathlib\n"
        "pathlib.Path('index.html').write_text('<html><body><h1>Hello</h1></body></html>')\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("REA_CRAFT_BUILDER_COMMAND", f"{sys.executable} {builder} {{prompt}}")
    project = tmp_path / "project"
    result = runner.invoke(
        app,
        [
            "craft",
            "--request",
            "make a page",
            "--project-dir",
            str(project),
            "--rounds",
            "1",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["ready"] is True
    shown = runner.invoke(app, ["project-show", str(project)])
    assert shown.exit_code == 0, shown.output
    assert json.loads(shown.stdout)["status"] == "ready"


def test_craft_positional_request_syntax(tmp_path: Path, monkeypatch) -> None:
    import sys

    target = tmp_path / "target"
    target.mkdir()
    (target / "input.txt").write_text("x", encoding="utf-8")
    builder = tmp_path / "builder.py"
    builder.write_text(
        "import pathlib\npathlib.Path('index.html').write_text('<html><body>ok</body></html>')\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("REA_CRAFT_BUILDER_COMMAND", f"{sys.executable} {builder} {{prompt}}")
    result = runner.invoke(
        app,
        [
            "craft",
            str(target),
            "make a page",
            "--project-dir",
            str(tmp_path / "project"),
            "--rounds",
            "1",
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["ready"] is True


def test_tool_status_and_plugin_list_cli() -> None:
    status = runner.invoke(app, ["tool-status"])
    assert status.exit_code == 0, status.output
    payload = json.loads(status.stdout)
    assert payload["tools"]
    assert "statuses" in payload
    plugins = runner.invoke(app, ["plugin-list"])
    assert plugins.exit_code == 0, plugins.output
    assert "paths" in json.loads(plugins.stdout)


def test_project_lifecycle_cli(tmp_path: Path) -> None:
    created = runner.invoke(
        app,
        [
            "project-create",
            "--request",
            "make",
            "--project-dir",
            str(tmp_path / "p"),
            "--name",
            "p",
        ],
    )
    assert created.exit_code == 0, created.output
    root = json.loads(created.stdout)["root"]
    (Path(root) / "app").mkdir(exist_ok=True)
    (Path(root) / "app/index.html").write_text("ok", encoding="utf-8")
    finished = runner.invoke(app, ["project-finish", root])
    assert finished.exit_code == 0
    pin = runner.invoke(app, ["project-pin", root, "--name", "v1"])
    assert pin.exit_code == 0
    pins = runner.invoke(app, ["project-pins", root])
    assert json.loads(pins.stdout)["pins"][0]["id"] == "v1"
    duplicate = runner.invoke(
        app, ["project-duplicate", root, str(tmp_path / "copy"), "--name", "copy"]
    )
    assert duplicate.exit_code == 0


def test_asset_generate_without_command_fails(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("REA_ASSET_COMMAND", raising=False)
    result = runner.invoke(
        app, ["asset-generate", "--prompt", "x", "--output", str(tmp_path / "out.png")]
    )
    assert result.exit_code != 0
    assert "REA_ASSET_COMMAND" in result.output


def test_structured_request_stdin_jsonl(elf_file: Path) -> None:
    payload = {
        "operation": "inspect_binary_layout",
        "path": str(elf_file),
        "parameters": {},
    }
    result = runner.invoke(app, ["request", "--jsonl"], input=json.dumps(payload))
    assert result.exit_code == 0, result.output
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    assert lines
    record = json.loads(lines[0])
    assert record["operation"] == "inspect_binary_layout"
    assert record["evidence_id"].startswith("ev_")


def test_schema_tolerates_parameter_without_type(monkeypatch) -> None:
    from typing import ClassVar

    import typer.main

    class Param:
        name = "path"
        opts: ClassVar[list[str]] = []
        required = True
        default = None

    class Command:
        help = "fake"
        params: ClassVar[list[Param]] = [Param()]

    class App:
        commands: ClassVar[dict[str, Command]] = {"fake": Command()}

    monkeypatch.setattr(typer.main, "get_command", lambda app: App())
    result = runner.invoke(app, ["schema", "fake"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["parameters"][0]["type"] == "unknown"


def test_normalize_global_options_moves_after_command() -> None:
    from rea_mcp.main.entry import normalize_global_options

    assert normalize_global_options(
        ["inspect-java-archive", "x.jar", "--output-budget", "5000"]
    ) == ["--output-budget", "5000", "inspect-java-archive", "x.jar"]
    assert normalize_global_options(
        ["inspect-java-archive", "x.jar", "--filter-output", "a.b", "--token-count"]
    ) == ["--filter-output", "a.b", "--token-count", "inspect-java-archive", "x.jar"]
    assert normalize_global_options(["inspect", "x", "--", "--output-budget", "1"]) == [
        "inspect",
        "x",
        "--",
        "--output-budget",
        "1",
    ]


def test_output_budget_uses_configured_directory(pe_clr_file: Path, tmp_path: Path) -> None:
    output_dir = tmp_path / "budget"
    result = runner.invoke(
        app,
        [
            "--output-budget",
            "100",
            "--output-dir",
            str(output_dir),
            "inspect-managed-members",
            str(pe_clr_file),
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["truncated"] is True
    assert payload["sha256"]
    assert Path(payload["output_path"]).parent == output_dir
    assert Path(payload["output_path"]).is_file()


def test_update_check_cli(monkeypatch) -> None:
    from rea_mcp.application import updater

    monkeypatch.setattr(
        updater,
        "update_report",
        lambda current, check: {
            "current_version": current,
            "channel": "pypi",
            "latest_version": "0.1.61",
            "upgrade_available": True,
        },
    )
    result = runner.invoke(app, ["update", "--check"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["upgrade_available"] is True
    assert payload["latest_version"] == "0.1.61"


def test_capabilities_reports_availability() -> None:
    payload = json.loads(runner.invoke(app, ["capabilities"]).stdout)
    javascript = next(item for item in payload["providers"] if item["id"] == "javascript")
    assert javascript["available"] is True
    assert "inspect_javascript_dataflow" in payload["available_operations"]
    assert any(
        operation in payload["unavailable_operations"]
        for operation in ("analyze", "list_adb_devices", "inspect_evm_interface")
    )

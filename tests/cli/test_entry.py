from __future__ import annotations

import sys
from pathlib import Path

from rea_mcp.main import entry


def test_cli_main_normalizes_arguments(monkeypatch) -> None:
    called: list[list[str]] = []
    import rea_mcp.cli.app as cli_app

    monkeypatch.setattr(cli_app, "app", lambda: called.append(list(sys.argv)))
    monkeypatch.setattr(
        sys,
        "argv",
        ["rea", "providers", "--output-budget", "10", "--json", "--token-count"],
    )
    entry.cli_main()
    assert called == [["rea", "--output-budget", "10", "--token-count", "providers"]]


def test_normalize_keeps_passthrough() -> None:
    assert entry.normalize_global_options(
        ["capture-process", "--", "prog", "--output-budget", "5"]
    ) == ["capture-process", "--", "prog", "--output-budget", "5"]


def test_apply_settings_file(tmp_path: Path, monkeypatch) -> None:
    from rea_mcp.application.upstream_tools import update_analysis_settings

    update_analysis_settings(
        {"analysis_provider": "rizin", "mcp_max_response_bytes": 4096},
        project=str(tmp_path),
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("REA_ANALYSIS_PROVIDER", raising=False)
    monkeypatch.delenv("REA_MCP_MAX_RESPONSE_BYTES", raising=False)
    import os

    before = {name: os.environ.get(name) for name in entry._SETTING_ENV.values()}
    try:
        assert entry.apply_settings_file() == str(tmp_path / ".rea/settings.json")
        assert os.environ["REA_ANALYSIS_PROVIDER"] == "rizin"
        assert os.environ["REA_MCP_MAX_RESPONSE_BYTES"] == "4096"
    finally:
        for name, value in before.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

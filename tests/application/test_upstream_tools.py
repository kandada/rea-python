from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from rea_mcp.application.evidence_store import discover_store
from rea_mcp.application.upstream_tools import (
    discover_tools,
    inspect_analysis_settings,
    inspect_api_contract,
    inspect_maven_gradle_metadata,
    inspect_playwright_trace,
    list_architectures,
    read_guidance_section,
    reset_investigation,
    search_guidance,
)
from rea_mcp.domain.analysis_error import AnalysisInputError


def test_discover_tools_and_settings() -> None:
    discovered = discover_tools(toolset="project", limit=2)
    assert discovered["count"] >= 2
    assert discovered["tools"][0]["toolset"] == "project"
    assert discovered["next_offset"] == 2
    settings = inspect_analysis_settings()
    assert "mcp_max_response_bytes" in settings
    assert "api_key" not in settings and "LLM_API_KEY" not in settings


def test_reset_investigation_requires_confirmation(tmp_path: Path) -> None:
    store = discover_store(project=tmp_path)
    store.path.parent.mkdir(parents=True)
    store.path.write_text("{}", encoding="utf-8")
    with pytest.raises(AnalysisInputError) as missing:
        reset_investigation(project=str(tmp_path))
    assert "confirm" in str(missing.value)
    result = reset_investigation(project=str(tmp_path), confirm=True)
    assert result["removed"] is True
    assert not store.path.exists()


def test_guidance_search_and_read() -> None:
    result = search_guidance("evidence")
    assert result["count"] >= 1
    section = read_guidance_section(result["sections"][0]["id"])
    assert section["content"]
    with pytest.raises(AnalysisInputError):
        read_guidance_section("does-not-exist")


def test_architectures_api_contract_maven_gradle(tmp_path: Path, macho_file: Path) -> None:
    architectures = list_architectures(str(macho_file))
    assert architectures["architecture"]
    openapi = tmp_path / "openapi.json"
    openapi.write_text(
        json.dumps(
            {
                "openapi": "3.0.0",
                "info": {"title": "Demo", "version": "1"},
                "paths": {"/items": {"get": {"operationId": "listItems"}}},
            }
        ),
        encoding="utf-8",
    )
    contract = inspect_api_contract(str(openapi))
    assert contract["endpoint_count"] == 1
    assert contract["endpoints"][0]["operation_id"] == "listItems"

    graphql = tmp_path / "schema.graphql"
    graphql.write_text("type Query {\n  user(id: ID!): User\n}\n", encoding="utf-8")
    assert inspect_api_contract(str(graphql))["format"] == "graphql"

    pom = tmp_path / "pom.xml"
    pom.write_text(
        "<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version>"
        "<dependencies><dependency><groupId>x</groupId><artifactId>y</artifactId></dependency>"
        "</dependencies></project>",
        encoding="utf-8",
    )
    maven = inspect_maven_gradle_metadata(str(pom))
    assert maven["group_id"] == "g"
    assert maven["dependency_count"] == 1
    gradle = tmp_path / "build.gradle"
    gradle.write_text("implementation 'org.example:demo:1.0'\n", encoding="utf-8")
    assert inspect_maven_gradle_metadata(str(gradle))["dependency_count"] == 1


def test_playwright_trace_inventory(tmp_path: Path) -> None:
    trace = tmp_path / "trace.zip"
    lines = [
        json.dumps({"type": "test", "title": "login"}),
        json.dumps({"type": "before", "apiName": "page.goto"}),
        json.dumps({"type": "error", "error": "boom"}),
    ]
    with zipfile.ZipFile(trace, "w") as archive:
        archive.writestr("trace.trace", "\n".join(lines))
        archive.writestr("trace.network", '{"request":{}}\n')
        archive.writestr("resources/shot.png", b"png")
    result = inspect_playwright_trace(str(trace))
    assert result["action_count"] == 1
    assert result["test_titles"] == ["login"]
    assert result["error_count"] == 1
    assert result["network_event_count"] == 1


def test_update_analysis_settings_and_decompile_all(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from rea_mcp.application.upstream_tools import (
        decompile_all,
        inspect_analysis_settings,
        update_analysis_settings,
    )

    updated = update_analysis_settings(
        {"analysis_provider": "rizin", "mcp_max_response_bytes": 2048},
        project=str(tmp_path),
    )
    assert updated["updated"] == ["analysis_provider", "mcp_max_response_bytes"]
    assert (tmp_path / ".rea/settings.json").is_file()
    settings = inspect_analysis_settings(str(tmp_path))
    assert settings["analysis_provider"] == "rizin"
    assert settings["mcp_max_response_bytes"] == 2048
    with pytest.raises(AnalysisInputError):
        update_analysis_settings({"unknown": 1}, project=str(tmp_path))
    with pytest.raises(AnalysisInputError):
        update_analysis_settings({"mcp_max_response_bytes": 1}, project=str(tmp_path))

    class Session:
        def execute(self, operation: str, parameters: dict[str, object]):
            if operation == "list_procedures":
                return SimpleNamespace(
                    ok=True,
                    value=SimpleNamespace(
                        normalized_result={"procedures": [{"name": "a"}, {"name": "b"}]}
                    ),
                )
            return SimpleNamespace(
                ok=True, value=SimpleNamespace(normalized_result={"pseudocode": "return;"})
            )

    result = decompile_all(Session(), limit=2)
    assert result["function_count"] == 2
    assert result["functions"][0]["pseudocode"] == "return;"


def test_search_define_and_sample_process(tmp_path: Path) -> None:
    import os

    from rea_mcp.application.upstream_tools import (
        define_native_data_types,
        sample_windows_process,
        search_instructions,
    )

    asm = tmp_path / "disasm.txt"
    asm.write_text("0x1000: mrs r0, control\n0x1004: mov r0, r1\n", encoding="utf-8")
    found = search_instructions(str(asm), "mrs")
    assert found["count"] == 1

    defined = define_native_data_types(
        [{"name": "Demo", "kind": "struct", "members": [{"name": "x", "type": "int"}]}],
        project=str(tmp_path),
    )
    assert defined["defined_count"] == 1
    assert (tmp_path / ".rea/native-data-types.json").is_file()

    try:
        sampled = sample_windows_process(os.getpid(), duration=0.05, interval=0.01)
    except Exception as cause:
        assert "psutil" in str(cause)
    else:
        assert sampled["pid"] == os.getpid()
        assert sampled["samples"]


def test_search_instructions_and_definition_errors(tmp_path: Path) -> None:
    from rea_mcp.application.upstream_tools import (
        define_native_data_types,
        search_instructions,
    )

    with pytest.raises(AnalysisInputError):
        search_instructions(str(tmp_path / "missing.txt"), "x")
    with pytest.raises(AnalysisInputError):
        define_native_data_types([], project=str(tmp_path))
    with pytest.raises(AnalysisInputError):
        define_native_data_types([{"name": "x"}], project=str(tmp_path))

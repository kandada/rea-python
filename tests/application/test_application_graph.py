from __future__ import annotations

from pathlib import Path

from rea_mcp.application.application_graph import trace_javascript_semantics


def test_trace_javascript_semantics_includes_module_facts(tmp_path: Path) -> None:
    app = tmp_path / "app"
    app.mkdir()
    (app / "source.js").write_text(
        'export const token = sessionStorage.getItem("token");\n', encoding="utf-8"
    )
    (app / "main.js").write_text(
        'import { token } from "./source";\nfetch("/api", {body: token});\n'
        'navigator.modelContext.registerTool({name: "demo"});\n',
        encoding="utf-8",
    )
    result = trace_javascript_semantics(str(app), "main.js")
    assert result["status"] == "observed"
    assert result["imports"] == ["./source"]
    assert result["flows"]
    assert result["routes"]
    assert result["candidates"]

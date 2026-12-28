from __future__ import annotations

import io
import json
import sys
from pathlib import Path

from rea_mcp.cli import output


def test_filter_and_token_helpers(monkeypatch) -> None:
    assert output._filter_payload({"a": 1}, ()) == {"a": 1}
    assert output._filter_payload({"a": 1}, ("missing",)) == {
        "filtered": True,
        "paths": ["missing"],
    }
    assert output._filter_payload({"a": [{"b": 2}]}, ("a[0].b",)) == {"a[0].b": 2}
    real_import = output.importlib.import_module if hasattr(output, "importlib") else None
    del real_import
    import importlib

    monkeypatch.setattr(
        importlib, "import_module", lambda name: (_ for _ in ()).throw(RuntimeError("no"))
    )
    assert output._tokens("12345678") == 2


def test_output_summary_shapes(tmp_path: Path, monkeypatch) -> None:
    assert output._summary(["x"]) == {"type": "list"}
    assert output._summary({"a": 1}) == {"keys": ["a"]}
    bundle = output._summary({"records": [], "unknowns": []})
    assert bundle["kind"] == "bundle"

    monkeypatch.chdir(tmp_path)
    destination = tmp_path / "budget"
    output.set_output_budget(10)
    output.set_output_dir(str(destination))
    stream = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stream)
    try:
        output.emit_json({"payload": "x" * 100})
    finally:
        output.set_output_budget(0)
        output.set_output_dir(None)
    payload = json.loads(stream.getvalue())
    assert payload["truncated"] is True
    assert payload["delivery"]["next"]["kind"] == "file"
    assert Path(payload["delivery"]["next"]["path"]).is_file()

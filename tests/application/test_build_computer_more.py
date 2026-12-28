from __future__ import annotations

import sys
from pathlib import Path

import pytest

from rea_mcp.application.build_computer import (
    act_on_build_computer,
    check_build_task,
    close_build_computer,
    measure_build_task,
    record_build_consent,
    start_build_capture,
    start_build_computer,
)
from rea_mcp.domain.analysis_error import AnalysisInputError


def test_build_computer_requires_lifecycle(tmp_path: Path) -> None:
    with pytest.raises(AnalysisInputError):
        act_on_build_computer("list_files", {}, project=str(tmp_path))
    with pytest.raises(AnalysisInputError):
        close_build_computer(project=str(tmp_path))
    with pytest.raises(AnalysisInputError):
        measure_build_task(project=str(tmp_path))
    with pytest.raises(AnalysisInputError):
        record_build_consent("commands", "allow", project=str(tmp_path))
    with pytest.raises(AnalysisInputError):
        start_build_capture(
            [sys.executable, "-c", "print(1)"], project=str(tmp_path), allow_execute=True
        )


def test_build_computer_rejects_escape_and_unapproved_command(tmp_path: Path) -> None:
    start_build_computer(project=str(tmp_path))
    with pytest.raises(AnalysisInputError):
        act_on_build_computer(
            "write_file",
            {"path": "../escape.txt", "content": "x"},
            project=str(tmp_path),
        )
    with pytest.raises(AnalysisInputError):
        act_on_build_computer(
            "run_command",
            {"command": [sys.executable, "-c", "print(1)"]},
            project=str(tmp_path),
            allow_execute=False,
        )
    with pytest.raises(AnalysisInputError):
        act_on_build_computer("unknown", {}, project=str(tmp_path))
    with pytest.raises(AnalysisInputError):
        check_build_task({"checks": "bad"}, project=str(tmp_path))
    result = check_build_task(
        {"name": "unknown-check", "checks": [{"kind": "nope", "path": "x"}]},
        project=str(tmp_path),
    )
    assert result["passed"] is False
    close_build_computer(project=str(tmp_path))


def test_build_computer_file_and_task_edges(tmp_path: Path) -> None:
    start_build_computer(project=str(tmp_path))
    assert act_on_build_computer("mkdir", {"path": "src"}, project=str(tmp_path))["path"] == "src"
    with pytest.raises(AnalysisInputError):
        act_on_build_computer("list_files", {"path": "missing"}, project=str(tmp_path))
    with pytest.raises(AnalysisInputError):
        act_on_build_computer("read_file", {"path": "missing.txt"}, project=str(tmp_path))
    with pytest.raises(AnalysisInputError):
        act_on_build_computer(
            "run_command", {"command": []}, project=str(tmp_path), allow_execute=True
        )
    act_on_build_computer(
        "write_file", {"path": "src/a.txt", "content": "abc"}, project=str(tmp_path)
    )
    import hashlib

    checks = check_build_task(
        {
            "name": "hash",
            "checks": [
                {
                    "kind": "file_sha256",
                    "path": "src/a.txt",
                    "sha256": hashlib.sha256(b"abc").hexdigest(),
                }
            ],
        },
        project=str(tmp_path),
    )
    assert checks["passed"] is True
    close_build_computer(project=str(tmp_path))

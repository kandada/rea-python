from __future__ import annotations

import sys
from pathlib import Path

from rea_mcp.application.build_computer import (
    act_on_build_computer,
    check_build_task,
    close_build_computer,
    export_build_environment,
    mark_build_checkpoint,
    measure_build_task,
    record_build_consent,
    start_build_capture,
    start_build_computer,
    stop_build_capture,
)


def test_build_computer_lifecycle(tmp_path: Path) -> None:
    started = start_build_computer(project=str(tmp_path), name="demo")
    assert started["status"] == "running"
    written = act_on_build_computer(
        "write_file",
        {"path": "src/app.txt", "content": "hello"},
        project=str(tmp_path),
    )
    assert written["bytes"] == 5
    read = act_on_build_computer("read_file", {"path": "src/app.txt"}, project=str(tmp_path))
    assert read["text"] == "hello"
    listed = act_on_build_computer("list_files", {"path": "src"}, project=str(tmp_path))
    assert listed["entries"][0]["path"] == "src/app.txt"
    run = act_on_build_computer(
        "run_command",
        {"command": [sys.executable, "-c", "print('ok')"]},
        project=str(tmp_path),
        allow_execute=True,
    )
    assert run["stdout"].strip() == "ok"

    task = check_build_task(
        {
            "name": "smoke",
            "checks": [
                {"kind": "file_exists", "path": "src/app.txt"},
                {"kind": "text_contains", "path": "src/app.txt", "text": "hell"},
            ],
        },
        project=str(tmp_path),
    )
    assert task["passed"] is True
    measured = measure_build_task(project=str(tmp_path), path="src")
    assert measured["file_count"] == 1
    assert record_build_consent("commands", "allow", project=str(tmp_path))["recorded"] is True
    assert (
        export_build_environment(project=str(tmp_path))["environment"]["REA_BUILD_STATUS"]
        == "running"
    )
    assert mark_build_checkpoint("v1", project=str(tmp_path))["checkpoint_count"] == 1

    capture = start_build_capture(
        [sys.executable, "-c", "print('capture')"],
        project=str(tmp_path),
        allow_execute=True,
    )
    assert capture["status"] == "running"
    stopped = stop_build_capture(project=str(tmp_path))
    assert stopped["status"] == "stopped"
    assert close_build_computer(project=str(tmp_path))["status"] == "closed"


def test_build_computer_requires_consent(tmp_path: Path) -> None:
    start_build_computer(project=str(tmp_path))
    try:
        act_on_build_computer(
            "run_command",
            {"command": [sys.executable, "-c", "print(1)"]},
            project=str(tmp_path),
        )
    except Exception as cause:
        assert "allow_execute" in str(cause)
    else:
        raise AssertionError("command should require consent")

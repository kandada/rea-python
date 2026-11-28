"""Bounded local build-computer state and task helpers.

This is a local, explicit workspace controller, not a remote sandbox. It never
runs a command unless the caller opts in with ``allow_execute``.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

from ..domain.analysis_error import AnalysisInputError
from .evidence_store import discover_store

_STATE = "build-computer.json"


def _root(project: str | None) -> Path:
    return discover_store(project=project).root


def _state_path(project: str | None) -> Path:
    return _root(project) / ".rea" / _STATE


def _load(project: str | None) -> dict[str, Any]:
    path = _state_path(project)
    if not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _save(project: str | None, state: dict[str, Any]) -> Path:
    path = _state_path(project)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def _workspace(project: str | None, state: dict[str, Any]) -> Path:
    value = state.get("workspace") or str(_root(project) / ".rea" / "build-computer")
    return Path(str(value)).expanduser().resolve()


def _safe(workspace: Path, relative: str) -> Path:
    candidate = (workspace / relative).resolve()
    if candidate != workspace and workspace not in candidate.parents:
        raise AnalysisInputError(
            operation="act_on_build_computer",
            message=f"path escapes build computer workspace: {relative}",
        )
    return candidate


def start_build_computer(
    *, project: str | None = None, workspace: str | None = None, name: str = "build"
) -> dict[str, Any]:
    root = _root(project)
    state = {
        "id": "bc_" + uuid.uuid4().hex[:20],
        "name": name,
        "status": "running",
        "started_at": time.time(),
        "workspace": str(
            Path(workspace).expanduser().resolve()
            if workspace
            else root / ".rea" / "build-computer"
        ),
        "consent": {},
        "checkpoints": [],
        "capture": None,
        "tasks": [],
    }
    Path(str(state["workspace"])).mkdir(parents=True, exist_ok=True)
    _save(project, state)
    return {"id": state["id"], "status": "running", "workspace": state["workspace"]}


def close_build_computer(*, project: str | None = None) -> dict[str, Any]:
    state = _load(project)
    if not state:
        raise AnalysisInputError(operation="close_build_computer", message="no build computer")
    capture = state.get("capture") or {}
    if capture.get("status") == "running":
        _stop_capture(project, state)
    state["status"] = "closed"
    state["closed_at"] = time.time()
    _save(project, state)
    return {"id": state.get("id"), "status": "closed"}


def act_on_build_computer(
    action: str,
    arguments: dict[str, Any] | None = None,
    *,
    project: str | None = None,
    allow_execute: bool = False,
) -> dict[str, Any]:
    state = _load(project)
    if not state or state.get("status") != "running":
        raise AnalysisInputError(
            operation="act_on_build_computer", message="start the build computer first"
        )
    args = arguments or {}
    workspace = _workspace(project, state)
    if action == "list_files":
        relative = str(args.get("path") or ".")
        target = _safe(workspace, relative)
        if not target.is_dir():
            raise AnalysisInputError(operation=action, message=f"not a directory: {relative}")
        rows = [
            {"path": item.relative_to(workspace).as_posix(), "size": item.stat().st_size}
            for item in sorted(target.iterdir())
        ]
        return {"action": action, "path": relative, "entries": rows}
    if action == "read_file":
        target = _safe(workspace, str(args.get("path") or ""))
        if not target.is_file():
            raise AnalysisInputError(operation=action, message="file not found")
        data = target.read_bytes()
        return {
            "action": action,
            "path": str(target.relative_to(workspace)),
            "bytes": len(data),
            "text": data[:65536].decode("utf-8", errors="replace"),
            "truncated": len(data) > 65536,
        }
    if action == "write_file":
        target = _safe(workspace, str(args.get("path") or ""))
        content = str(args.get("content") or "")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return {"action": action, "path": str(target.relative_to(workspace)), "bytes": len(content)}
    if action == "mkdir":
        target = _safe(workspace, str(args.get("path") or ""))
        target.mkdir(parents=True, exist_ok=True)
        return {"action": action, "path": str(target.relative_to(workspace))}
    if action == "run_command":
        if not allow_execute:
            raise AnalysisInputError(
                operation=action,
                message="run_command requires allow_execute=true",
                remediation_action="Enable command execution explicitly for this call.",
            )
        command = args.get("command")
        if not isinstance(command, list) or not command:
            raise AnalysisInputError(operation=action, message="command must be a non-empty list")
        completed = subprocess.run(
            [str(item) for item in command],
            cwd=str(workspace),
            capture_output=True,
            text=True,
            timeout=float(args.get("timeout") or 120),
        )
        return {
            "action": action,
            "exit_code": completed.returncode,
            "stdout": completed.stdout[-65536:],
            "stderr": completed.stderr[-65536:],
        }
    raise AnalysisInputError(operation=action, message=f"unsupported action: {action}")


def _check_task(workspace: Path, check: dict[str, Any]) -> dict[str, Any]:
    kind = str(check.get("kind") or "")
    path = _safe(workspace, str(check.get("path") or ""))
    if kind == "file_exists":
        passed = path.is_file()
        return {"kind": kind, "path": str(check["path"]), "passed": passed}
    if kind == "text_contains":
        passed = path.is_file() and str(check.get("text") or "") in path.read_text(
            encoding="utf-8", errors="replace"
        )
        return {"kind": kind, "path": str(check["path"]), "passed": passed}
    if kind == "file_sha256":
        import hashlib

        passed = path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == str(
            check.get("sha256") or ""
        )
        return {"kind": kind, "path": str(check["path"]), "passed": passed}
    return {"kind": kind, "path": check.get("path"), "passed": False, "error": "unknown check"}


def check_build_task(task: dict[str, Any], *, project: str | None = None) -> dict[str, Any]:
    state = _load(project)
    if not state:
        raise AnalysisInputError(operation="check_build_task", message="no build computer")
    workspace = _workspace(project, state)
    checks = task.get("checks") if isinstance(task, dict) else None
    if not isinstance(checks, list):
        raise AnalysisInputError(operation="check_build_task", message="task.checks must be a list")
    results = [_check_task(workspace, item) for item in checks if isinstance(item, dict)]
    passed = bool(results) and all(item["passed"] for item in results)
    state.setdefault("tasks", []).append({"task": task.get("name"), "passed": passed})
    _save(project, state)
    return {
        "task": task.get("name"),
        "passed": passed,
        "check_count": len(results),
        "checks": results,
    }


def measure_build_task(*, project: str | None = None, path: str | None = None) -> dict[str, Any]:
    state = _load(project)
    if not state:
        raise AnalysisInputError(operation="measure_build_task", message="no build computer")
    root = _workspace(project, state)
    target = _safe(root, path or ".")
    files = [item for item in target.rglob("*") if item.is_file()] if target.exists() else []
    return {
        "path": str(target.relative_to(root)),
        "file_count": len(files),
        "bytes": sum(item.stat().st_size for item in files),
        "elapsed_seconds": round(time.time() - float(state.get("started_at") or time.time()), 3),
    }


def record_build_consent(
    kind: str, value: str, *, project: str | None = None, note: str = ""
) -> dict[str, Any]:
    state = _load(project)
    if not state:
        raise AnalysisInputError(operation="record_build_consent", message="no build computer")
    state.setdefault("consent", {})[kind] = {"value": value, "note": note, "at": time.time()}
    _save(project, state)
    return {"kind": kind, "value": value, "recorded": True}


def export_build_environment(*, project: str | None = None) -> dict[str, Any]:
    state = _load(project)
    if not state:
        raise AnalysisInputError(operation="export_build_environment", message="no build computer")
    environment = {
        "REA_BUILD_COMPUTER": str(state.get("id")),
        "REA_BUILD_WORKSPACE": str(_workspace(project, state)),
        "REA_BUILD_STATUS": str(state.get("status")),
    }
    destination = _root(project) / ".rea" / "build-environment.json"
    destination.write_text(json.dumps(environment, indent=2) + "\n", encoding="utf-8")
    return {"path": str(destination), "environment": environment}


def mark_build_checkpoint(
    name: str, *, project: str | None = None, note: str = ""
) -> dict[str, Any]:
    state = _load(project)
    if not state:
        raise AnalysisInputError(operation="mark_build_checkpoint", message="no build computer")
    checkpoint = {"name": name, "note": note, "at": time.time()}
    state.setdefault("checkpoints", []).append(checkpoint)
    _save(project, state)
    return {"checkpoint": checkpoint, "checkpoint_count": len(state["checkpoints"])}


def start_build_capture(
    command: list[str],
    *,
    project: str | None = None,
    timeout: float = 300.0,
    allow_execute: bool = False,
) -> dict[str, Any]:
    if not allow_execute:
        raise AnalysisInputError(
            operation="start_build_capture",
            message="start_build_capture requires allow_execute=true",
        )
    state = _load(project)
    if not state or state.get("status") != "running":
        raise AnalysisInputError(
            operation="start_build_capture", message="no running build computer"
        )
    if not command:
        raise AnalysisInputError(operation="start_build_capture", message="command is empty")
    workspace = _workspace(project, state)
    capture_id = "cap_" + uuid.uuid4().hex[:12]
    stdout_path = _root(project) / ".rea" / f"{capture_id}.stdout"
    stderr_path = _root(project) / ".rea" / f"{capture_id}.stderr"
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stdout = stdout_path.open("w", encoding="utf-8")
    stderr = stderr_path.open("w", encoding="utf-8")
    try:
        process = subprocess.Popen(
            [str(item) for item in command],
            cwd=str(workspace),
            stdout=stdout,
            stderr=stderr,
            text=True,
        )
    finally:
        stdout.close()
        stderr.close()
    state["capture"] = {
        "id": capture_id,
        "pid": process.pid,
        "status": "running",
        "command": command,
        "stdout": str(stdout_path),
        "stderr": str(stderr_path),
        "started_at": time.time(),
        "timeout": timeout,
    }
    _save(project, state)
    return {"id": capture_id, "pid": process.pid, "status": "running"}


def _stop_capture(project: str | None, state: dict[str, Any]) -> dict[str, Any]:
    capture = state.get("capture") or {}
    pid = int(capture.get("pid") or 0)
    if pid:
        with contextlib.suppress(OSError):
            os.kill(pid, 15)
        waitpid = getattr(os, "waitpid", None)
        wnohang = getattr(os, "WNOHANG", 0)
        if waitpid is not None:
            with contextlib.suppress(OSError, ChildProcessError):
                waitpid(pid, wnohang)
    capture["status"] = "stopped"
    capture["stopped_at"] = time.time()
    state["capture"] = capture
    _save(project, state)
    return capture


def stop_build_capture(*, project: str | None = None) -> dict[str, Any]:
    state = _load(project)
    if not state:
        raise AnalysisInputError(operation="stop_build_capture", message="no build computer")
    capture = _stop_capture(project, state)
    stdout_path = Path(str(capture.get("stdout") or ""))
    stderr_path = Path(str(capture.get("stderr") or ""))
    return {
        "id": capture.get("id"),
        "status": capture.get("status"),
        "stdout": stdout_path.read_text(encoding="utf-8", errors="replace")[-65536:]
        if stdout_path.is_file()
        else "",
        "stderr": stderr_path.read_text(encoding="utf-8", errors="replace")[-65536:]
        if stderr_path.is_file()
        else "",
    }


__all__ = [
    "act_on_build_computer",
    "check_build_task",
    "close_build_computer",
    "export_build_environment",
    "mark_build_checkpoint",
    "measure_build_task",
    "record_build_consent",
    "start_build_capture",
    "start_build_computer",
    "stop_build_capture",
]

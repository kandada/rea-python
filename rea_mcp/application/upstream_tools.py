"""Small provider-neutral tools absorbed from upstream REA workflows."""

from __future__ import annotations

import json
import re
import time
import zipfile
from pathlib import Path
from typing import Any

from ..config.settings import AppConfig
from ..domain.analysis_error import AnalysisCapabilityUnavailableError, AnalysisInputError
from ..domain.binary_target import parse_binary_target
from ..providers.formats.io import open_target
from ..providers.formats.macho import parse_fat_macho
from ..tooling.registry import REGISTRY

_SKILL = Path(__file__).resolve().parents[1] / "data" / "skill.md"
_HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*$", re.MULTILINE)
_SLUG = re.compile(r"[^a-z0-9]+")


def discover_tools(
    *,
    query: str | None = None,
    toolset: str | None = None,
    access: str | None = None,
    offset: int = 0,
    limit: int = 100,
) -> dict[str, Any]:
    needle = (query or "").lower()
    rows = []
    for tool in REGISTRY.all():
        if toolset and tool.toolset != toolset:
            continue
        if access and tool.access != access:
            continue
        haystack = f"{tool.id} {tool.title} {tool.summary}".lower()
        if needle and needle not in haystack:
            continue
        rows.append(
            {
                "id": tool.id,
                "title": tool.title,
                "toolset": tool.toolset,
                "summary": tool.summary,
                "effects": list(tool.effects),
                "access": tool.access,
                "status": tool.status,
                "cli_name": tool.cli_name,
            }
        )
    start = min(max(0, offset), len(rows))
    page = rows[start : start + max(1, min(limit, 1000))]
    return {
        "count": len(rows),
        "offset": start,
        "next_offset": start + len(page) if start + len(page) < len(rows) else None,
        "tools": page,
    }


def _settings_file(project: str | None) -> Path:
    from .evidence_store import discover_store

    return discover_store(project=project).root / ".rea" / "settings.json"


def _settings_values(project: str | None = None) -> dict[str, Any]:
    config = AppConfig()
    values = {
        "analysis_provider": config.analysis_provider,
        "log_level": config.effective_log_level,
        "mcp_max_response_bytes": config.mcp_max_response_bytes,
        "mcp_compact_budget_bytes": config.mcp_compact_budget_bytes,
        "mcp_client": config.mcp_client,
        "input_schema_profile": config.effective_input_schema_profile,
        "output_schema_profile": config.effective_output_schema_profile,
        "mcp_toolset": config.mcp_toolset,
        "mcp_available_only": config.mcp_available_only,
        "mcp_clean_room": config.mcp_clean_room,
    }
    path = _settings_file(project)
    if path.is_file():
        try:
            stored = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            stored = {}
        if isinstance(stored, dict):
            values.update({key: value for key, value in stored.items() if key in values})
    return values


def inspect_analysis_settings(project: str | None = None) -> dict[str, Any]:
    return _settings_values(project)


def update_analysis_settings(
    updates: dict[str, Any], *, project: str | None = None
) -> dict[str, Any]:
    allowed = set(_settings_values(project))
    unknown = sorted(set(updates) - allowed)
    if unknown:
        raise AnalysisInputError(
            operation="update_analysis_settings",
            message=f"unknown settings: {', '.join(unknown)}",
        )
    current = _settings_values(project)
    for key, value in updates.items():
        if key in ("mcp_max_response_bytes", "mcp_compact_budget_bytes") and (
            not isinstance(value, int) or value < 1024
        ):
            raise AnalysisInputError(
                operation="update_analysis_settings",
                message=f"{key} must be an integer >= 1024",
            )
        if key in ("mcp_available_only", "mcp_clean_room") and not isinstance(value, bool):
            raise AnalysisInputError(
                operation="update_analysis_settings", message=f"{key} must be boolean"
            )
        if key not in (
            "mcp_max_response_bytes",
            "mcp_compact_budget_bytes",
            "mcp_available_only",
            "mcp_clean_room",
        ) and not isinstance(value, str):
            raise AnalysisInputError(
                operation="update_analysis_settings", message=f"{key} must be a string"
            )
        current[key] = value
    path = _settings_file(project)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(current, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {"path": str(path), "settings": current, "updated": sorted(updates)}


def reset_investigation(*, project: str | None = None, confirm: bool = False) -> dict[str, Any]:
    if not confirm:
        raise AnalysisInputError(
            operation="reset_investigation",
            message="reset_investigation requires confirm=true",
            remediation_action="Pass confirm=true to remove the sidecar Evidence ledger.",
        )
    from .evidence_store import discover_store

    store = discover_store(project=project)
    removed = False
    if store.path.is_file():
        store.path.unlink()
        removed = True
    return {
        "project": None if store.project is None else str(store.project),
        "store": str(store.path),
        "removed": removed,
    }


def _sections() -> list[dict[str, Any]]:
    if not _SKILL.is_file():
        return []
    text = _SKILL.read_text(encoding="utf-8", errors="replace")
    matches = list(_HEADING.finditer(text))
    sections = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        heading = match.group(2).strip()
        slug = _SLUG.sub("-", heading.lower()).strip("-") or "section"
        sections.append(
            {
                "id": f"{slug}-{index + 1}",
                "heading": heading,
                "level": len(match.group(1)),
                "content": text[match.start() : end].strip(),
            }
        )
    return sections


def search_guidance(query: str, *, offset: int = 0, limit: int = 10) -> dict[str, Any]:
    words = [word for word in re.split(r"\W+", query.lower()) if word]
    rows = []
    for section in _sections():
        haystack = (section["heading"] + "\n" + section["content"]).lower()
        if words and not all(word in haystack for word in words):
            continue
        score = sum(haystack.count(word) for word in words)
        rows.append(
            {
                "id": section["id"],
                "heading": section["heading"],
                "level": section["level"],
                "score": score,
                "preview": section["content"][:300],
            }
        )
    rows.sort(key=lambda item: (-item["score"], item["heading"]))
    start = min(max(0, offset), len(rows))
    page = rows[start : start + max(1, min(limit, 100))]
    return {
        "query": query,
        "count": len(rows),
        "offset": start,
        "next_offset": start + len(page) if start + len(page) < len(rows) else None,
        "sections": page,
    }


def read_guidance_section(section_id: str) -> dict[str, Any]:
    section = next((item for item in _sections() if item["id"] == section_id), None)
    if section is None:
        raise AnalysisInputError(
            operation="read_guidance_section", message=f"guidance section not found: {section_id}"
        )
    return section


def list_architectures(path: str) -> dict[str, Any]:
    parsed = parse_binary_target(path)
    if not parsed.ok:
        raise parsed.error
    target = parsed.value
    with open_target(target.path) as data:
        slices = parse_fat_macho(data)
    if slices:
        return {
            "path": target.path,
            "format": "mach-o-universal",
            "architectures": [arch for arch, _ in slices],
            "slice_count": len(slices),
        }
    return {
        "path": target.path,
        "format": target.format,
        "architecture": target.architecture,
        "architectures": list(target.available_architectures),
        "slice_count": 1,
    }


def decompile_all(
    session: Any,
    *,
    limit: int = 20,
    max_bytes_per_function: int = 64_000,
) -> dict[str, Any]:
    listing = session.execute("list_procedures", {})
    if not listing.ok:
        raise listing.error
    result = listing.value.normalized_result or {}
    rows = result.get("procedures") if isinstance(result, dict) else result
    if isinstance(rows, dict):
        rows = rows.get("functions") or rows.get("procedures") or []
    names = [
        str(item.get("name"))
        for item in (rows or [])
        if isinstance(item, dict) and item.get("name")
    ][: max(1, min(limit, 100))]
    functions = []
    for name in names:
        decompiled = session.execute(
            "decompile", {"function": name, "max_bytes": max_bytes_per_function}
        )
        functions.append(
            {
                "function": name,
                "pseudocode": (
                    (decompiled.value.normalized_result or {}).get("pseudocode")
                    if decompiled.ok
                    else None
                ),
                "error": None if decompiled.ok else decompiled.error.message,
            }
        )
    return {"function_count": len(functions), "functions": functions}


def search_instructions(path: str, query: str, *, limit: int = 100) -> dict[str, Any]:
    source = Path(path).expanduser()
    if not source.is_file():
        raise AnalysisInputError(operation="search_instructions", message=f"Not found: {path}")
    text = source.read_text(encoding="utf-8", errors="replace")
    needle = query.lower()
    rows = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if needle in line.lower():
            rows.append({"line": line_number, "text": line[:500]})
            if len(rows) >= max(1, min(limit, 10000)):
                break
    return {"path": str(source), "query": query, "count": len(rows), "matches": rows}


def define_native_data_types(
    definitions: list[dict[str, Any]], *, project: str | None = None
) -> dict[str, Any]:
    if not isinstance(definitions, list) or not definitions:
        raise AnalysisInputError(
            operation="define_native_data_types", message="definitions must be a non-empty list"
        )
    normalized = []
    for item in definitions:
        if not isinstance(item, dict) or not item.get("name") or not item.get("kind"):
            raise AnalysisInputError(
                operation="define_native_data_types",
                message="each definition needs name and kind",
            )
        normalized.append(
            {
                "name": str(item["name"]),
                "kind": str(item["kind"]),
                "members": item.get("members") or [],
            }
        )
    from .evidence_store import discover_store

    root = discover_store(project=project).root
    destination = root / ".rea" / "native-data-types.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    existing: list[dict[str, Any]] = []
    if destination.is_file():
        try:
            payload = json.loads(destination.read_text(encoding="utf-8"))
            if isinstance(payload, list):
                existing = [item for item in payload if isinstance(item, dict)]
        except ValueError:
            existing = []
    by_name: dict[str, Any] = {str(item.get("name")): item for item in existing}
    by_name.update({str(item["name"]): item for item in normalized})
    destination.write_text(
        json.dumps(list(by_name.values()), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return {"path": str(destination), "defined_count": len(normalized), "total_count": len(by_name)}


def sample_windows_process(
    pid: int, *, duration: float = 1.0, interval: float = 0.2
) -> dict[str, Any]:
    from ..providers.external import optional_import

    psutil = optional_import("psutil")
    if psutil is None:
        raise AnalysisCapabilityUnavailableError(
            message="psutil is required for process sampling",
            provider_id="upstream7",
            operation="sample_windows_process",
            reason="provider_unavailable",
            remediation_action="Install the optional 'psutil' package.",
        )
    process = psutil.Process(pid)
    samples = []
    deadline = time.monotonic() + max(0.0, min(duration, 300.0))
    while True:
        memory = process.memory_info().rss
        sample = {
            "timestamp": time.time(),
            "cpu_percent": process.cpu_percent(interval=None),
            "rss_bytes": memory,
            "threads": process.num_threads(),
        }
        if hasattr(process, "num_handles"):
            sample["handles"] = process.num_handles()
        samples.append(sample)
        if time.monotonic() >= deadline:
            break
        time.sleep(max(0.05, min(interval, 60.0)))
    return {"pid": pid, "sample_count": len(samples), "samples": samples}


def export_environment_bundle(
    manifest: str,
    evidence: str,
    directory: str,
    *,
    name: str | None = None,
    package_tarball: str | None = None,
) -> dict[str, Any]:
    from .environment.bundle import write_environment_bundle
    from .environment.workflow import prepare_environment

    package = (
        {"kind": "tarball", "path": package_tarball}
        if package_tarball
        else {"kind": "registry", "specifier": "rea-agents"}
    )
    prepared = prepare_environment(
        json.loads(Path(manifest).read_text(encoding="utf-8")),
        json.loads(Path(evidence).read_text(encoding="utf-8")),
        name=name,
        package_source=package,
    )
    if not prepared.ok:
        raise prepared.error
    written = write_environment_bundle(
        prepared.value.bundle,
        directory,
        manifest_bytes=Path(manifest).read_bytes(),
        evidence_bytes=Path(evidence).read_bytes(),
        package_tarball=package_tarball,
    )
    if not written.ok:
        raise written.error
    return {
        "status": "exported",
        "directory": str(Path(directory).expanduser()),
        "name": prepared.value.bundle.name,
        "tool_count": prepared.value.bundle.tool_count,
        "state": prepared.value.bundle.state,
        "files": written.value,
    }


def inspect_api_contract(path: str) -> dict[str, Any]:
    source = Path(path).expanduser()
    if not source.is_file():
        if not source.is_dir():
            raise AnalysisInputError(operation="inspect_api_contract", message=f"Not found: {path}")
        candidates = [
            item
            for item in sorted(source.rglob("*"))
            if item.is_file() and item.suffix.lower() in (".json", ".graphql", ".gql")
        ]
        source = candidates[0] if candidates else source / "openapi.json"
        if not source.is_file():
            raise AnalysisInputError(
                operation="inspect_api_contract", message="No JSON/GraphQL contract was found"
            )
    text = source.read_text(encoding="utf-8", errors="replace")
    if source.suffix.lower() in (".graphql", ".gql"):
        types = re.findall(r"\b(?:type|input|enum|interface)\s+([A-Za-z_]\w*)", text)
        operations = re.findall(r"^\s*([A-Za-z_]\w*)\s*(?:\([^)]*\))?\s*:", text, re.MULTILINE)
        return {
            "format": "graphql",
            "path": str(source),
            "types": types[:1000],
            "operation_count": len(operations),
            "operations": operations[:1000],
        }
    try:
        document = json.loads(text)
    except ValueError as cause:
        raise AnalysisInputError(
            operation="inspect_api_contract", message=f"invalid JSON contract: {cause}"
        ) from cause
    if not isinstance(document, dict):
        raise AnalysisInputError(
            operation="inspect_api_contract", message="contract is not an object"
        )
    endpoints = []
    for route, item in (document.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, operation in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "options", "head"):
                continue
            if not isinstance(operation, dict):
                operation = {}
            endpoints.append(
                {
                    "path": route,
                    "method": method.upper(),
                    "operation_id": operation.get("operationId"),
                    "summary": operation.get("summary"),
                    "tags": operation.get("tags") or [],
                }
            )
    return {
        "format": "openapi" if "openapi" in document else "swagger",
        "path": str(source),
        "title": (document.get("info") or {}).get("title"),
        "version": (document.get("info") or {}).get("version"),
        "endpoint_count": len(endpoints),
        "endpoints": endpoints[:2000],
    }


def inspect_maven_gradle_metadata(path: str) -> dict[str, Any]:
    source = Path(path).expanduser()
    if not source.is_file():
        raise AnalysisInputError(
            operation="inspect_maven_gradle_metadata", message=f"Not found: {path}"
        )
    text = source.read_text(encoding="utf-8", errors="replace")
    name = source.name.lower()
    if name.endswith(".xml") or "<project" in text:
        import xml.etree.ElementTree as ET

        try:
            root = ET.fromstring(text)
        except ET.ParseError as cause:
            raise AnalysisInputError(
                operation="inspect_maven_gradle_metadata", message=str(cause)
            ) from cause

        def local(element: Any) -> str:
            return str(element.tag).rsplit("}", 1)[-1]

        def first(tag: str) -> str | None:
            for element in root.iter():
                if local(element) == tag and element.text and element.text.strip():
                    return element.text.strip()
            return None

        dependencies = []
        for element in root.iter():
            if local(element) != "dependency":
                continue
            row = {local(child): (child.text or "").strip() for child in element}
            dependencies.append(row)
        return {
            "format": "maven",
            "path": str(source),
            "group_id": first("groupId"),
            "artifact_id": first("artifactId"),
            "version": first("version"),
            "packaging": first("packaging"),
            "dependency_count": len(dependencies),
            "dependencies": dependencies[:1000],
        }
    dependencies = [
        {"notation": match.group(1).strip()}
        for match in re.finditer(
            r"\b(?:implementation|api|compileOnly|runtimeOnly)\s+[\"']([^\"']+)", text
        )
    ]
    return {
        "format": "gradle",
        "path": str(source),
        "dependency_count": len(dependencies),
        "dependencies": dependencies[:1000],
        "plugins": re.findall(r"\bid\s*\(\s*[\"']([^\"']+)", text)[:200],
    }


def inspect_playwright_trace(path: str) -> dict[str, Any]:
    source = Path(path).expanduser()
    if not source.is_file():
        raise AnalysisInputError(operation="inspect_playwright_trace", message=f"Not found: {path}")
    with zipfile.ZipFile(source) as archive:
        names = archive.namelist()
        action_types: dict[str, int] = {}
        errors = []
        test_titles = []
        network_count = 0
        for name in names:
            if name == "trace.trace":
                for line in archive.read(name).decode("utf-8", errors="replace").splitlines():
                    try:
                        item = json.loads(line)
                    except ValueError:
                        continue
                    if item.get("type") == "before":
                        action_types[str(item.get("apiName") or "unknown")] = (
                            action_types.get(str(item.get("apiName") or "unknown"), 0) + 1
                        )
                    if item.get("type") == "error" or item.get("error"):
                        errors.append(str(item.get("error") or item.get("message"))[:1000])
                    if item.get("type") == "test" and item.get("title"):
                        test_titles.append(str(item["title"])[:500])
            elif name == "trace.network":
                network_count += sum(1 for line in archive.read(name).splitlines() if line.strip())
    return {
        "format": "playwright-trace",
        "path": str(source),
        "entry_count": len(names),
        "action_count": sum(action_types.values()),
        "action_types": dict(sorted(action_types.items())),
        "test_titles": test_titles[:200],
        "network_event_count": network_count,
        "error_count": len(errors),
        "errors": errors[:100],
        "limitations": (
            "Trace JSONL is inventoried; screenshots and attachments are not decoded.",
        ),
    }


__all__ = [
    "decompile_all",
    "define_native_data_types",
    "discover_tools",
    "export_environment_bundle",
    "inspect_analysis_settings",
    "inspect_api_contract",
    "inspect_maven_gradle_metadata",
    "inspect_playwright_trace",
    "list_architectures",
    "read_guidance_section",
    "reset_investigation",
    "sample_windows_process",
    "search_guidance",
    "search_instructions",
    "update_analysis_settings",
]

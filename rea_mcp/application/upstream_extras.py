"""Additional provider-neutral workflows from upstream REA 6.10."""

from __future__ import annotations

import json
import plistlib
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from ..domain.analysis_error import AnalysisInputError
from ..domain.binary_target import parse_binary_target
from ..providers.formats.elf import parse_elf
from ..providers.formats.io import open_target
from ..providers.formats.macho import parse_macho

_WORKFLOWS = (
    {
        "id": "triage",
        "title": "Target triage",
        "steps": ["triage", "inspect_artifact", "inspect_binary_layout"],
    },
    {
        "id": "native",
        "title": "Native investigation",
        "steps": ["list_procedures", "decompile", "xrefs", "trace_feature"],
    },
    {
        "id": "javascript",
        "title": "JavaScript/Electron investigation",
        "steps": [
            "analyze_javascript_application",
            "inspect_javascript_dataflow",
            "inspect_javascript_routes",
            "trace_javascript_semantics",
        ],
    },
    {
        "id": "android",
        "title": "Android investigation",
        "steps": ["inspect_android_package", "search_android_classes", "decompile_android_class"],
    },
    {
        "id": "project",
        "title": "Evidence project",
        "steps": ["project_create", "record_unknown", "evidence_list", "project_show"],
    },
)


def guided_workflows() -> dict[str, Any]:
    return {"workflow_count": len(_WORKFLOWS), "workflows": list(_WORKFLOWS)}


def _endpoint_values(value: Any, key: str = "") -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for child_key, child in value.items():
            found.update(_endpoint_values(child, str(child_key)))
    elif isinstance(value, list):
        for child in value:
            found.update(_endpoint_values(child, key))
    elif isinstance(value, str):
        lowered = key.lower()
        if any(
            token in lowered for token in ("url", "route", "endpoint", "path")
        ) and value.startswith(("/", "http://", "https://")):
            found.add(value)
    return found


def compare_static_and_observed_endpoints(static: str, observed: str) -> dict[str, Any]:
    static_values = _endpoint_values(json.loads(Path(static).read_text(encoding="utf-8")))
    observed_values = _endpoint_values(json.loads(Path(observed).read_text(encoding="utf-8")))
    return {
        "static_count": len(static_values),
        "observed_count": len(observed_values),
        "matched": sorted(static_values & observed_values),
        "static_only": sorted(static_values - observed_values),
        "observed_only": sorted(observed_values - static_values),
    }


_EXPOSURE_PATTERNS = (
    ("source-map", "high", re.compile(r"sourceMappingURL=")),
    ("devtools", "high", re.compile(r"\b(?:openDevTools|devTools\s*:\s*true)\b")),
    ("context-isolation-off", "high", re.compile(r"contextIsolation\s*:\s*false")),
    ("node-integration", "high", re.compile(r"nodeIntegration\s*:\s*true")),
    ("private-key", "critical", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("development-mode", "medium", re.compile(r"NODE_ENV[^\n]{0,40}development")),
    ("remote-module", "medium", re.compile(r"enableRemoteModule\s*:\s*true")),
)


def audit_release_exposure(path: str) -> dict[str, Any]:
    from ..providers.javascript import _read_asar_sources, _read_directory_sources

    source = Path(path).expanduser()
    if source.is_dir():
        sources = _read_directory_sources(source)
    elif source.suffix.lower() == ".asar":
        sources, _integrity = _read_asar_sources(source)
    elif source.is_file():
        sources = {source.name: source.read_text(encoding="utf-8", errors="replace")}
    else:
        raise AnalysisInputError(operation="audit_release_exposure", message=f"Not found: {path}")
    findings = []
    for name, text in sources.items():
        for line_number, line in enumerate(text.splitlines(), 1):
            for kind, severity, pattern in _EXPOSURE_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        {
                            "path": name,
                            "line": line_number,
                            "kind": kind,
                            "severity": severity,
                            "snippet": line.strip()[:200],
                        }
                    )
    return {
        "path": str(source),
        "file_count": len(sources),
        "finding_count": len(findings),
        "severity": (
            "critical"
            if any(item["severity"] == "critical" for item in findings)
            else "high"
            if any(item["severity"] == "high" for item in findings)
            else "medium"
            if findings
            else "none"
        ),
        "findings": findings[:1000],
        "limitations": ("Static exposure signatures only; runtime build flags are not evaluated.",),
    }


def inspect_kernel_build_config(path: str) -> dict[str, Any]:
    source = Path(path).expanduser()
    if not source.is_file():
        raise AnalysisInputError(
            operation="inspect_kernel_build_config", message=f"Not found: {path}"
        )
    entries: list[dict[str, Any]] = []
    for line in source.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if stripped.startswith("# CONFIG_") and stripped.endswith(" is not set"):
            key = stripped[2:].split(" is not set", 1)[0]
            entries.append({"key": key, "value": None, "enabled": False})
        elif stripped.startswith("CONFIG_") and "=" in stripped:
            key, value = stripped.split("=", 1)
            entries.append({"key": key, "value": value, "enabled": value != "n"})
        if len(entries) >= 20000:
            break
    return {
        "path": str(source),
        "config_count": len(entries),
        "enabled_count": sum(1 for item in entries if item["enabled"]),
        "disabled_count": sum(1 for item in entries if not item["enabled"]),
        "configs": entries[:5000],
    }


def decode_interface_builder(path: str) -> dict[str, Any]:
    source = Path(path).expanduser()
    if not source.is_file():
        raise AnalysisInputError(operation="decode_interface_builder", message=f"Not found: {path}")
    raw = source.read_bytes()
    if raw.startswith(b"bplist"):
        document = plistlib.loads(raw)
        classes: list[str] = []
        identifiers: list[str] = []

        def walk(value: Any) -> None:
            if isinstance(value, dict):
                if isinstance(value.get("customClass"), str):
                    classes.append(value["customClass"])
                if isinstance(value.get("identifier"), str):
                    identifiers.append(value["identifier"])
                for child in value.values():
                    walk(child)
            elif isinstance(value, list):
                for child in value:
                    walk(child)

        walk(document)
        return {
            "format": "interface-builder",
            "encoding": "binary-plist",
            "path": str(source),
            "classes": sorted(set(classes))[:1000],
            "identifiers": sorted(set(identifiers))[:1000],
        }
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as cause:
        raise AnalysisInputError(
            operation="decode_interface_builder", message=str(cause)
        ) from cause
    classes = sorted(
        {
            element.attrib["customClass"]
            for element in root.iter()
            if element.attrib.get("customClass")
        }
    )
    identifiers = sorted(
        {
            element.attrib["identifier"]
            for element in root.iter()
            if element.attrib.get("identifier")
        }
    )
    return {
        "format": "interface-builder",
        "encoding": "xml",
        "path": str(source),
        "classes": classes[:1000],
        "identifiers": identifiers[:1000],
    }


def inspect_android_jni_bindings(path: str) -> dict[str, Any]:
    source = Path(path).expanduser()
    if not source.is_file() or not zipfile.is_zipfile(source):
        raise AnalysisInputError(
            operation="inspect_android_jni_bindings", message="requires an APK/ZIP file"
        )
    libraries = []
    with zipfile.ZipFile(source) as archive:
        for name in archive.namelist():
            if not name.endswith(".so") or "/lib/" not in f"/{name}":
                continue
            payload = archive.read(name)
            info = parse_elf(payload)
            symbols = [
                item for item in (info.symbol_names if info else []) if item.startswith("Java_")
            ][:200]
            libraries.append(
                {
                    "path": name,
                    "architecture": (info.architecture if info else None),
                    "binding_count": len(symbols),
                    "bindings": symbols,
                }
            )
    return {
        "format": "android-jni-bindings",
        "path": str(source),
        "library_count": len(libraries),
        "binding_count": sum(item["binding_count"] for item in libraries),
        "libraries": libraries[:200],
    }


def inspect_native_initializers(path: str) -> dict[str, Any]:
    parsed = parse_binary_target(path)
    if not parsed.ok:
        raise parsed.error
    target = parsed.value
    with open_target(target.path) as data:
        if target.format == "elf":
            info = parse_elf(data)
            if info is None:
                raise AnalysisInputError(operation="inspect_native_initializers", message="not ELF")
            names = (".preinit_array", ".init_array", ".fini_array")
            return {
                "format": "elf",
                "architecture": info.architecture,
                "initializers": [
                    {"section": item.name, "size": item.size}
                    for item in info.sections
                    if item.name in names
                ],
            }
        if target.format in ("mach-o", "mach-o-universal"):
            macho_info = parse_macho(data)
            return {
                "format": "mach-o",
                "architecture": macho_info.architecture if macho_info else None,
                "initializers": [
                    {"kind": "section", "name": section.name}
                    for section in (macho_info.sections if macho_info else [])
                    if section.name in ("__mod_init_func", "__mod_term_func")
                ],
            }
    raise AnalysisInputError(
        operation="inspect_native_initializers", message="requires ELF or Mach-O"
    )


def open_bundle_resources(path: str) -> dict[str, Any]:
    root = Path(path).expanduser()
    if not root.is_dir():
        raise AnalysisInputError(operation="open_bundle_resources", message=f"Not found: {path}")
    resources = [
        {"path": item.relative_to(root).as_posix(), "size": item.stat().st_size}
        for item in sorted(root.rglob("*"))
        if item.is_file()
    ]
    return {
        "path": str(root),
        "resource_count": len(resources),
        "resources": resources[:2000],
    }


__all__ = [
    "audit_release_exposure",
    "compare_static_and_observed_endpoints",
    "decode_interface_builder",
    "guided_workflows",
    "inspect_android_jni_bindings",
    "inspect_kernel_build_config",
    "inspect_native_initializers",
    "open_bundle_resources",
]

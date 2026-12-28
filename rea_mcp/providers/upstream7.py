"""Pure-Python readers absorbed from upstream REA 7.x value updates."""

from __future__ import annotations

import re
import struct
import zipfile
from pathlib import Path
from typing import Any, Literal

from ..domain.analysis_error import AnalysisError, AnalysisInputError
from ..domain.analysis_profile import AnalysisProfile, ProviderIdentity
from ..domain.binary_target import BinaryTarget
from ..domain.result import Result, err, ok
from .base import AnalysisExecution, AnalysisProvider, CapabilityDescriptor, CapabilityEffects
from .formats.elf import parse_elf
from .formats.macho import parse_macho
from .formats.pe import parse_pe
from .registry import TargetSupport

_PROVIDER = ProviderIdentity(id="upstream7", name="REA-Python upstream 7.x readers", version="1")
_OPERATIONS = (
    "inspect_file_strings",
    "identify_native_toolchain",
    "inspect_cargo_manifest",
    "inspect_python_wheel",
    "inspect_uniffi_library",
    "inspect_firmware_architecture_candidates",
    "inspect_firmware_vector_table",
)
_STRING_RE = re.compile(rb"[\x20-\x7e]{4,}")
_TOOLCHAIN_PATTERNS = (
    ("go", ("go1.", "Go build ID", "runtime.main")),
    ("rust", ("rustc", "rustc version", "cargo", "core::panicking")),
    ("nim", ("NimMain", "nimFrame", "Nim")),
    ("zig", ("zig", "Zig")),
    ("haskell", ("GHC", "base-", "stg_")),
    ("ocaml", ("caml_", "OCaml")),
    ("d", ("_Dmain", "DMD", "ldc2")),
)


class Upstream7Provider(AnalysisProvider):
    def identity(self) -> ProviderIdentity:
        return _PROVIDER

    def capabilities(self) -> tuple[CapabilityDescriptor, ...]:
        return tuple(
            CapabilityDescriptor(
                operation=operation,
                provider=_PROVIDER,
                effects=CapabilityEffects(),
                limitations=("Static bounded reader; no target execution.",),
            )
            for operation in _OPERATIONS
        )

    def supports(self, target: BinaryTarget) -> TargetSupport:
        return TargetSupport("supported")

    def analyze(
        self,
        operation: str,
        target: BinaryTarget,
        parameters: dict[str, Any],
        profile: AnalysisProfile | None,
    ) -> Result[AnalysisExecution, AnalysisError]:
        del profile
        if operation not in _OPERATIONS:
            return err(
                AnalysisInputError(
                    operation=operation, message=f"unsupported operation {operation}"
                )
            )
        path = Path(target.path)
        try:
            if operation == "inspect_file_strings":
                result = _file_strings(path, parameters)
            elif operation == "identify_native_toolchain":
                result = _toolchain(path)
            elif operation == "inspect_cargo_manifest":
                result = _cargo(path)
            elif operation == "inspect_python_wheel":
                result = _wheel(path)
            elif operation == "inspect_uniffi_library":
                result = _uniffi(path)
            elif operation == "inspect_firmware_architecture_candidates":
                result = _firmware_arch(path)
            else:
                result = _firmware_vectors(path, parameters)
        except (OSError, ValueError, zipfile.BadZipFile, struct.error) as cause:
            return err(AnalysisInputError(operation=operation, message=str(cause)))
        return ok(AnalysisExecution(result=result, provider=_PROVIDER))


def _file_strings(path: Path, parameters: dict[str, Any]) -> dict[str, Any]:
    data = path.read_bytes()[: 64 * 1024 * 1024]
    minimum = max(4, min(int(parameters.get("min_length") or 4), 256))
    limit = max(1, min(int(parameters.get("limit") or 200), 10000))
    rows = []
    for match in _STRING_RE.finditer(data):
        raw = match.group(0)
        if len(raw) < minimum:
            continue
        rows.append(
            {
                "offset": match.start(),
                "length": len(raw),
                "text": raw[:1000].decode("ascii", errors="replace"),
            }
        )
        if len(rows) >= limit:
            break
    return {
        "format": "file-strings",
        "path": str(path),
        "bytes_scanned": len(data),
        "string_count": len(rows),
        "truncated": len(rows) >= limit,
        "strings": rows,
    }


def _binary_strings(path: Path) -> bytes:
    return path.read_bytes()[: 64 * 1024 * 1024]


def _toolchain(path: Path) -> dict[str, Any]:
    data = _binary_strings(path)
    found: list[dict[str, Any]] = []
    for name, needles in _TOOLCHAIN_PATTERNS:
        hits = [needle for needle in needles if needle.encode() in data]
        if hits:
            found.append({"toolchain": name, "evidence": hits, "score": len(hits)})
    found.sort(key=lambda item: (-item["score"], item["toolchain"]))
    return {
        "format": "native-toolchain",
        "path": str(path),
        "candidates": found,
        "toolchain": found[0]["toolchain"] if found else None,
        "limitations": ("String/symbol heuristics only; stripped binaries can be misclassified.",),
    }


def _cargo(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    name = re.search(r"(?m)^\s*name\s*=\s*[\"']([^\"']+)", text)
    version = re.search(r"(?m)^\s*version\s*=\s*[\"']([^\"']+)", text)
    dependencies = []
    section = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped.strip("[]").strip()
            continue
        if section == "dependencies" and "=" in stripped and not stripped.startswith("#"):
            key, value = stripped.split("=", 1)
            dependencies.append({"name": key.strip().strip('"'), "spec": value.strip()})
    return {
        "format": "cargo-manifest",
        "path": str(path),
        "name": name.group(1) if name else None,
        "version": version.group(1) if version else None,
        "dependency_count": len(dependencies),
        "dependencies": dependencies,
    }


def _wheel(path: Path) -> dict[str, Any]:
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        metadata_name = next((item for item in names if item.endswith(".dist-info/METADATA")), None)
        record_name = next((item for item in names if item.endswith(".dist-info/RECORD")), None)
        metadata: dict[str, Any] = {"requires_dist": []}
        if metadata_name:
            for line in archive.read(metadata_name).decode("utf-8", errors="replace").splitlines():
                if ": " in line and not line.startswith(" "):
                    key, value = line.split(": ", 1)
                    if key == "Requires-Dist":
                        metadata["requires_dist"].append(value)
                    elif key in ("Name", "Version", "Summary", "Requires-Python"):
                        metadata[key.lower().replace("-", "_")] = value
        record_entries = {}
        if record_name:
            for line in archive.read(record_name).decode("utf-8", errors="replace").splitlines():
                parts = line.split(",")
                if parts and parts[0]:
                    record_entries[parts[0]] = parts[1] if len(parts) > 1 else ""
        missing = sorted(set(names) - set(record_entries) - {record_name}) if record_entries else []
        extra = sorted(set(record_entries) - set(names)) if record_entries else []
        return {
            "format": "python-wheel",
            "path": str(path),
            "name": metadata.get("name"),
            "version": metadata.get("version"),
            "requires_python": metadata.get("requires_python"),
            "requires_dist": metadata.get("requires_dist", [])[:500],
            "entry_count": len(names),
            "record_entry_count": len(record_entries),
            "unrecorded_files": missing[:200],
            "missing_files": extra[:200],
        }


def _uniffi(path: Path) -> dict[str, Any]:
    data = _binary_strings(path)
    symbols: list[str] = []
    elf = parse_elf(data)
    if elf:
        symbols.extend(elf.symbol_names)
    macho = parse_macho(data)
    if macho:
        symbols.extend(macho.symbols)
        symbols.extend(macho.exports)
    pe = parse_pe(data)
    if pe:
        # PE export names are not present in the shared parser; use string scan.
        pass
    if not symbols:
        symbols = [
            item.decode("ascii", errors="replace")
            for item in re.findall(rb"[A-Za-z_][A-Za-z0-9_]{3,}", data[: 8 * 1024 * 1024])
        ][:5000]
    unique = sorted(
        {item for item in symbols if "uniffi" in item.lower() or item.startswith("ffi_")}
    )
    return {
        "format": "uniffi-library",
        "path": str(path),
        "candidate_count": len(unique),
        "candidates": unique[:1000],
        "limitations": ("Export-name heuristics only; no UniFFI metadata decoding.",),
    }


def _firmware_arch(path: Path) -> dict[str, Any]:
    data = _binary_strings(path)
    patterns = {
        "arm": (b"\x00\x00\x00\xea", b"\x1f\x00\x00\xeb"),
        "riscv": (b"\x13\x00\x00\x00", b"\x67\x80\x00\x00"),
        "x86": (b"\x55\x48\x89\xe5", b"\x55\x89\xe5"),
        "mips": (b"\x00\x40\x00\x00", b"\x27\xbd\xff\xe0"),
        "powerpc": (b"\x94\x21\xff\xf8", b"\x7c\x08\x02\xa6"),
    }
    candidates: list[dict[str, Any]] = [
        {"architecture": name, "score": sum(data.count(token) for token in tokens)}
        for name, tokens in patterns.items()
    ]
    candidates = [item for item in candidates if item["score"] > 0]
    candidates.sort(key=lambda item: (-item["score"], item["architecture"]))
    return {
        "format": "firmware-architecture-candidates",
        "path": str(path),
        "file_size": len(data),
        "candidates": candidates,
        "limitations": ("Byte-pattern ranking only; no instruction decoding.",),
    }


def _firmware_vectors(path: Path, parameters: dict[str, Any]) -> dict[str, Any]:
    data = _binary_strings(path)
    endian: Literal["little", "big"] = (
        "big" if str(parameters.get("endian") or "little") == "big" else "little"
    )
    count = min(256, max(1, int(parameters.get("entries") or 64)))
    words = [
        int.from_bytes(data[index * 4 : index * 4 + 4], endian)
        for index in range(min(count, len(data) // 4))
    ]
    candidates = [
        {"index": index, "address": hex(value)}
        for index, value in enumerate(words)
        if value not in (0, 0xFFFFFFFF) and value % 4 == 0 and value > 0x100
    ][:64]
    return {
        "format": "firmware-vector-table",
        "path": str(path),
        "endian": endian,
        "word_count": len(words),
        "candidate_count": len(candidates),
        "candidates": candidates,
        "limitations": (
            "Candidate table entries are address-shaped words, not decoded exception vectors.",
        ),
    }


__all__ = ["Upstream7Provider"]

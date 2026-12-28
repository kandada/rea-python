"""Remaining upstream 7.x static readers (bounded heuristics)."""

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path
from typing import Any

from ..domain.analysis_error import AnalysisError, AnalysisInputError
from ..domain.analysis_profile import ProviderIdentity
from ..domain.binary_target import BinaryTarget
from ..domain.result import Result, err, ok
from .base import AnalysisExecution, AnalysisProvider, CapabilityDescriptor, CapabilityEffects
from .registry import TargetSupport

_PROVIDER = ProviderIdentity(
    id="upstream7-remaining", name="REA-Python upstream 7.x remaining", version="1"
)
_OPERATIONS = (
    "inspect_baml",
    "inspect_labview_artifact",
    "inspect_evtx_archive",
    "inspect_windows_minidump",
    "inspect_nettrace",
    "inspect_firmware_mmio",
    "inspect_procedure_hardware_instructions",
)
_ASCII = re.compile(rb"[\x20-\x7e]{4,}")


class Upstream7RemainingProvider(AnalysisProvider):
    def identity(self) -> ProviderIdentity:
        return _PROVIDER

    def capabilities(self) -> tuple[CapabilityDescriptor, ...]:
        return tuple(
            CapabilityDescriptor(
                operation=operation,
                provider=_PROVIDER,
                effects=CapabilityEffects(),
                limitations=("Bounded static heuristic reader; no target execution.",),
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
        profile: Any,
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
            data = path.read_bytes()
            if operation == "inspect_baml":
                result = _baml(data, path)
            elif operation == "inspect_labview_artifact":
                result = _labview(data, path)
            elif operation == "inspect_evtx_archive":
                result = _evtx(data, path)
            elif operation == "inspect_windows_minidump":
                result = _minidump(data, path)
            elif operation == "inspect_nettrace":
                result = _nettrace(data, path)
            elif operation == "inspect_firmware_mmio":
                result = _firmware_mmio(data, path, parameters)
            else:
                result = _hardware_instructions(data, path)
        except OSError as cause:
            return err(AnalysisInputError(operation=operation, message=str(cause)))
        return ok(AnalysisExecution(result=result, provider=_PROVIDER))


def _strings(data: bytes, limit: int = 200) -> list[str]:
    return [match.group(0).decode("ascii", errors="replace") for match in _ASCII.finditer(data)][
        :limit
    ]


def _baml(data: bytes, path: Path) -> dict[str, Any]:
    marker = data.find(b"MSBAML")
    return {
        "format": "baml",
        "path": str(path),
        "has_marker": marker >= 0,
        "marker_offset": marker if marker >= 0 else None,
        "sha256": hashlib.sha256(data).hexdigest(),
        "strings": _strings(data, 100),
        "limitations": (
            "BAML marker and printable strings only; record semantics are not decoded.",
        ),
    }


def _labview(data: bytes, path: Path) -> dict[str, Any]:
    signature = data[:4].decode("ascii", errors="replace")
    return {
        "format": "labview",
        "path": str(path),
        "signature": signature,
        "is_labview": signature in ("RSRC", "LVIN", "LVCC"),
        "bytes": len(data),
        "strings": _strings(data, 100),
    }


def _evtx(data: bytes, path: Path) -> dict[str, Any]:
    header_magic = data[:8] == b"ElfFile\x00"
    chunks = [
        index
        for index in range(0, len(data) - 7, 4096)
        if data[index : index + 8] == b"ElfChnk\x00"
    ]
    records: list[dict[str, Any]] = []
    for chunk_offset in chunks:
        cursor = chunk_offset + 512
        chunk_end = min(chunk_offset + 65536, len(data))
        while cursor + 24 <= chunk_end and len(records) < 10000:
            signature = int.from_bytes(data[cursor : cursor + 4], "little")
            size = int.from_bytes(data[cursor + 4 : cursor + 8], "little")
            if signature != 0x00002A2A or size < 24 or cursor + size > chunk_end:
                break
            record_id = int.from_bytes(data[cursor + 8 : cursor + 16], "little")
            timestamp = int.from_bytes(data[cursor + 16 : cursor + 24], "little")
            records.append(
                {
                    "offset": cursor,
                    "size": size,
                    "record_id": record_id,
                    "timestamp": timestamp,
                }
            )
            cursor += size
    return {
        "format": "evtx-archive",
        "path": str(path),
        "header_magic": header_magic,
        "chunk_count": len(chunks),
        "chunk_offsets": chunks[:256],
        "record_count": len(records),
        "records": records[:1000],
        "limitations": (
            "Record headers are decoded; event XML/template substitution is not performed.",
        ),
    }


def _minidump(data: bytes, path: Path) -> dict[str, Any]:
    if len(data) < 32 or data[:4] != b"MDMP":
        raise ValueError("not a Windows minidump")
    signature, version, stream_count, directory_rva, checksum, timestamp, flags = (
        struct.unpack_from("<IIIIIIQ", data, 0)
    )
    streams = []
    for index in range(min(stream_count, 10000)):
        offset = directory_rva + index * 12
        if offset + 12 > len(data):
            break
        stream_type, size, rva = struct.unpack_from("<III", data, offset)
        streams.append({"type": stream_type, "size": size, "rva": rva})
    modules = []
    threads = []
    for stream in streams:
        if stream["type"] == 4 and stream["rva"] + 4 <= len(data):
            count = int.from_bytes(data[stream["rva"] : stream["rva"] + 4], "little")
            for index in range(min(count, 1000)):
                offset = stream["rva"] + 4 + index * 108
                if offset + 108 > len(data):
                    break
                base = int.from_bytes(data[offset : offset + 8], "little")
                size_of_image = int.from_bytes(data[offset + 8 : offset + 12], "little")
                name_rva = int.from_bytes(data[offset + 20 : offset + 24], "little")
                name = ""
                if name_rva + 4 <= len(data):
                    length = int.from_bytes(data[name_rva : name_rva + 4], "little")
                    raw = data[name_rva + 4 : name_rva + 4 + length]
                    name = raw.decode("utf-16-le", errors="replace")
                modules.append({"base": hex(base), "size": size_of_image, "name": name})
        elif stream["type"] == 3 and stream["rva"] + 4 <= len(data):
            count = int.from_bytes(data[stream["rva"] : stream["rva"] + 4], "little")
            for index in range(min(count, 1000)):
                offset = stream["rva"] + 4 + index * 48
                if offset + 48 > len(data):
                    break
                thread_id = int.from_bytes(data[offset : offset + 4], "little")
                threads.append({"thread_id": thread_id})
    return {
        "format": "windows-minidump",
        "path": str(path),
        "signature": hex(signature),
        "version": version,
        "stream_count": stream_count,
        "checksum": checksum,
        "timestamp": timestamp,
        "flags": flags,
        "streams": streams[:1000],
        "modules": modules[:1000],
        "threads": threads[:1000],
        "limitations": (
            "Stream directory, modules and thread IDs are decoded; memory payloads are not.",
        ),
    }


def _nettrace(data: bytes, path: Path) -> dict[str, Any]:
    return {
        "format": "nettrace",
        "path": str(path),
        "bytes": len(data),
        "header_hex": data[:64].hex(),
        "strings": _strings(data, 100),
        "limitations": ("Generic ETW/Nettrace byte inventory; event decoding is not implemented.",),
    }


def _firmware_mmio(data: bytes, path: Path, parameters: dict[str, Any]) -> dict[str, Any]:
    low = int(parameters.get("min_address") or 0x40000000)
    high = int(parameters.get("max_address") or 0x60000000)
    hits: dict[int, int] = {}
    for offset in range(0, min(len(data) - 3, 8 * 1024 * 1024), 4):
        value = int.from_bytes(data[offset : offset + 4], "little")
        if low <= value < high:
            hits[value] = hits.get(value, 0) + 1
    ordered = sorted(hits.items(), key=lambda item: (-item[1], item[0]))[:500]
    return {
        "format": "firmware-mmio",
        "path": str(path),
        "candidate_count": len(ordered),
        "candidates": [{"address": hex(value), "occurrences": count} for value, count in ordered],
        "limitations": (
            "Word-aligned address-range heuristic; instruction decoding is not performed.",
        ),
    }


def _hardware_instructions(data: bytes, path: Path) -> dict[str, Any]:
    text = data.decode("utf-8", errors="replace")
    pattern = re.compile(
        r"\b(mrs|msr|csrr\w*|csrw\w*|rdmsr|wrmsr|in|out|rdtsc|cli|sti)\b",
        re.IGNORECASE,
    )
    rows = [
        {"line": text.count("\n", 0, match.start()) + 1, "mnemonic": match.group(1).lower()}
        for match in pattern.finditer(text)
    ][:1000]
    return {
        "format": "procedure-hardware-instructions",
        "path": str(path),
        "instruction_count": len(rows),
        "instructions": rows,
        "limitations": ("Mnemonic text scan only; architecture decoding is not performed.",),
    }


__all__ = ["Upstream7RemainingProvider"]

"""Static V8 code-cache container inspection (no V8 execution)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from ..domain.analysis_error import AnalysisError, AnalysisInputError
from ..domain.analysis_profile import AnalysisProfile, ProviderIdentity
from ..domain.binary_target import BinaryTarget
from ..domain.result import Result, err, ok
from .base import AnalysisExecution, AnalysisProvider, CapabilityDescriptor, CapabilityEffects
from .registry import TargetSupport

_PROVIDER = ProviderIdentity(id="v8-code-cache", name="REA-Python V8 code cache", version="1")
_MAGIC_HIGH = 0xC0DE
_HEADERS = (24, 28, 32)
_SOURCE_MASK = 0x1FFFFFFF
_PRINTABLE = re.compile(rb"[ -~]{4,}")


class V8CodeCacheProvider(AnalysisProvider):
    def identity(self) -> ProviderIdentity:
        return _PROVIDER

    def capabilities(self) -> tuple[CapabilityDescriptor, ...]:
        return (
            CapabilityDescriptor(
                operation="inspect_v8_code_cache",
                provider=_PROVIDER,
                effects=CapabilityEffects(),
                limitations=("Serialized V8 heap bytes only; no bytecode or source is recovered.",),
            ),
        )

    def supports(self, target: BinaryTarget) -> TargetSupport:
        if Path(target.path).suffix.lower() == ".jsc" or target.format in ("file", "unknown"):
            return TargetSupport("supported")
        return TargetSupport(
            "unsupported", reason="not a V8 code cache", code="target_format_unsupported"
        )

    def analyze(
        self,
        operation: str,
        target: BinaryTarget,
        parameters: dict[str, Any],
        profile: AnalysisProfile | None,
    ) -> Result[AnalysisExecution, AnalysisError]:
        del profile
        if operation != "inspect_v8_code_cache":
            return err(
                AnalysisInputError(
                    operation=operation, message=f"unsupported operation {operation}"
                )
            )
        try:
            data = Path(target.path).read_bytes()
        except OSError as cause:
            return err(AnalysisInputError(operation=operation, message=str(cause)))
        if len(data) < 24:
            return err(
                AnalysisInputError(operation=operation, message="V8 cache header is truncated")
            )
        try:
            result = _inspect(
                data,
                max_strings=max(1, min(int(parameters.get("max_strings") or 4096), 65536)),
                min_string_bytes=max(4, min(int(parameters.get("min_string_bytes") or 4), 256)),
            )
        except ValueError as cause:
            return err(AnalysisInputError(operation=operation, message=str(cause)))
        result["artifact"]["path"] = str(Path(target.path).resolve())
        return ok(AnalysisExecution(result=result, provider=_PROVIDER))


def _u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "little")


def _inspect(data: bytes, *, max_strings: int, min_string_bytes: int) -> dict[str, Any]:
    magic = _u32(data, 0)
    if magic >> 16 != _MAGIC_HIGH:
        raise ValueError("Not a V8 code cache (magic high half is not 0xc0de)")
    candidates: list[int] = []
    for header in _HEADERS:
        if len(data) < header:
            continue
        payload_word = 0x14 if header in (28, 32) else 0x10
        if header + _u32(data, payload_word) == len(data):
            candidates.append(header)
    if not candidates:
        raise ValueError("V8 cache payload length does not reach the end of the file")
    header_bytes = max(candidates)
    payload_offset = header_bytes
    payload = data[payload_offset:]
    source_word = _u32(data, 0x08)
    if source_word & (1 << 30) or source_word & (1 << 31):
        producer = "module"
    elif source_word & (1 << 29):
        producer = "compile_function"
    else:
        producer = "unknown"
    fields = []
    roles = (
        ("magic", "confirmed"),
        ("version_hash", "inferred"),
        ("source_length", "confirmed" if header_bytes != 24 else "inferred"),
        ("flag_hash", "inferred"),
        ("build_constant", "inferred"),
        ("payload_length", "confirmed"),
        ("reserved_0", "unconfirmed"),
        ("reserved_1", "unconfirmed"),
    )
    for index in range(header_bytes // 4):
        role, status = roles[index] if index < len(roles) else (f"word_{index}", "unconfirmed")
        fields.append(
            {"offset": index * 4, "value": _u32(data, index * 4), "role": role, "status": status}
        )
    strings: list[dict[str, Any]] = []
    for match in _PRINTABLE.finditer(payload):
        if len(match.group(0)) < min_string_bytes:
            continue
        raw = match.group(0)
        retained = raw[:4096]
        strings.append(
            {
                "offset": payload_offset + match.start(),
                "bytes": len(raw),
                "retained_bytes": len(retained),
                "truncated": len(retained) < len(raw),
                "text": retained.decode("utf-8", errors="replace"),
            }
        )
        if len(strings) >= max_strings:
            break
    return {
        "format": "v8-code-cache",
        "artifact": {
            "path": None,
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        },
        "header": {
            "magic": magic,
            "magic_build_stable": magic >> 16,
            "fields": fields,
            "header_bytes": header_bytes,
            "source_length": source_word & _SOURCE_MASK,
            "producer": producer,
        },
        "payload": {
            "offset": payload_offset,
            "bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "trailing_bytes": 0,
        },
        "embedded_strings": strings,
        "coverage": {
            "status": "complete",
            "scanned_bytes": len(payload),
            "strings": len(strings),
        },
        "limitations": [
            "The payload is serialized V8 heap data, not source; no logic is recovered.",
            "Header roles beyond magic, source length and payload length are version-dependent observations.",
        ],
    }


__all__ = ["V8CodeCacheProvider"]

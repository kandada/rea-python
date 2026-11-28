"""Pure-Python PE x64 exception-directory (.pdata) inspection."""

from __future__ import annotations

import itertools
import struct
from pathlib import Path
from typing import Any

from ..domain.analysis_error import AnalysisError, AnalysisInputError
from ..domain.analysis_profile import AnalysisProfile, ProviderIdentity
from ..domain.binary_target import BinaryTarget
from ..domain.result import Result, err, ok
from .base import AnalysisExecution, AnalysisProvider, CapabilityDescriptor, CapabilityEffects
from .formats.pe import PeInfo, parse_pe
from .registry import TargetSupport

_PROVIDER = ProviderIdentity(id="pe-unwind", name="REA-Python PE unwind ranges", version="1")
_MAX_ENTRIES = 2_097_152


def _rva_offset(info: PeInfo, rva: int) -> int | None:
    for section in info.sections:
        span = max(section.virtual_size, section.size_of_raw_data)
        if section.virtual_address <= rva < section.virtual_address + span:
            delta = rva - section.virtual_address
            if delta >= section.size_of_raw_data:
                return None
            return section.pointer_to_raw_data + delta
    return None


class PeUnwindProvider(AnalysisProvider):
    def identity(self) -> ProviderIdentity:
        return _PROVIDER

    def capabilities(self) -> tuple[CapabilityDescriptor, ...]:
        return (
            CapabilityDescriptor(
                operation="inspect_pe_unwind_ranges",
                provider=_PROVIDER,
                effects=CapabilityEffects(),
                limitations=("Only x64 RUNTIME_FUNCTION entries are decoded.",),
            ),
        )

    def supports(self, target: BinaryTarget) -> TargetSupport:
        if target.format == "pe":
            return TargetSupport("supported")
        return TargetSupport(
            "unsupported", reason="not a PE image", code="target_format_unsupported"
        )

    def analyze(
        self,
        operation: str,
        target: BinaryTarget,
        parameters: dict[str, Any],
        profile: AnalysisProfile | None,
    ) -> Result[AnalysisExecution, AnalysisError]:
        del profile
        if operation != "inspect_pe_unwind_ranges":
            return err(
                AnalysisInputError(
                    operation=operation, message=f"unsupported operation {operation}"
                )
            )
        try:
            data = Path(target.path).read_bytes()
        except OSError as cause:
            return err(AnalysisInputError(operation=operation, message=str(cause)))
        info = parse_pe(data)
        if info is None:
            return err(AnalysisInputError(operation=operation, message="Not a PE image"))
        try:
            result = _inspect(data, info, parameters)
        except (ValueError, struct.error) as cause:
            return err(AnalysisInputError(operation=operation, message=str(cause)))
        return ok(AnalysisExecution(result=result, provider=_PROVIDER))


def _inspect(data: bytes, info: PeInfo, parameters: dict[str, Any]) -> dict[str, Any]:
    if info.machine != 0x8664:
        return {
            "format": "pe-unwind-ranges",
            "exception_directory": {"status": "unsupported_machine", "machine": info.machine},
            "entries": [],
            "entry_count": 0,
        }
    if len(info.data_directories) <= 3:
        return {
            "format": "pe-unwind-ranges",
            "exception_directory": {"status": "absent"},
            "entries": [],
            "entry_count": 0,
        }
    rva, size = info.data_directories[3]
    offset = _rva_offset(info, rva)
    if offset is None or size == 0:
        return {
            "format": "pe-unwind-ranges",
            "exception_directory": {"status": "absent", "rva": rva, "size": size},
            "entries": [],
            "entry_count": 0,
        }
    if offset + size > len(data):
        raise ValueError("PE exception directory extends past the file")
    max_entries = min(int(parameters.get("max_entries") or _MAX_ENTRIES), _MAX_ENTRIES)
    total = size // 12
    if total > max_entries:
        raise ValueError("PE exception directory exceeds max_entries")
    entries = []
    for index in range(total):
        start = offset + index * 12
        begin, end, unwind = struct.unpack_from("<III", data, start)
        entry: dict[str, Any] = {
            "index": index,
            "begin_rva": begin,
            "end_rva": end,
            "unwind_rva": unwind,
            "kind": "primary",
            "issues": [],
        }
        if end <= begin:
            entry["issues"].append("empty_range")
        unwind_offset = _rva_offset(info, unwind & ~1)
        if unwind_offset is not None and unwind_offset + 4 <= len(data):
            version_flags = data[unwind_offset]
            entry["unwind_version"] = version_flags & 0x7
            entry["flags"] = (version_flags >> 3) & 0x1F
            entry["code_count"] = data[unwind_offset + 2]
            if unwind & 1 or entry["flags"] & 0x4:
                entry["kind"] = "chained"
        else:
            entry["issues"].append("unwind_unmapped")
        entries.append(entry)
    for previous, current in itertools.pairwise(entries):
        if current["begin_rva"] < previous["begin_rva"]:
            current["issues"].append("unsorted")
        if current["begin_rva"] < previous["end_rva"]:
            current["issues"].append("overlaps_previous")
    return {
        "format": "pe-unwind-ranges",
        "exception_directory": {"status": "present", "rva": rva, "size": size, "offset": offset},
        "entries": entries[:1000],
        "entry_count": len(entries),
        "primary_count": sum(1 for item in entries if item["kind"] == "primary"),
        "chained_count": sum(1 for item in entries if item["kind"] == "chained"),
        "issues_count": sum(len(item["issues"]) for item in entries),
    }


__all__ = ["PeUnwindProvider"]

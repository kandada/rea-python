"""Static UEFI firmware-volume inspection and bounded extraction."""

from __future__ import annotations

import hashlib
import lzma
from pathlib import Path
from typing import Any

from ..domain.analysis_error import AnalysisError, AnalysisInputError
from ..domain.analysis_profile import AnalysisProfile, ProviderIdentity
from ..domain.binary_target import BinaryTarget
from ..domain.result import Result, err, ok
from .base import AnalysisExecution, AnalysisProvider, CapabilityDescriptor, CapabilityEffects
from .registry import TargetSupport

_PROVIDER = ProviderIdentity(id="uefi", name="REA-Python UEFI firmware", version="1")
_SIGNATURE = b"_FVH"
_MAX_VOLUMES = 256
_LZMA_GUID = bytes.fromhex("98584eee143959429d6edc7bd79403cf")


class UefiProvider(AnalysisProvider):
    def identity(self) -> ProviderIdentity:
        return _PROVIDER

    def capabilities(self) -> tuple[CapabilityDescriptor, ...]:
        return (
            CapabilityDescriptor(
                operation="inspect_uefi_firmware",
                provider=_PROVIDER,
                effects=CapabilityEffects(),
                limitations=("Firmware volumes are inventoried; files are not decoded.",),
            ),
            CapabilityDescriptor(
                operation="inspect_uefi_nvram",
                provider=_PROVIDER,
                effects=CapabilityEffects(),
                limitations=(
                    "NVRAM records are heuristic string candidates, not authenticated variables.",
                ),
            ),
            CapabilityDescriptor(
                operation="extract_uefi_firmware",
                provider=_PROVIDER,
                effects=CapabilityEffects(may_write_filesystem=True),
                limitations=("Only complete, in-file firmware volumes are extracted.",),
            ),
        )

    def supports(self, target: BinaryTarget) -> TargetSupport:
        suffix = Path(target.path).suffix.lower()
        if target.format in ("file", "raw-binary", "unknown") or suffix in (
            ".bin",
            ".fd",
            ".rom",
            ".cap",
        ):
            return TargetSupport("supported")
        return TargetSupport(
            "unsupported", reason="not a firmware image", code="target_format_unsupported"
        )

    def analyze(
        self,
        operation: str,
        target: BinaryTarget,
        parameters: dict[str, Any],
        profile: AnalysisProfile | None,
    ) -> Result[AnalysisExecution, AnalysisError]:
        del profile
        if operation not in (
            "inspect_uefi_firmware",
            "inspect_uefi_nvram",
            "extract_uefi_firmware",
        ):
            return err(
                AnalysisInputError(
                    operation=operation, message=f"unsupported operation {operation}"
                )
            )
        try:
            data = Path(target.path).read_bytes()
        except OSError as cause:
            return err(AnalysisInputError(operation=operation, message=str(cause)))
        volumes = _volumes(data)
        if operation == "inspect_uefi_nvram":
            return ok(
                AnalysisExecution(
                    result={
                        "format": "uefi-nvram",
                        "store_count": data.count(b"NVAR"),
                        "variable_count": len(_nvram_names(data)),
                        "variables": _nvram_names(data)[:1000],
                        "limitations": (
                            "AMI NVAR markers and UTF-16 names are heuristic static candidates.",
                        ),
                    },
                    provider=_PROVIDER,
                )
            )
        if operation == "inspect_uefi_firmware":
            return ok(
                AnalysisExecution(
                    result={
                        "format": "uefi-firmware",
                        "file_size": len(data),
                        "volume_count": len(volumes),
                        "volumes": volumes,
                        "limitations": ("Volume contents are not parsed into FFS files.",),
                    },
                    provider=_PROVIDER,
                )
            )
        output_directory = parameters.get("output_directory")
        if not output_directory:
            return err(
                AnalysisInputError(
                    operation=operation,
                    message="extract_uefi_firmware requires output_directory",
                )
            )
        output = Path(str(output_directory)).expanduser()
        output.mkdir(parents=True, exist_ok=True)
        extracted = []
        for index, volume in enumerate(volumes):
            payload = data[volume["offset"] : volume["offset"] + volume["length"]]
            destination = output / f"volume_{index:03d}_{volume['offset']:08x}.fv"
            if not destination.exists():
                destination.write_bytes(payload)
            extracted.append({"path": str(destination), "size": len(payload)})
        return ok(
            AnalysisExecution(
                result={
                    "format": "uefi-firmware",
                    "output_directory": str(output),
                    "extracted": extracted,
                    "extracted_count": len(extracted),
                },
                provider=_PROVIDER,
            )
        )


def _nvram_names(data: bytes) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    cursor = 0
    while cursor + 4 <= len(data) and len(rows) < 1000:
        length = int.from_bytes(data[cursor : cursor + 2], "little")
        if 2 <= length <= 128 and cursor + 2 + length * 2 <= len(data):
            raw = data[cursor + 2 : cursor + 2 + length * 2]
            text = raw.decode("utf-16-le", errors="replace")
            if all(31 < ord(char) < 127 for char in text):
                rows.append({"offset": cursor, "name": text})
                cursor += 2 + length * 2
                continue
        cursor += 2
    return rows


def _ffs_files(data: bytes, start: int, end: int) -> list[dict[str, Any]]:
    files: list[dict[str, Any]] = []
    cursor = start
    while cursor + 24 <= end and len(files) < 4096:
        guid = data[cursor : cursor + 16].hex()
        kind = data[cursor + 18]
        size = int.from_bytes(data[cursor + 20 : cursor + 23], "little")
        if size < 24 or cursor + size > end:
            break
        sections = _ffs_sections(data, cursor + 24, cursor + size)
        files.append(
            {
                "offset": cursor,
                "guid": guid,
                "type": kind,
                "size": size,
                "section_count": len(sections),
                "sections": sections,
            }
        )
        cursor += (size + 7) & ~7
    return files


def _ffs_sections(data: bytes, start: int, end: int, depth: int = 0) -> list[dict[str, Any]]:
    sections: list[dict[str, Any]] = []
    cursor = start
    while cursor + 4 <= end and len(sections) < 4096:
        size = int.from_bytes(data[cursor : cursor + 3], "little")
        kind = data[cursor + 3]
        header = 4
        if size == 0xFFFFFF:
            if cursor + 8 > end:
                break
            size = int.from_bytes(data[cursor + 4 : cursor + 8], "little")
            header = 8
        if size < header or cursor + size > end:
            break
        entry: dict[str, Any] = {
            "offset": cursor,
            "type": kind,
            "size": size,
            "header_bytes": header,
        }
        if kind == 0x02 and depth < 2 and size >= header + 20:
            body = data[cursor + header : cursor + size]
            guid = body[:16]
            data_offset = int.from_bytes(body[16:18], "little")
            payload = body[data_offset:]
            if guid == _LZMA_GUID and payload:
                decoded = None
                for fmt in (lzma.FORMAT_ALONE, lzma.FORMAT_AUTO):
                    try:
                        decoded = lzma.decompress(payload, format=fmt)
                        break
                    except lzma.LZMAError:
                        continue
                if decoded:
                    entry["decoded_size"] = len(decoded)
                    entry["children"] = _ffs_sections(decoded, 0, len(decoded), depth + 1)
        sections.append(entry)
        cursor += (size + 3) & ~3
    return sections


def _volumes(data: bytes) -> list[dict[str, Any]]:
    volumes: list[dict[str, Any]] = []
    seen: set[int] = set()
    start = 0
    while len(volumes) < _MAX_VOLUMES:
        marker = data.find(_SIGNATURE, start)
        if marker < 0:
            break
        offset = marker - 40
        start = marker + 1
        if offset < 0 or offset in seen or offset + 56 > len(data):
            continue
        length = int.from_bytes(data[offset + 32 : offset + 40], "little")
        if length <= 0 or offset + length > len(data):
            continue
        seen.add(offset)
        guid = data[offset + 16 : offset + 32].hex()
        header_length = int.from_bytes(data[offset + 48 : offset + 50], "little")
        if header_length < 56 or header_length > length:
            header_length = 56
        files = _ffs_files(data, offset + header_length, offset + length)
        volumes.append(
            {
                "offset": offset,
                "length": length,
                "guid": guid,
                "header_length": header_length,
                "file_count": len(files),
                "ffs_files": files,
                "sha256": hashlib.sha256(data[offset : offset + length]).hexdigest(),
            }
        )
    return volumes


__all__ = ["UefiProvider"]

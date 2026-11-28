"""Offline NTFS MFT and $UsnJrnl:$J inspection (no mount, no replay)."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from typing import Any

from ..domain.analysis_error import AnalysisError, AnalysisInputError
from ..domain.analysis_profile import AnalysisProfile, ProviderIdentity
from ..domain.binary_target import BinaryTarget
from ..domain.result import Result, err, ok
from .base import AnalysisExecution, AnalysisProvider, CapabilityDescriptor, CapabilityEffects
from .registry import TargetSupport

_PROVIDER = ProviderIdentity(id="ntfs", name="REA-Python NTFS metadata", version="1")
_RECORD_SIZE = 1024
_MAX_RECORDS = 1_000_000
_MAX_FILE_BYTES = 64 * 1024 * 1024


class NtfsJournalProvider(AnalysisProvider):
    def identity(self) -> ProviderIdentity:
        return _PROVIDER

    def capabilities(self) -> tuple[CapabilityDescriptor, ...]:
        return (
            CapabilityDescriptor(
                operation="inspect_ntfs_journal",
                provider=_PROVIDER,
                effects=CapabilityEffects(),
                limitations=(
                    "Reads offline $MFT and $UsnJrnl:$J acquisitions; never replays journal operations.",
                ),
            ),
        )

    def supports(self, target: BinaryTarget) -> TargetSupport:
        if target.format in ("file", "raw-binary", "unknown"):
            return TargetSupport("supported")
        return TargetSupport(
            "unsupported",
            reason="not an offline NTFS acquisition",
            code="target_format_unsupported",
        )

    def analyze(
        self,
        operation: str,
        target: BinaryTarget,
        parameters: dict[str, Any],
        profile: AnalysisProfile | None,
    ) -> Result[AnalysisExecution, AnalysisError]:
        del profile
        if operation != "inspect_ntfs_journal":
            return err(
                AnalysisInputError(
                    operation=operation, message=f"unsupported operation {operation}"
                )
            )
        journal_path = parameters.get("journal_path")
        if not journal_path:
            return err(
                AnalysisInputError(
                    operation=operation,
                    message="journal_path is required (path is the offline $MFT acquisition)",
                )
            )
        try:
            mft_data = Path(target.path).read_bytes()[:_MAX_FILE_BYTES]
            journal_data = Path(str(journal_path)).expanduser().read_bytes()[:_MAX_FILE_BYTES]
        except OSError as cause:
            return err(AnalysisInputError(operation=operation, message=str(cause)))
        try:
            mft = _parse_mft(mft_data)
            journal = _parse_usn(
                journal_data,
                mft,
                start=int(parameters.get("start_file_offset") or 0),
                max_rows=int(parameters.get("max_rows") or 100),
            )
        except (ValueError, struct.error) as cause:
            return err(AnalysisInputError(operation=operation, message=str(cause)))
        return ok(
            AnalysisExecution(
                result={
                    "format": "ntfs-journal",
                    "mft": {
                        "path": str(Path(target.path).resolve()),
                        "bytes": len(mft_data),
                        "sha256": hashlib.sha256(mft_data).hexdigest(),
                        **mft["summary"],
                    },
                    "journal": {
                        "path": str(Path(str(journal_path)).expanduser().resolve()),
                        "bytes": len(journal_data),
                        "sha256": hashlib.sha256(journal_data).hexdigest(),
                        **journal,
                    },
                    "historyCompleteness": "unknown",
                    "limitations": (
                        "Offline acquisitions only; no volume mount, data-run following or redo/undo replay.",
                    ),
                },
                provider=_PROVIDER,
            )
        )


def _apply_fixups(record: bytearray) -> bytearray:
    if len(record) < 8:
        return record
    usa_offset = struct.unpack_from("<H", record, 4)[0]
    usa_count = struct.unpack_from("<H", record, 6)[0]
    if usa_count == 0 or usa_offset + usa_count * 2 > len(record):
        return record
    replacement = record[usa_offset + 2 : usa_offset + usa_count * 2]
    for index in range(1, usa_count):
        end = index * 512
        if end > len(record):
            break
        record[end - 2 : end] = replacement[(index - 1) * 2 : index * 2]
    return record


def _parse_mft(data: bytes) -> dict[str, Any]:
    records: dict[int, dict[str, Any]] = {}
    names: dict[int, str] = {}
    in_use = 0
    directories = 0
    for offset in range(0, len(data) - 47, _RECORD_SIZE):
        record = bytearray(data[offset : offset + _RECORD_SIZE])
        if record[:4] == b"BAAD" or len(record) < 48:
            continue
        if record[:4] != b"FILE":
            continue
        record = _apply_fixups(record)
        try:
            lsn = struct.unpack_from("<Q", record, 8)[0]
            sequence = struct.unpack_from("<H", record, 16)[0]
            flags = struct.unpack_from("<H", record, 22)[0]
            first_attr = struct.unpack_from("<H", record, 20)[0]
            used = struct.unpack_from("<I", record, 24)[0]
            base_ref = struct.unpack_from("<Q", record, 32)[0]
            record_number = struct.unpack_from("<I", record, 44)[0]
        except struct.error:
            continue
        if flags & 0x1:
            in_use += 1
        if flags & 0x2:
            directories += 1
        names_list: list[str] = []
        standard: dict[str, Any] = {}
        cursor = first_attr
        while cursor + 8 <= min(used or len(record), len(record)):
            kind, length = struct.unpack_from("<II", record, cursor)
            if kind == 0xFFFFFFFF or length < 8 or cursor + length > len(record):
                break
            nonresident = record[cursor + 8] == 1
            if nonresident:
                pass
            else:
                value_length = struct.unpack_from("<I", record, cursor + 16)[0]
                value_offset = struct.unpack_from("<H", record, cursor + 20)[0]
                value = record[cursor + value_offset : cursor + value_offset + value_length]
                if kind == 0x30 and len(value) >= 66:
                    name_len = value[64]
                    namespace = value[65]
                    name = value[66 : 66 + name_len * 2].decode("utf-16-le", errors="replace")
                    parent = struct.unpack_from("<Q", value, 0)[0]
                    names_list.append(name)
                    records.setdefault(
                        record_number,
                        {
                            "record_number": record_number,
                            "sequence": sequence,
                            "lsn": lsn,
                            "flags": flags,
                            "base_reference": base_ref,
                            "names": [],
                        },
                    )["names"].append(
                        {
                            "name": name,
                            "namespace": namespace,
                            "parent_record": parent & 0xFFFFFFFFFFFF,
                            "parent_sequence": parent >> 48,
                        }
                    )
                elif kind == 0x10 and len(value) >= 36:
                    standard = {
                        "created": struct.unpack_from("<Q", value, 0)[0],
                        "modified": struct.unpack_from("<Q", value, 8)[0],
                        "mft_modified": struct.unpack_from("<Q", value, 16)[0],
                        "accessed": struct.unpack_from("<Q", value, 24)[0],
                        "flags": struct.unpack_from("<I", value, 32)[0],
                    }
            cursor += length
        if record_number in records:
            records[record_number]["standard_information"] = standard
    for number, row in records.items():
        if row["names"]:
            names[number] = row["names"][0]["name"]
    return {
        "records": records,
        "names": names,
        "summary": {
            "record_count": len(records),
            "in_use_count": in_use,
            "directory_count": directories,
            "named_record_count": len(names),
        },
    }


def _filetime(value: int) -> str | None:
    if value <= 0:
        return None
    import datetime

    try:
        epoch = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
        return (epoch + datetime.timedelta(microseconds=value / 10)).isoformat()
    except (OverflowError, ValueError):
        return None


def _parse_usn(data: bytes, mft: dict[str, Any], *, start: int, max_rows: int) -> dict[str, Any]:
    names = mft["names"]
    records = mft["records"]
    rows: list[dict[str, Any]] = []
    cursor = max(0, min(start, len(data)))
    while cursor + 8 <= len(data) and len(rows) < max(1, min(max_rows, 10000)):
        length, major, minor = struct.unpack_from("<IHH", data, cursor)
        if length < 8 or cursor + length > len(data):
            break
        row: dict[str, Any] = {
            "offset": cursor,
            "length": length,
            "major": major,
            "minor": minor,
        }
        try:
            if major == 2 and length >= 60:
                file_ref = struct.unpack_from("<Q", data, cursor + 8)[0]
                parent_ref = struct.unpack_from("<Q", data, cursor + 16)[0]
                usn = struct.unpack_from("<q", data, cursor + 24)[0]
                timestamp = struct.unpack_from("<Q", data, cursor + 32)[0]
                reason = struct.unpack_from("<I", data, cursor + 40)[0]
                attributes = struct.unpack_from("<I", data, cursor + 52)[0]
                name_length = struct.unpack_from("<H", data, cursor + 56)[0]
                name_offset = struct.unpack_from("<H", data, cursor + 58)[0]
                name = data[cursor + name_offset : cursor + name_offset + name_length].decode(
                    "utf-16-le", errors="replace"
                )
                record_number = file_ref & 0xFFFFFFFFFFFF
                row.update(
                    {
                        "file_reference": file_ref,
                        "parent_reference": parent_ref,
                        "record_number": record_number,
                        "sequence": file_ref >> 48,
                        "parent_record": parent_ref & 0xFFFFFFFFFFFF,
                        "usn": usn,
                        "timestamp": _filetime(timestamp),
                        "reason": reason,
                        "file_attributes": attributes,
                        "name": name,
                        "mft_sequence_match": (
                            records.get(record_number, {}).get("sequence") == file_ref >> 48
                        ),
                    }
                )
            elif major in (3, 4) and length >= 76:
                file_ref = int.from_bytes(data[cursor + 8 : cursor + 24], "little")
                parent_ref = int.from_bytes(data[cursor + 24 : cursor + 40], "little")
                usn = struct.unpack_from("<q", data, cursor + 40)[0]
                reason = struct.unpack_from("<I", data, cursor + 56)[0]
                row.update(
                    {
                        "file_reference": file_ref,
                        "parent_reference": parent_ref,
                        "reference_bytes": 16,
                        "usn": usn,
                        "reason": reason,
                        "timestamp": _filetime(struct.unpack_from("<Q", data, cursor + 48)[0])
                        if major == 3
                        else None,
                        "name": data[
                            cursor + 74 : cursor
                            + 74
                            + struct.unpack_from("<H", data, cursor + 72)[0]
                        ].decode("utf-16-le", errors="replace")
                        if major == 3
                        else None,
                    }
                )
            else:
                row["unsupported"] = True
        except struct.error:
            row["unsupported"] = True
        if row.get("record_number") in names:
            row["mft_name"] = names[row["record_number"]]
        rows.append(row)
        cursor += length
    return {
        "record_count": len(rows),
        "start_file_offset": start,
        "next_file_offset": cursor if cursor < len(data) else None,
        "rows": rows,
    }


__all__ = ["NtfsJournalProvider"]

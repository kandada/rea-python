"""Pure-Python ELF dependency, debug-link, and kernel-module facts."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from ..domain.analysis_error import AnalysisError, AnalysisInputError
from ..domain.analysis_profile import AnalysisProfile, ProviderIdentity
from ..domain.binary_target import BinaryTarget
from ..domain.result import Result, err, ok
from .base import AnalysisExecution, AnalysisProvider, CapabilityDescriptor, CapabilityEffects
from .formats.elf import (
    PT_LOAD,
    ElfInfo,
    ElfSection,
    parse_elf,
)
from .registry import TargetSupport

_PROVIDER = ProviderIdentity(id="elf-details", name="REA-Python ELF details", version="1")
_OPERATIONS = (
    "inspect_elf_dependencies",
    "inspect_elf_debug_link",
    "inspect_kernel_module",
    "inspect_dwarf_units",
    "inspect_elf_unwind_ranges",
)
_DT_NEEDED = 1
_DT_STRTAB = 5
_DT_STRSZ = 10
_DT_SONAME = 14
_DT_RPATH = 15
_DT_RUNPATH = 29
_MAX_STRINGS = 512


class ElfDetailsProvider(AnalysisProvider):
    def identity(self) -> ProviderIdentity:
        return _PROVIDER

    def capabilities(self) -> tuple[CapabilityDescriptor, ...]:
        return tuple(
            CapabilityDescriptor(
                operation=operation,
                provider=_PROVIDER,
                effects=CapabilityEffects(),
                limitations=("Static ELF tables only; no loader execution.",),
            )
            for operation in _OPERATIONS
        )

    def supports(self, target: BinaryTarget) -> TargetSupport:
        if target.format == "elf":
            return TargetSupport("supported")
        return TargetSupport(
            "unsupported", reason="not an ELF image", code="target_format_unsupported"
        )

    def analyze(
        self,
        operation: str,
        target: BinaryTarget,
        parameters: dict[str, Any],
        profile: AnalysisProfile | None,
    ) -> Result[AnalysisExecution, AnalysisError]:
        del parameters, profile
        if operation not in _OPERATIONS:
            return err(
                AnalysisInputError(
                    operation=operation, message=f"unsupported operation {operation}"
                )
            )
        try:
            data = Path(target.path).read_bytes()
        except OSError as cause:
            return err(AnalysisInputError(operation=operation, message=str(cause)))
        info = parse_elf(data)
        if info is None:
            return err(AnalysisInputError(operation=operation, message="Not an ELF image"))
        try:
            if operation == "inspect_elf_dependencies":
                result = _dependencies(data, info)
            elif operation == "inspect_elf_debug_link":
                result = _debug_link(data, info)
            elif operation == "inspect_dwarf_units":
                result = _dwarf_units(data, info)
            elif operation == "inspect_elf_unwind_ranges":
                result = _unwind_ranges(data, info)
            else:
                result = _kernel_module(data, info)
        except (ValueError, struct.error) as cause:
            return err(AnalysisInputError(operation=operation, message=str(cause)))
        return ok(AnalysisExecution(result=result, provider=_PROVIDER))


def _vaddr_to_offset(info: ElfInfo, address: int) -> int | None:
    for segment in info.segments:
        if segment.type != PT_LOAD:
            continue
        if segment.vaddr <= address < segment.vaddr + segment.filesz:
            return segment.offset + (address - segment.vaddr)
    for section in info.sections:
        if section.addr <= address < section.addr + section.size:
            return section.offset + (address - section.addr)
    return None


def _cstring(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + 4096))
    if end < 0:
        end = min(len(data), offset + 4096)
    return data[offset:end].decode("utf-8", errors="replace")


def _dependencies(data: bytes, info: ElfInfo) -> dict[str, Any]:
    tags = info.dynamic_entries
    strtab_address = info.dynamic_tags.get(_DT_STRTAB)
    strtab_size = info.dynamic_tags.get(_DT_STRSZ)
    strtab_offset = _vaddr_to_offset(info, strtab_address) if strtab_address else None
    if strtab_offset is None or strtab_size is None:
        return {
            "format": "elf-dependencies",
            "needed": [],
            "soname": None,
            "rpath": [],
            "runpath": [],
            "needed_count": 0,
            "limitations": ["No usable DT_STRTAB/DT_STRSZ was found."],
        }
    if strtab_offset + strtab_size > len(data):
        raise ValueError("ELF dynamic string table is outside the file")
    table = data[strtab_offset : strtab_offset + strtab_size]

    def string(value: int) -> str:
        return _cstring(table, value)

    needed = [string(value) for tag, value in tags if tag == _DT_NEEDED][:_MAX_STRINGS]
    soname = next((string(value) for tag, value in tags if tag == _DT_SONAME), None)
    rpath = next((string(value) for tag, value in tags if tag == _DT_RPATH), None)
    runpath = next((string(value) for tag, value in tags if tag == _DT_RUNPATH), None)
    return {
        "format": "elf-dependencies",
        "needed": needed,
        "needed_count": len(needed),
        "soname": soname,
        "rpath": [item for item in (rpath or "").split(":") if item],
        "runpath": [item for item in (runpath or "").split(":") if item],
        "limitations": ["Dynamic tags are decoded without resolving libraries."],
    }


def _section_data(data: bytes, section: ElfSection) -> bytes:
    if section.offset + section.size > len(data):
        raise ValueError(f"ELF section {section.name or section.type} is outside the file")
    return data[section.offset : section.offset + section.size]


def _debug_link(data: bytes, info: ElfInfo) -> dict[str, Any]:
    section = next((item for item in info.sections if item.name == ".gnu_debuglink"), None)
    alt = next((item for item in info.sections if item.name == ".gnu_debugaltlink"), None)
    build_id = None
    for item in info.sections:
        if item.name == ".note.gnu.build-id":
            note = _section_data(data, item)
            if len(note) >= 16:
                namesz, descsz, kind = struct.unpack_from(f"{info.endian}III", note, 0)
                name_start = 12
                desc_start = name_start + ((namesz + 3) & ~3)
                if kind == 3 and desc_start + descsz <= len(note):
                    build_id = note[desc_start : desc_start + descsz].hex()
    debuglink = None
    if section is not None:
        raw = _section_data(data, section)
        filename = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        crc = (
            struct.unpack_from("<I", raw, len(filename) + 1)[0]
            if len(raw) >= len(filename) + 5
            else None
        )
        debuglink = {"filename": filename, "crc32": None if crc is None else hex(crc)}
    altlink = None
    if alt is not None:
        raw = _section_data(data, alt)
        name = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        digest = raw[len(name) + 1 :].hex() if len(raw) > len(name) else ""
        altlink = {"filename": name, "build_id": digest}
    return {
        "format": "elf-debug-link",
        "debuglink": debuglink,
        "debugaltlink": altlink,
        "build_id": build_id,
        "debug_sections": [item.name for item in info.sections if item.name.startswith(".debug_")][
            :256
        ],
    }


def _uleb(data: bytes, cursor: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while cursor < len(data) and shift < 64:
        byte = data[cursor]
        cursor += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, cursor
        shift += 7
    raise ValueError("unterminated ULEB128")


def _sleb(data: bytes, cursor: int) -> tuple[int, int]:
    value = 0
    shift = 0
    byte = 0
    while cursor < len(data) and shift < 64:
        byte = data[cursor]
        cursor += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                value |= -(1 << shift)
            return value, cursor
    raise ValueError("unterminated SLEB128")


def _encoded(
    data: bytes,
    cursor: int,
    encoding: int,
    field_address: int,
    *,
    data_base: int | None = None,
    deref: Any = None,
) -> tuple[int, int]:
    if encoding == 0xFF:
        return 0, cursor
    application = encoding & 0x70
    if application == 0x50:
        cursor = (cursor + 7) & ~7
        if cursor + 8 > len(data):
            raise ValueError("aligned EH pointer extends past .eh_frame")
        value = int.from_bytes(data[cursor : cursor + 8], "little")
        cursor += 8
        return value, cursor
    fmt = encoding & 0x0F
    if fmt == 0x00:
        size = 8
    elif fmt == 0x01:
        value, cursor = _uleb(data, cursor)
    elif fmt == 0x02:
        size = 2
    elif fmt == 0x03:
        size = 4
    elif fmt == 0x04:
        size = 8
    elif fmt == 0x09:
        value, cursor = _sleb(data, cursor)
    elif fmt == 0x0A:
        size = 2
    elif fmt == 0x0B:
        size = 4
    elif fmt == 0x0C:
        size = 8
    else:
        raise ValueError(f"unsupported DW_EH_PE format {fmt:#x}")
    if fmt in (0x01, 0x09):
        if application == 0x10:
            value += field_address
        elif application == 0x30:
            value += data_base if data_base is not None else field_address
    else:
        if cursor + size > len(data):
            raise ValueError("encoded pointer extends past .eh_frame")
        value = int.from_bytes(
            data[cursor : cursor + size], "little", signed=fmt in (0x0A, 0x0B, 0x0C)
        )
        cursor += size
        if application == 0x10:
            value += field_address
        elif application == 0x30:
            value += data_base if data_base is not None else field_address
    if encoding & 0x80:
        if deref is None:
            raise ValueError("indirect EH pointer is not dereferenced")
        value = deref(value)
    return value, cursor


def _cie(data: bytes, start: int, content: int, end: int) -> dict[str, Any] | None:
    if content + 4 > end or int.from_bytes(data[content : content + 4], "little") != 0:
        return None
    cursor = content + 4
    version = data[cursor]
    cursor += 1
    stop = data.find(b"\x00", cursor, end)
    if stop < 0:
        return None
    augmentation = data[cursor:stop].decode("ascii", errors="replace")
    cursor = stop + 1
    code_align, cursor = _uleb(data, cursor)
    data_align, cursor = _sleb(data, cursor)
    return_reg, cursor = _uleb(data, cursor)
    encoding = 0
    if augmentation.startswith("z"):
        aug_len, cursor = _uleb(data, cursor)
        aug_end = cursor + aug_len
        for letter in augmentation[1:]:
            if letter == "R":
                encoding = data[cursor]
                cursor += 1
            elif letter == "L":
                cursor += 1
            elif letter == "P":
                pointer_encoding = data[cursor]
                cursor += 1
                _, cursor = _encoded(data, cursor, pointer_encoding & 0x7F, 0)
            elif letter in ("S", "B"):
                continue
            else:
                break
        cursor = aug_end
    return {
        "version": version,
        "augmentation": augmentation,
        "code_align": code_align,
        "data_align": data_align,
        "return_register": return_reg,
        "fde_encoding": encoding,
        "content": content,
    }


def _unwind_ranges(data: bytes, info: ElfInfo) -> dict[str, Any]:
    eh = next((item for item in info.sections if item.name == ".eh_frame"), None)
    hdr = next((item for item in info.sections if item.name == ".eh_frame_hdr"), None)
    if eh is None and hdr is None:
        return {
            "format": "elf-unwind-ranges",
            "eh_frame": {"status": "absent"},
            "fde_count": 0,
            "record_count": 0,
            "ranges": [],
            "limitations": ("No .eh_frame or .eh_frame_hdr section is present.",),
        }
    header = None
    fde_count = None
    if hdr is not None:
        raw = _section_data(data, hdr)
        if len(raw) >= 8:
            version, ptr_enc, count_enc, table_enc = raw[0], raw[1], raw[2], raw[3]
            cursor = 4
            ptr_size = (
                4
                if ptr_enc in (0x03, 0x0B, 0x1B, 0x3B, 0x7B)
                else 8
                if ptr_enc in (0x04, 0x0C, 0x1C, 0x3C)
                else 0
            )
            cursor += ptr_size
            if count_enc in (0x03, 0x04) and cursor + (4 if count_enc == 0x03 else 8) <= len(raw):
                fde_count = int.from_bytes(
                    raw[cursor : cursor + (4 if count_enc == 0x03 else 8)], "little"
                )
            header = {
                "version": version,
                "eh_frame_ptr_encoding": ptr_enc,
                "fde_count_encoding": count_enc,
                "table_encoding": table_enc,
                "fde_count": fde_count,
            }
    ranges = []
    cies: dict[int, dict[str, Any]] = {}
    got = next((item for item in info.sections if item.name in (".got.plt", ".got")), None)
    data_base = got.addr if got is not None else None

    def deref(address: int) -> int:
        for section in info.sections:
            if section.addr <= address < section.addr + section.size:
                offset = section.offset + (address - section.addr)
                return int.from_bytes(data[offset : offset + 8], "little")
        return 0

    records = 0
    if eh is not None:
        raw = _section_data(data, eh)
        cursor = 0
        while cursor + 4 <= len(raw) and records < 100000:
            start = cursor
            length = struct.unpack_from("<I", raw, cursor)[0]
            size = 4
            if length == 0xFFFFFFFF and cursor + 12 <= len(raw):
                length = struct.unpack_from("<Q", raw, cursor + 4)[0]
                size = 12
            if length == 0:
                break
            if length < 4 or cursor + size + length > len(raw):
                break
            content = cursor + size
            end = content + length
            records += 1
            if int.from_bytes(raw[content : content + 4], "little") == 0:
                parsed = _cie(raw, start, content, end)
                if parsed is not None:
                    cies[start] = parsed
            else:
                cie_pointer = int.from_bytes(raw[content : content + 4], "little")
                cie = cies.get(content - cie_pointer)
                if cie is not None:
                    try:
                        field = content + 4
                        initial, field = _encoded(
                            raw,
                            field,
                            cie["fde_encoding"],
                            eh.addr + field,
                            data_base=data_base,
                            deref=deref,
                        )
                        range_encoding = cie["fde_encoding"] & 0x0F
                        if range_encoding in (0x01, 0x09):
                            size_value = 0
                            if range_encoding == 0x01:
                                size_value, field = _uleb(raw, field)
                            else:
                                size_value, field = _sleb(raw, field)
                        else:
                            width = {
                                0x02: 2,
                                0x03: 4,
                                0x04: 8,
                                0x0A: 2,
                                0x0B: 4,
                                0x0C: 8,
                                0x00: 8,
                            }.get(range_encoding, 0)
                            if width and field + width <= len(raw):
                                size_value = int.from_bytes(
                                    raw[field : field + width],
                                    "little",
                                    signed=range_encoding in (0x0A, 0x0B, 0x0C),
                                )
                                field += width
                            else:
                                size_value = 0
                        if initial and size_value > 0:
                            ranges.append(
                                {
                                    "start": initial,
                                    "end": initial + size_value,
                                    "size": size_value,
                                    "cie_index": list(cies).index(content - cie_pointer)
                                    if (content - cie_pointer) in cies
                                    else None,
                                }
                            )
                    except ValueError:
                        pass
            cursor = end
    return {
        "format": "elf-unwind-ranges",
        "eh_frame": {
            "status": "present",
            "section_size": 0 if eh is None else eh.size,
            "header": header,
            "record_count": records,
            "cie_count": len(cies),
        },
        "fde_count": fde_count,
        "record_count": records,
        "ranges": ranges[:1000],
        "range_count": len(ranges),
        "limitations": (
            "FDE ranges use the CIE pointer encoding; indirect and unsupported encodings are skipped.",
        ),
    }


def _dwarf_units(data: bytes, info: ElfInfo) -> dict[str, Any]:
    section = next((item for item in info.sections if item.name == ".debug_info"), None)
    if section is None:
        return {
            "format": "dwarf-units",
            "has_debug_info": False,
            "unit_count": 0,
            "units": [],
            "limitations": ("No .debug_info section is present.",),
        }
    raw = _section_data(data, section)
    cursor = 0
    units: list[dict[str, Any]] = []
    while cursor + 4 <= len(raw) and len(units) < 10000:
        start = cursor
        length = struct.unpack_from("<I", raw, cursor)[0]
        cursor += 4
        offset_size = 4
        if length == 0xFFFFFFFF and cursor + 8 <= len(raw):
            length = struct.unpack_from("<Q", raw, cursor)[0]
            cursor += 8
            offset_size = 8
        if length == 0:
            break
        end = cursor + length
        if end > len(raw) or end <= cursor:
            break
        if cursor + 2 > end:
            break
        version = struct.unpack_from("<H", raw, cursor)[0]
        cursor += 2
        try:
            if version >= 5:
                if cursor + 3 > end:
                    break
                unit_type = raw[cursor]
                address_size = raw[cursor + 1]
                abbrev_offset = (
                    struct.unpack_from("<Q", raw, cursor + 2)[0]
                    if offset_size == 8
                    else struct.unpack_from("<I", raw, cursor + 2)[0]
                )
            else:
                if cursor + offset_size + 1 > end:
                    break
                abbrev_offset = (
                    struct.unpack_from("<Q", raw, cursor)[0]
                    if offset_size == 8
                    else struct.unpack_from("<I", raw, cursor)[0]
                )
                cursor += offset_size
                address_size = raw[cursor]
                unit_type = None
        except struct.error:
            break
        units.append(
            {
                "offset": start,
                "length": length,
                "version": version,
                "unit_type": unit_type,
                "address_size": address_size,
                "abbrev_offset": abbrev_offset,
            }
        )
        cursor = end
    return {
        "format": "dwarf-units",
        "has_debug_info": True,
        "unit_count": len(units),
        "units": units[:1000],
        "limitations": (
            "Compilation-unit headers are decoded; DIE names and line tables are not resolved.",
        ),
    }


def _kernel_module(data: bytes, info: ElfInfo) -> dict[str, Any]:
    section = next((item for item in info.sections if item.name == ".modinfo"), None)
    entries: list[dict[str, str]] = []
    if section is not None:
        raw = _section_data(data, section)
        for item in raw.split(b"\x00"):
            if not item:
                continue
            key, separator, value = item.decode("utf-8", errors="replace").partition("=")
            if separator:
                entries.append({"key": key, "value": value})
            if len(entries) >= 512:
                break
    versions = next((item for item in info.sections if item.name == "__versions"), None)
    this_module = next(
        (item for item in info.sections if item.name == ".gnu.linkonce.this_module"), None
    )
    signature = next(
        (item for item in info.sections if item.name in (".module_sig", ".signature")), None
    )
    return {
        "format": "kernel-module",
        "is_kernel_module": this_module is not None or section is not None,
        "modinfo": entries,
        "modinfo_count": len(entries),
        "has_this_module": this_module is not None,
        "versions_size": None if versions is None else versions.size,
        "has_signature": signature is not None,
        "limitations": ("Modinfo values are reported as strings; no signature verification.",),
    }


__all__ = ["ElfDetailsProvider"]

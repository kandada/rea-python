from __future__ import annotations

import struct
from pathlib import Path

from rea_mcp.domain.binary_target import parse_binary_target
from rea_mcp.providers.upstream7_more2 import Upstream7RemainingProvider


def _run(operation: str, path: Path, parameters: dict | None = None):
    target = parse_binary_target(path)
    assert target.ok
    result = Upstream7RemainingProvider().analyze(operation, target.value, parameters or {}, None)
    assert result.ok, result
    return result.value.result


def test_baml_labview_evtx_nettrace(tmp_path: Path) -> None:
    baml = tmp_path / "app.baml"
    baml.write_bytes(b"MSBAML" + b"DemoType\x00")
    assert _run("inspect_baml", baml)["has_marker"] is True
    labview = tmp_path / "demo.vi"
    labview.write_bytes(b"RSRC" + b"LVCC" + b"demo")
    assert _run("inspect_labview_artifact", labview)["is_labview"] is True
    evtx = tmp_path / "demo.evtx"
    evtx.write_bytes(b"ElfFile\x00" + b"\x00" * (4096 - 8) + b"ElfChnk\x00")
    result = _run("inspect_evtx_archive", evtx)
    assert result["header_magic"] is True
    assert result["chunk_count"] == 1
    trace = tmp_path / "demo.etl"
    trace.write_bytes(b"header\x00sample-event")
    assert "sample-event" in _run("inspect_nettrace", trace)["strings"]


def test_minidump_firmware_mmio_and_hardware_text(tmp_path: Path) -> None:
    dump = tmp_path / "demo.dmp"
    header = bytearray(32)
    header[:4] = b"MDMP"
    struct.pack_into("<IIIIIQ", header, 4, 0xA793, 1, 32, 0, 1, 0)
    dump.write_bytes(bytes(header) + struct.pack("<III", 3, 16, 48))
    result = _run("inspect_windows_minidump", dump)
    assert result["stream_count"] == 1
    assert result["streams"][0]["type"] == 3

    firmware = tmp_path / "firmware.bin"
    firmware.write_bytes(struct.pack("<I", 0x40001000) + b"\x00" * 8)
    mmio = _run("inspect_firmware_mmio", firmware)
    assert mmio["candidates"][0]["address"] == "0x40001000"
    asm = tmp_path / "proc.txt"
    asm.write_text("mrs r0, control\nout 0x10, al\nmov r1, r0\n", encoding="utf-8")
    hardware = _run("inspect_procedure_hardware_instructions", asm)
    assert hardware["instruction_count"] == 2

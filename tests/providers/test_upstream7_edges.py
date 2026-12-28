from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path

from rea_mcp.domain.binary_target import parse_binary_target
from rea_mcp.providers.upstream7 import Upstream7Provider
from rea_mcp.providers.upstream7_more import Upstream7MoreProvider
from rea_mcp.providers.upstream7_more2 import Upstream7RemainingProvider


def _target(path: Path):
    result = parse_binary_target(path)
    assert result.ok
    return result.value


def test_wheel_record_coverage_and_cargo_edges(tmp_path: Path) -> None:
    wheel = tmp_path / "demo.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("demo.py", "x = 1\n")  # intentionally unrecorded
        archive.writestr("demo-1.0.dist-info/METADATA", "Name: demo\nVersion: 1\n")
        archive.writestr("demo-1.0.dist-info/RECORD", "missing.py,sha256=x,1\n")
    result = Upstream7Provider().analyze("inspect_python_wheel", _target(wheel), {}, None)
    assert result.ok
    assert "demo.py" in result.value.result["unrecorded_files"]
    assert "missing.py" in result.value.result["missing_files"]

    cargo = tmp_path / "Cargo.toml"
    cargo.write_text("[package]\nname='x'\nversion='0.1.0'\n", encoding="utf-8")
    parsed = Upstream7Provider().analyze("inspect_cargo_manifest", _target(cargo), {}, None)
    assert parsed.ok
    assert parsed.value.result["name"] == "x"
    assert parsed.value.result["dependency_count"] == 0


def test_provider_errors_and_unknown_toolchain(tmp_path: Path) -> None:
    path = tmp_path / "plain.bin"
    path.write_bytes(b"nothing special")
    provider = Upstream7Provider()
    assert provider.analyze("identify_native_toolchain", _target(path), {}, None).ok
    assert provider.analyze("not_an_operation", _target(path), {}, None).ok is False
    bad_macho = tmp_path / "bad.macho"
    bad_macho.write_bytes(b"not macho")
    result = Upstream7MoreProvider().analyze(
        "inspect_macho_function_starts", _target(bad_macho), {}, None
    )
    assert not result.ok


def test_more2_edge_parsers(tmp_path: Path) -> None:
    path = tmp_path / "plain.bin"
    path.write_bytes(b"nothing")
    provider = Upstream7RemainingProvider()
    assert (
        provider.analyze("inspect_baml", _target(path), {}, None).value.result["has_marker"]
        is False
    )
    assert (
        provider.analyze("inspect_labview_artifact", _target(path), {}, None).value.result[
            "is_labview"
        ]
        is False
    )
    assert (
        "nothing"
        in provider.analyze("inspect_nettrace", _target(path), {}, None).value.result["strings"]
    )
    assert (
        provider.analyze("inspect_firmware_mmio", _target(path), {}, None).value.result[
            "candidate_count"
        ]
        == 0
    )
    assert (
        provider.analyze(
            "inspect_procedure_hardware_instructions", _target(path), {}, None
        ).value.result["instruction_count"]
        == 0
    )
    assert not provider.analyze("not_an_operation", _target(path), {}, None).ok


def test_evtx_record_and_minidump_streams(tmp_path: Path) -> None:
    evtx = bytearray(4096 + 512)
    evtx[:8] = b"ElfFile\x00"
    evtx[4096:4104] = b"ElfChnk\x00"
    record = bytearray(24)
    record[:4] = struct.pack("<I", 0x2A2A)
    struct.pack_into("<I", record, 4, 24)
    struct.pack_into("<Q", record, 8, 42)
    evtx.extend(record)
    evtx_path = tmp_path / "a.evtx"
    evtx_path.write_bytes(evtx)
    result = Upstream7RemainingProvider().analyze(
        "inspect_evtx_archive", _target(evtx_path), {}, None
    )
    assert result.ok
    assert result.value.result["record_count"] == 1
    assert result.value.result["records"][0]["record_id"] == 42

    dump = bytearray(512)
    dump[:4] = b"MDMP"
    struct.pack_into("<IIIIIQ", dump, 4, 0xA793, 2, 32, 0, 1, 0)
    struct.pack_into("<III", dump, 32, 3, 52, 64)
    struct.pack_into("<III", dump, 44, 4, 112, 120)
    struct.pack_into("<I", dump, 64, 1)
    struct.pack_into("<I", dump, 68, 99)
    struct.pack_into("<I", dump, 120, 1)
    dump[124:132] = struct.pack("<Q", 0x1000)
    struct.pack_into("<I", dump, 132, 0x200)
    struct.pack_into("<I", dump, 144, 240)
    struct.pack_into("<I", dump, 240, 10)
    dump[244:254] = "a.dll".encode("utf-16-le")
    dump_path = tmp_path / "a.dmp"
    dump_path.write_bytes(dump)
    result = Upstream7RemainingProvider().analyze(
        "inspect_windows_minidump", _target(dump_path), {}, None
    )
    assert result.ok
    assert result.value.result["threads"][0]["thread_id"] == 99
    assert result.value.result["modules"][0]["name"] == "a.dll"


def test_solidity_and_profile_edges(tmp_path: Path) -> None:
    abi = tmp_path / "args.hex"
    abi.write_text("0x", encoding="utf-8")
    assert (
        Upstream7MoreProvider()
        .analyze("decode_solidity_abi_payload", _target(abi), {}, None)
        .value.result["word_count"]
        == 0
    )
    mapping = tmp_path / "map.json"
    mapping.write_text(json.dumps({"sources": []}), encoding="utf-8")
    assert Upstream7MoreProvider().analyze("map_solidity_source", _target(mapping), {}, None).ok
    profile = tmp_path / "bad.mobileprovision"
    profile.write_bytes(b"not plist")
    assert (
        not Upstream7MoreProvider()
        .analyze("inspect_provisioning_profile", _target(profile), {}, None)
        .ok
    )

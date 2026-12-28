from __future__ import annotations

import json
import plistlib
import struct
from pathlib import Path

from rea_mcp.domain.binary_target import parse_binary_target
from rea_mcp.providers.upstream7_more import Upstream7MoreProvider


def _target(path: Path):
    result = parse_binary_target(path)
    assert result.ok
    return result.value


def _run(operation: str, path: Path, parameters: dict | None = None):
    result = Upstream7MoreProvider().analyze(operation, _target(path), parameters or {}, None)
    assert result.ok, result
    return result.value.result


def test_cluster_signature_and_yara(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    root.mkdir()
    (root / "a.bin").write_bytes(b"hello")
    (root / "b.txt").write_text("x", encoding="utf-8")
    clustered = _run("cluster_artifacts", root)
    assert clustered["file_count"] == 2
    sig = _run("derive_byte_signature", root / "a.bin")
    assert sig["hex"] == b"hello".hex()
    assert sig["yara_rule"]
    rule = tmp_path / "rules.yar"
    rule.write_text('rule demo { strings: $a = "hello" condition: $a }', encoding="utf-8")
    matches = _run("inspect_yara_matches", root / "a.bin", {"rule_path": str(rule)})
    assert matches["matches"][0]["rule"] == "demo"


def test_macho_function_starts(tmp_path: Path) -> None:
    header = bytearray(32)
    header[:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<I", header, 16, 2)
    segment = bytearray(72)
    struct.pack_into("<II", segment, 0, 0x19, 72)
    segment[8:24] = b"__TEXT".ljust(16, b"\x00")
    struct.pack_into("<Q", segment, 24, 0x100000000)
    function_starts = b"\x10\x20\x00"
    command = struct.pack("<IIII", 0x26, 16, 32 + 72 + 16, len(function_starts))
    path = tmp_path / "app.macho"
    path.write_bytes(bytes(header) + bytes(segment) + command + function_starts)
    result = _run("inspect_macho_function_starts", path)
    assert result["starts"] == ["0x100000010", "0x100000030"]


def test_protobuf_profile_delphi_esp_nvs(tmp_path: Path) -> None:
    pb = tmp_path / "descriptor.pb"
    pb.write_bytes(b"\x08\x07\x12\x02hi")
    assert _run("recover_protobuf_descriptors", pb)["field_count"] == 2

    profile = tmp_path / "demo.mobileprovision"
    profile.write_bytes(
        b"prefix"
        + plistlib.dumps({"Name": "Demo", "UUID": "u", "TeamIdentifier": ["T"]})
        + b"suffix"
    )
    result = _run("inspect_provisioning_profile", profile)
    assert result["name"] == "Demo"

    delphi = tmp_path / "demo.map"
    delphi.write_text(" 0001:00001000       Foo\n", encoding="utf-8")
    assert _run("inspect_delphi_map", delphi)["entry_count"] == 1

    nvs = bytearray(4096)
    struct.pack_into("<I", nvs, 32, 1)
    nvs[36:39] = bytes([1, 1, 1])
    nvs[40:44] = b"key\x00"
    nvs_path = tmp_path / "nvs.bin"
    nvs_path.write_bytes(nvs)
    assert _run("inspect_esp_nvs", nvs_path)["page_count"] == 1


def test_solidity_and_managed_features(tmp_path: Path, pe_clr_file: Path) -> None:
    abi = tmp_path / "args.hex"
    abi.write_text("0x" + "00" * 31 + "01", encoding="utf-8")
    assert _run("decode_solidity_abi_payload", abi)["word_count"] == 1
    source_map = tmp_path / "source.map"
    source_map.write_text(
        json.dumps({"version": 3, "sources": ["a.sol"], "mappings": "AAAA;BBBB"}), encoding="utf-8"
    )
    assert _run("map_solidity_source", source_map)["mapping_segments"] == 2
    metadata = tmp_path / "metadata.json"
    metadata.write_text(
        json.dumps({"compiler": {"version": "0.8.20"}, "language": "Solidity", "sources": {}}),
        encoding="utf-8",
    )
    assert _run("verify_solidity_metadata", metadata)["language"] == "Solidity"
    managed = _run("inventory_managed_features", pe_clr_file)
    assert managed["format"] == "managed-features"

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

from rea_mcp.domain.binary_target import parse_binary_target
from rea_mcp.providers.java import JavaProvider
from rea_mcp.providers.upstream7 import Upstream7Provider
from tests.providers.test_java import _class


def _target(path: Path):
    result = parse_binary_target(path)
    assert result.ok
    return result.value


def test_file_strings_toolchain_and_firmware(tmp_path: Path) -> None:
    provider = Upstream7Provider()
    path = tmp_path / "blob.bin"
    path.write_bytes(b"\x00hello-strings\x00go1.22.3\x00\x13\x00\x00\x00\x55\x48\x89\xe5")
    strings = provider.analyze("inspect_file_strings", _target(path), {}, None)
    assert strings.ok
    assert any(item["text"] == "hello-strings" for item in strings.value.result["strings"])
    toolchain = provider.analyze("identify_native_toolchain", _target(path), {}, None)
    assert toolchain.ok
    assert any(item["toolchain"] == "go" for item in toolchain.value.result["candidates"])
    arch = provider.analyze("inspect_firmware_architecture_candidates", _target(path), {}, None)
    assert arch.ok
    assert any(item["architecture"] == "riscv" for item in arch.value.result["candidates"])
    vectors = tmp_path / "vectors.bin"
    vectors.write_bytes(struct.pack("<4I", 0x20001000, 0x20002000, 0, 0x1000))
    result = provider.analyze(
        "inspect_firmware_vector_table", _target(vectors), {"entries": 4}, None
    )
    assert result.ok
    assert result.value.result["candidate_count"] == 3


def test_cargo_manifest_and_python_wheel(tmp_path: Path) -> None:
    provider = Upstream7Provider()
    cargo = tmp_path / "Cargo.toml"
    cargo.write_text(
        '[package]\nname = "demo"\nversion = "1.2.3"\n[dependencies]\nserde = "1"\n',
        encoding="utf-8",
    )
    result = provider.analyze("inspect_cargo_manifest", _target(cargo), {}, None)
    assert result.ok
    assert result.value.result["name"] == "demo"
    assert result.value.result["dependency_count"] == 1

    wheel = tmp_path / "demo-1.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(
            "demo-1.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: demo\nVersion: 1.0\nRequires-Dist: requests\n",
        )
        archive.writestr("demo-1.0.dist-info/RECORD", "demo.py,sha256=x,1\n")
        archive.writestr("demo.py", "x = 1\n")
    result = provider.analyze("inspect_python_wheel", _target(wheel), {}, None)
    assert result.ok
    assert result.value.result["name"] == "demo"
    assert result.value.result["requires_dist"] == ["requests"]


def test_uniffi_and_jvm_members(tmp_path: Path) -> None:
    provider = Upstream7Provider()
    path = tmp_path / "lib.so"
    path.write_bytes(b"uniffi_demo_init\x00uniffi_demo_add\x00")
    result = provider.analyze("inspect_uniffi_library", _target(path), {}, None)
    assert result.ok
    assert result.value.result["candidate_count"] >= 2

    cls = tmp_path / "Main.class"
    cls.write_bytes(_class())
    java = JavaProvider()
    members = java.analyze("inspect_jvm_members", _target(cls), {}, None)
    assert members.ok
    assert members.value.result["methods"][0]["name"] == "main"
    backend = java.analyze("inspect_jvm_decompiler", _target(cls), {}, None)
    assert backend.ok
    assert "available" in backend.value.result

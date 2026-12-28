from __future__ import annotations

import struct
from pathlib import Path

from rea_mcp.domain.binary_target import parse_binary_target
from rea_mcp.providers.elf_details import ElfDetailsProvider
from tests.conftest import build_elf


def _target(path: Path):
    result = parse_binary_target(path)
    assert result.ok
    return result.value


def test_elf_details_alternate_debug_and_no_dynamic(tmp_path: Path) -> None:
    path = tmp_path / "plain.elf"
    path.write_bytes(
        build_elf(
            {
                ".gnu_debugaltlink": b"alt.debug\x00" + b"\xaa\xbb",
                ".gnu_debuglink": b"main.debug\x00" + struct.pack("<I", 0x1234),
                ".text": b"\x90",
            }
        )
    )
    provider = ElfDetailsProvider()
    debug = provider.analyze("inspect_elf_debug_link", _target(path), {}, None)
    assert debug.ok
    assert debug.value.result["debugaltlink"] == {
        "filename": "alt.debug",
        "build_id": "aabb",
    }
    assert debug.value.result["debuglink"]["crc32"] == "0x1234"
    deps = provider.analyze("inspect_elf_dependencies", _target(path), {}, None)
    assert deps.ok
    assert deps.value.result["needed"] == []
    assert deps.value.result["limitations"]
    assert not provider.analyze("other", _target(path), {}, None).ok


def test_elf_details_kernel_and_unwind_absence(tmp_path: Path) -> None:
    path = tmp_path / "plain.elf"
    path.write_bytes(build_elf({".text": b"\x90"}))
    provider = ElfDetailsProvider()
    kernel = provider.analyze("inspect_kernel_module", _target(path), {}, None)
    assert kernel.ok
    assert kernel.value.result["is_kernel_module"] is False
    unwind = provider.analyze("inspect_elf_unwind_ranges", _target(path), {}, None)
    assert unwind.ok
    assert unwind.value.result["eh_frame"]["status"] == "absent"

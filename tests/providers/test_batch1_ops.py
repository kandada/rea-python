from __future__ import annotations

import json
import struct
from pathlib import Path

from rea_mcp.domain.binary_target import parse_binary_target
from rea_mcp.providers.binary_layout import BinaryLayoutProvider
from rea_mcp.providers.upstream68 import Upstream68Provider
from tests.providers.test_upstream68 import _fdt
from tests.providers.test_upstream68_edges import _large_pe


def _target(path: Path):
    result = parse_binary_target(path)
    assert result.ok
    return result.value


def test_pe_dedicated_imports_config_and_overlay(tmp_path: Path) -> None:
    data = _large_pe()
    dirs = struct.unpack_from("<I", data, 0x3C)[0] + 24 + 112
    struct.pack_into("<II", data, dirs + 8, 0x1900, 40)
    struct.pack_into("<II", data, dirs + 9 * 8, 0x1700, 40)
    struct.pack_into("<II", data, dirs + 10 * 8, 0x1600, 160)
    # Reuse the helper layout from the full PE test.
    from tests.providers.test_upstream68_edges import _nullable, _put

    _put(data, 0x1900, 0, struct.pack("<IIIII", 0, 0, 0, 0x1940, 0x1960))
    _put(data, 0x1940, 0, _nullable("KERNEL32.dll"))
    _put(data, 0x1960, 0, struct.pack("<Q", 0x1980) + struct.pack("<Q", 0))
    _put(data, 0x1980, 0, struct.pack("<H", 1) + _nullable("ExitProcess"))
    _put(data, 0x1700, 0, struct.pack("<QQQQII", 0, 0, 0, 0, 0, 0))
    _put(data, 0x1600, 88, struct.pack("<Q", 0x140002000))
    data.extend(b"OVERLAY")
    path = tmp_path / "full.exe"
    path.write_bytes(data)
    provider = Upstream68Provider()
    imports = provider.analyze("inspect_pe_imports", _target(path), {}, None)
    assert imports.ok
    assert imports.value.result["import_count"] == 1
    config = provider.analyze("inspect_pe_load_config", _target(path), {}, None)
    assert config.ok
    assert config.value.result["load_config"]["security_cookie"] == "0x140002000"
    overlay = provider.analyze("inspect_pe_overlay", _target(path), {}, None)
    assert overlay.ok
    assert overlay.value.result["has_overlay"] is True
    assert overlay.value.result["overlay"]["size"] == 7


def test_devicetree_alias_and_ips(tmp_path: Path) -> None:
    fdt = tmp_path / "board.dtb"
    fdt.write_bytes(_fdt())
    result = Upstream68Provider().analyze("inspect_devicetree", _target(fdt), {}, None)
    assert result.ok
    assert result.value.result["node_count"] >= 1

    ips = tmp_path / "crash.ips"
    ips.write_text(
        '{"bug_type":"309","name":"Demo","exception":{"type":"EXC_BAD_ACCESS"},'
        '"threads":[{},{}],"usedImages":[{},{}]}',
        encoding="utf-8",
    )
    result = Upstream68Provider().analyze("inspect_apple_ips", _target(ips), {}, None)
    assert result.ok
    assert result.value.result["threads"] == 2
    assert result.value.result["images"] == 2
    assert result.value.result["is_crash"] is True

    two_line = tmp_path / "two.ips"
    two_line.write_text(
        '{"timestamp":"now"}\n' + json.dumps({"bug_type": "288", "name": "App"}),
        encoding="utf-8",
    )
    result = Upstream68Provider().analyze("inspect_apple_ips", _target(two_line), {}, None)
    assert result.ok
    assert result.value.result["bug_type"] == "288"


def test_binary_hardening_and_macho(elf_file: Path, pe_file: Path, macho_file: Path) -> None:
    provider = BinaryLayoutProvider()
    for path in (elf_file, pe_file):
        result = provider.analyze("inspect_binary_hardening", _target(path), {}, None)
        assert result.ok
        assert result.value.result["mitigations"]
    macho = provider.analyze("inspect_macho", _target(macho_file), {}, None)
    assert macho.ok
    assert macho.value.result["format"] == "mach-o"
    hardening = provider.analyze("inspect_binary_hardening", _target(macho_file), {}, None)
    assert hardening.ok
    assert hardening.value.result["format"] == "mach-o"
    wrong = provider.analyze("inspect_macho", _target(elf_file), {}, None)
    assert not wrong.ok


def _elf_with_dynamic() -> bytes:
    string_table = b"\x00libc.so.6\x00libdemo.so\x00/opt/lib:/usr/lib\x00/run/lib\x00"
    needed = string_table.index(b"libc.so.6")
    soname = string_table.index(b"libdemo.so")
    rpath = string_table.index(b"/opt/lib")
    runpath = string_table.index(b"/run/lib")
    dynamic = b"".join(
        struct.pack("<QQ", tag, value)
        for tag, value in (
            (1, needed),
            (14, soname),
            (15, rpath),
            (29, runpath),
            (5, 0x400200),
            (10, len(string_table)),
            (0, 0),
        )
    )
    header = bytearray(0x40)
    header[:4] = b"\x7fELF"
    header[4:8] = bytes([2, 1, 1, 0])
    struct.pack_into("<HHI", header, 16, 2, 0x3E, 1)
    struct.pack_into("<Q", header, 32, 0x40)
    struct.pack_into("<HH", header, 54, 56, 2)
    phdr = struct.pack("<IIQQQQQQ", 1, 4, 0, 0x400000, 0x400000, 0x400, 0x400, 8)
    phdr += struct.pack("<IIQQQQQQ", 2, 6, 0x300, 0x400300, 0x400300, len(dynamic), len(dynamic), 8)
    data = bytearray(header) + phdr
    data.extend(b"\x00" * (0x200 - len(data)))
    data.extend(string_table)
    data.extend(b"\x00" * (0x300 - len(data)))
    data.extend(dynamic)
    return bytes(data)


def test_elf_dependencies_debuglink_and_kernel_module(tmp_path: Path) -> None:
    from rea_mcp.providers.elf_details import ElfDetailsProvider
    from tests.conftest import build_elf

    dynamic = tmp_path / "dyn.elf"
    dynamic.write_bytes(_elf_with_dynamic())
    provider = ElfDetailsProvider()
    deps = provider.analyze("inspect_elf_dependencies", _target(dynamic), {}, None)
    assert deps.ok, deps
    assert deps.value.result["needed"] == ["libc.so.6"]
    assert deps.value.result["soname"] == "libdemo.so"
    assert deps.value.result["rpath"] == ["/opt/lib", "/usr/lib"]
    assert deps.value.result["runpath"] == ["/run/lib"]

    note = struct.pack("<III", 4, 4, 3) + b"GNU\x00" + b"\xaa\xbb\xcc\xdd"
    module = tmp_path / "demo.ko"
    module.write_bytes(
        build_elf(
            {
                ".gnu_debuglink": b"demo.debug\x00" + struct.pack("<I", 0x12345678),
                ".note.gnu.build-id": note,
                ".debug_info": b"debug",
                ".modinfo": b"name=demo\x00license=MIT\x00",
                ".gnu.linkonce.this_module": b"module",
                "__versions": b"\x00" * 16,
            }
        )
    )
    debug = provider.analyze("inspect_elf_debug_link", _target(module), {}, None)
    assert debug.ok
    assert debug.value.result["debuglink"]["filename"] == "demo.debug"
    assert debug.value.result["build_id"] == "aabbccdd"
    assert ".debug_info" in debug.value.result["debug_sections"]
    kernel = provider.analyze("inspect_kernel_module", _target(module), {}, None)
    assert kernel.ok
    assert kernel.value.result["is_kernel_module"] is True
    assert kernel.value.result["modinfo_count"] == 2
    assert kernel.value.result["has_this_module"] is True


def _tar_gz(files: dict[str, bytes]) -> bytes:
    import io
    import tarfile

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, payload in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _ar(files: dict[str, bytes]) -> bytes:
    output = bytearray(b"!<arch>\n")
    for name, payload in files.items():
        header = f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(payload):<10}`\n".encode()
        output.extend(header)
        output.extend(payload)
        if len(payload) & 1:
            output.extend(b"\n")
    return bytes(output)


def test_deb_nuget_vsix_oci_and_lnk(tmp_path: Path) -> None:
    from rea_mcp.providers.package_artifacts import PackageArtifactsProvider

    provider = PackageArtifactsProvider()
    deb = tmp_path / "demo.deb"
    deb.write_bytes(
        _ar(
            {
                "debian-binary": b"2.0\n",
                "control.tar.gz": _tar_gz(
                    {
                        "control": b"Package: demo\nVersion: 1.2.3\nArchitecture: arm64\n",
                        "postinst": b"#!/bin/sh\n",
                    }
                ),
                "data.tar.gz": _tar_gz({"usr/bin/demo": b"bin"}),
            }
        )
    )
    result = provider.analyze("inspect_deb_package", _target(deb), {}, None)
    assert result.ok, result
    assert result.value.result["package"] == "demo"
    assert result.value.result["maintainer_scripts"] == ["postinst"]
    assert result.value.result["data_entry_count"] == 1

    import zipfile

    nupkg = tmp_path / "demo.nupkg"
    with zipfile.ZipFile(nupkg, "w") as archive:
        archive.writestr(
            "demo.nuspec",
            "<package><metadata><id>Demo</id><version>1.0.0</version>"
            '<authors>A</authors><dependencies><dependency id="B" version="2"/>'
            "</dependencies></metadata></package>",
        )
        archive.writestr("lib/net8.0/demo.dll", b"dll")
    result = provider.analyze("inspect_nuget_nupkg", _target(nupkg), {}, None)
    assert result.ok
    assert result.value.result["id"] == "Demo"
    assert result.value.result["dependency_count"] == 1

    vsix = tmp_path / "demo.vsix"
    with zipfile.ZipFile(vsix, "w") as archive:
        archive.writestr(
            "extension.vsixmanifest",
            '<PackageManifest><Metadata><Identity Id="demo.ext" Version="1.0" Publisher="A"/>'
            "</Metadata></PackageManifest>",
        )
        archive.writestr("extension/main.js", b"x")
    result = provider.analyze("inspect_vsix_package", _target(vsix), {}, None)
    assert result.ok
    assert result.value.result["metadata"]["Id"] == "demo.ext"

    oci = tmp_path / "oci"
    (oci / "blobs/sha256").mkdir(parents=True)
    (oci / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}', encoding="utf-8")
    (oci / "index.json").write_text(
        '{"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json",'
        '"digest":"sha256:abc","size":12}]}',
        encoding="utf-8",
    )
    result = provider.analyze("inspect_oci_image_layout", _target(oci), {}, None)
    assert result.ok
    assert result.value.result["manifest_count"] == 1
    assert result.value.result["manifests"][0]["blob_present"] is False

    target = "C:\\Demo\\app.exe"
    encoded = target.encode("utf-16-le")
    lnk = tmp_path / "demo.lnk"
    header = bytearray(0x4C)
    struct.pack_into("<I", header, 0, 0x4C)
    struct.pack_into("<I", header, 20, 0x88)
    lnk.write_bytes(bytes(header) + struct.pack("<H", len(target)) + encoded)
    result = provider.analyze("inspect_windows_shortcut", _target(lnk), {}, None)
    assert result.ok
    assert result.value.result["target_path"] == target


def test_uefi_firmware_inventory_and_extract(tmp_path: Path) -> None:
    from rea_mcp.providers.uefi import UefiProvider

    volume = bytearray(0x100)
    volume[16:32] = b"G" * 16
    struct.pack_into("<Q", volume, 32, len(volume))
    volume[40:44] = b"_FVH"
    path = tmp_path / "firmware.bin"
    path.write_bytes(volume)
    provider = UefiProvider()
    result = provider.analyze("inspect_uefi_firmware", _target(path), {}, None)
    assert result.ok
    assert result.value.result["volume_count"] == 1
    assert result.value.result["volumes"][0]["length"] == 0x100
    output = tmp_path / "out"
    extracted = provider.analyze(
        "extract_uefi_firmware", _target(path), {"output_directory": str(output)}, None
    )
    assert extracted.ok
    assert extracted.value.result["extracted_count"] == 1
    assert list(output.glob("*.fv"))


def test_elf_dwarf_unit_headers(tmp_path: Path) -> None:
    from rea_mcp.providers.elf_details import ElfDetailsProvider
    from tests.conftest import build_elf

    def unit() -> bytes:
        payload = struct.pack("<H", 4) + struct.pack("<I", 0) + b"\x08" + b"\x00"
        return struct.pack("<I", len(payload)) + payload

    path = tmp_path / "debug.elf"
    path.write_bytes(build_elf({".debug_info": unit() + unit()}))
    result = ElfDetailsProvider().analyze("inspect_dwarf_units", _target(path), {}, None)
    assert result.ok
    assert result.value.result["unit_count"] == 2
    assert result.value.result["units"][0]["version"] == 4


def test_v8_code_cache_header_and_strings(tmp_path: Path) -> None:
    from rea_mcp.providers.v8_cache import V8CodeCacheProvider

    payload = b"hello-world" + b"\x00" + b"second-string"
    header = (
        struct.pack("<I", 0xC0DE1234)
        + struct.pack("<I", 1)
        + struct.pack("<I", 0x40000013)
        + struct.pack("<I", 2)
        + struct.pack("<I", 3)
        + struct.pack("<I", len(payload))
        + struct.pack("<I", 0)
    )
    path = tmp_path / "module.jsc"
    path.write_bytes(header + payload)
    result = V8CodeCacheProvider().analyze("inspect_v8_code_cache", _target(path), {}, None)
    assert result.ok, result
    data = result.value.result
    assert data["header"]["header_bytes"] == 28
    assert data["header"]["producer"] == "module"
    assert data["payload"]["bytes"] == len(payload)
    assert data["embedded_strings"]
    assert data["artifact"]["path"] == str(path.resolve())

    bad = tmp_path / "bad.jsc"
    bad.write_bytes(b"\x00" * 32)
    assert not V8CodeCacheProvider().analyze("inspect_v8_code_cache", _target(bad), {}, None).ok


def test_pe_unwind_ranges(tmp_path: Path) -> None:
    from rea_mcp.providers.pe_unwind import PeUnwindProvider
    from tests.conftest import build_pe

    data = bytearray(build_pe())
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    directory = e_lfanew + 24 + 112
    struct.pack_into("<II", data, directory + 3 * 8, 0x1100, 12)
    text = 0x200
    struct.pack_into("<III", data, text + 0x100, 0x1000, 0x1010, 0x1000)
    struct.pack_into("<BBBB", data, text, 1, 0, 0, 0)
    path = tmp_path / "app.exe"
    path.write_bytes(data)
    result = PeUnwindProvider().analyze("inspect_pe_unwind_ranges", _target(path), {}, None)
    assert result.ok, result
    assert result.value.result["exception_directory"]["status"] == "present"
    assert result.value.result["entry_count"] == 1
    assert result.value.result["entries"][0]["begin_rva"] == 0x1000


def test_uefi_nvram_and_ntfs_journal(tmp_path: Path) -> None:
    from rea_mcp.providers.ntfs import NtfsJournalProvider
    from rea_mcp.providers.uefi import UefiProvider

    name = "Setup".encode("utf-16-le")
    nvram = b"NVAR" + struct.pack("<H", len("Setup")) + name
    nvram_path = tmp_path / "nvram.bin"
    nvram_path.write_bytes(nvram)
    result = UefiProvider().analyze("inspect_uefi_nvram", _target(nvram_path), {}, None)
    assert result.ok
    assert result.value.result["store_count"] == 1
    assert result.value.result["variables"][0]["name"] == "Setup"

    mft_record = bytearray(1024)
    mft_record[:4] = b"FILE"
    struct.pack_into("<H", mft_record, 16, 1)
    struct.pack_into("<H", mft_record, 20, 56)
    struct.pack_into("<H", mft_record, 22, 1)
    struct.pack_into("<I", mft_record, 24, 200)
    struct.pack_into("<I", mft_record, 44, 5)
    name_bytes = "test.txt".encode("utf-16-le")
    value = (
        struct.pack("<Q", 5)
        + b"\x00" * 32
        + b"\x00" * 16
        + b"\x00" * 8
        + bytes([len("test.txt"), 1])
        + name_bytes
    )
    attribute = bytearray(24)
    struct.pack_into("<I", attribute, 0, 0x30)
    struct.pack_into("<I", attribute, 4, 112)
    struct.pack_into("<I", attribute, 16, len(value))
    struct.pack_into("<H", attribute, 20, 24)
    attribute.extend(value)
    attribute.extend(b"\x00" * (112 - len(attribute)))
    mft_record[56 : 56 + 112] = attribute
    struct.pack_into("<I", mft_record, 56 + 112, 0xFFFFFFFF)
    mft = tmp_path / "MFT"
    mft.write_bytes(mft_record)
    usn_name = "test.txt".encode("utf-16-le")
    usn = (
        struct.pack(
            "<IHHQQqQIIIIHH",
            76,
            2,
            0,
            5,
            5,
            1,
            0,
            1,
            0,
            0,
            0,
            len(usn_name),
            60,
        )
        + usn_name
    )
    journal = tmp_path / "UsnJrnl-J"
    journal.write_bytes(usn)
    result = NtfsJournalProvider().analyze(
        "inspect_ntfs_journal", _target(mft), {"journal_path": str(journal)}, None
    )
    assert result.ok
    assert result.value.result["mft"]["record_count"] == 1
    assert result.value.result["journal"]["record_count"] == 1
    assert result.value.result["journal"]["rows"][0]["name"] == "test.txt"
    assert result.value.result["journal"]["rows"][0]["mft_name"] == "test.txt"


def test_elf_unwind_inventory(tmp_path: Path) -> None:
    from rea_mcp.providers.elf_details import ElfDetailsProvider
    from tests.conftest import build_elf

    record = struct.pack("<I", 4) + b"\x00" * 4
    path = tmp_path / "unwind.elf"
    path.write_bytes(build_elf({".eh_frame": record + struct.pack("<I", 0)}))
    result = ElfDetailsProvider().analyze("inspect_elf_unwind_ranges", _target(path), {}, None)
    assert result.ok
    assert result.value.result["record_count"] >= 1


def test_uefi_ffs_files_and_sections(tmp_path: Path) -> None:
    from rea_mcp.providers.uefi import UefiProvider

    volume = bytearray(0x200)
    volume[16:32] = b"G" * 16
    struct.pack_into("<Q", volume, 32, len(volume))
    struct.pack_into("<H", volume, 48, 56)
    volume[40:44] = b"_FVH"
    file_offset = 56
    section = struct.pack("<I", 8)[:3] + b"\x02" + b"DATA"
    struct.pack_into("<I", volume, file_offset + 20, 24 + len(section))
    volume[file_offset : file_offset + 16] = b"F" * 16
    volume[file_offset + 18] = 2
    volume[file_offset + 24 : file_offset + 24 + len(section)] = section
    path = tmp_path / "ffs.bin"
    path.write_bytes(volume)
    result = UefiProvider().analyze("inspect_uefi_firmware", _target(path), {}, None)
    assert result.ok, result
    files = result.value.result["volumes"][0]["ffs_files"]
    assert files and files[0]["section_count"] == 1
    assert files[0]["sections"][0]["type"] == 2


def test_elf_unwind_fde_ranges(tmp_path: Path) -> None:
    from rea_mcp.providers.elf_details import ElfDetailsProvider
    from tests.conftest import build_elf

    def uleb(value: int) -> bytes:
        out = bytearray()
        while True:
            byte = value & 0x7F
            value >>= 7
            if value:
                out.append(byte | 0x80)
            else:
                out.append(byte)
                return bytes(out)

    def sleb(value: int) -> bytes:
        out = bytearray()
        more = True
        while more:
            byte = value & 0x7F
            value >>= 7
            more = (value != 0 or (byte & 0x40) != 0) and (value != -1 or (byte & 0x40) == 0)
            out.append(byte | (0x80 if more else 0))
        return bytes(out)

    cie_content = (
        struct.pack("<I", 0)
        + b"\x01"
        + b"zR\x00"
        + b"\x01"
        + sleb(-8)
        + b"\x10"
        + b"\x01"
        + b"\x1b"
    )
    cie = struct.pack("<I", len(cie_content)) + cie_content
    fde_start = len(cie) + 4
    field_offset = fde_start + 4
    initial = 0x1000 - field_offset
    fde_content = (
        struct.pack("<I", fde_start) + struct.pack("<i", initial) + struct.pack("<i", 0x10)
    )
    fde = struct.pack("<I", len(fde_content)) + fde_content
    path = tmp_path / "ranges.elf"
    path.write_bytes(build_elf({".eh_frame": cie + fde + b"\x00\x00\x00\x00"}))
    result = ElfDetailsProvider().analyze("inspect_elf_unwind_ranges", _target(path), {}, None)
    assert result.ok, result
    ranges = result.value.result["ranges"]
    assert ranges
    assert ranges[0]["start"] == 0x1000
    assert ranges[0]["size"] == 0x10


def test_uefi_lzma_guid_section(tmp_path: Path) -> None:
    import lzma

    from rea_mcp.providers.uefi import UefiProvider

    child = b"\x08\x00\x00\x19DATA"
    compressed = lzma.compress(child, format=lzma.FORMAT_ALONE)
    body = (
        bytes.fromhex("98584eee143959429d6edc7bd79403cf") + struct.pack("<HH", 20, 0) + compressed
    )
    section = (len(body) + 4).to_bytes(3, "little") + b"\x02" + body
    file_size = 24 + len(section)
    volume = bytearray(0x400)
    volume[16:32] = b"G" * 16
    struct.pack_into("<Q", volume, 32, len(volume))
    struct.pack_into("<H", volume, 48, 56)
    volume[40:44] = b"_FVH"
    volume[56:72] = b"F" * 16
    volume[56 + 18] = 2
    volume[56 + 20 : 56 + 23] = file_size.to_bytes(3, "little")
    volume[80 : 80 + len(section)] = section
    path = tmp_path / "lzma.bin"
    path.write_bytes(volume)
    result = UefiProvider().analyze("inspect_uefi_firmware", _target(path), {}, None)
    assert result.ok
    section_row = result.value.result["volumes"][0]["ffs_files"][0]["sections"][0]
    assert section_row["decoded_size"] == len(child)
    assert section_row["children"][0]["type"] == 0x19


def test_elf_encoded_pointer_aligned_and_indirect() -> None:
    from rea_mcp.providers.elf_details import _encoded

    assert _encoded(b"\x00" * 16, 1, 0x50, 0) == (0, 16)
    value, cursor = _encoded(
        struct.pack("<I", 8),
        0,
        0x93,
        0,
        deref=lambda address: 0x2000 if address == 8 else 0,
    )
    assert value == 0x2000
    assert cursor == 4


def test_uefi_provider_error_paths(tmp_path: Path) -> None:
    from rea_mcp.providers.uefi import UefiProvider

    path = tmp_path / "plain.bin"
    path.write_bytes(b"not firmware")
    provider = UefiProvider()
    result = provider.analyze("inspect_uefi_firmware", _target(path), {}, None)
    assert result.ok
    assert result.value.result["volume_count"] == 0
    assert not provider.analyze("extract_uefi_firmware", _target(path), {}, None).ok
    assert not provider.analyze("not_an_operation", _target(path), {}, None).ok

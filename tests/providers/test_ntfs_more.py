from __future__ import annotations

import struct
from pathlib import Path

from rea_mcp.domain.binary_target import parse_binary_target
from rea_mcp.providers.ntfs import NtfsJournalProvider, _apply_fixups, _filetime


def _target(path: Path):
    result = parse_binary_target(path)
    assert result.ok
    return result.value


def test_ntfs_provider_errors(tmp_path: Path) -> None:
    mft = tmp_path / "MFT"
    mft.write_bytes(b"")
    provider = NtfsJournalProvider()
    assert not provider.analyze("inspect_ntfs_journal", _target(mft), {}, None).ok
    assert not provider.analyze("other", _target(mft), {}, None).ok
    assert not provider.analyze(
        "inspect_ntfs_journal", _target(mft), {"journal_path": str(tmp_path / "missing")}, None
    ).ok


def test_ntfs_usn_v3_v4_and_fixups(tmp_path: Path) -> None:
    name = "x.txt".encode("utf-16-le")
    v3 = (
        struct.pack("<IHH", 74 + len(name), 3, 0)
        + b"\x01" * 16
        + b"\x02" * 16
        + struct.pack("<q", 5)
        + struct.pack("<Q", 0)
        + struct.pack("<IIII", 1, 0, 0, 0)
        + struct.pack("<H", len(name))
        + name
    )
    v4 = bytearray(76)
    struct.pack_into("<IHH", v4, 0, 76, 4, 0)
    journal = tmp_path / "J"
    journal.write_bytes(v3 + bytes(v4))
    mft = tmp_path / "MFT"
    mft.write_bytes(b"")
    result = NtfsJournalProvider().analyze(
        "inspect_ntfs_journal", _target(mft), {"journal_path": str(journal)}, None
    )
    assert result.ok
    rows = result.value.result["journal"]["rows"]
    assert rows[0]["major"] == 3
    assert rows[0]["name"] == "x.txt"
    assert rows[1]["major"] == 4
    assert rows[1]["name"] is None

    record = bytearray(1024)
    struct.pack_into("<HH", record, 4, 42, 2)
    record[42:46] = b"\x00\x00\xaa\xbb"
    record[510:512] = b"\xde\xad"
    fixed = _apply_fixups(record)
    assert fixed[510:512] == b"\xaa\xbb"
    assert _filetime(0) is None
    assert _filetime(1)

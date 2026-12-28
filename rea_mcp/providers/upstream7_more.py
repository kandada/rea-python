"""Additional upstream 7.x static artifacts (bounded, no execution)."""

from __future__ import annotations

import hashlib
import json
import plistlib
import re
import struct
from pathlib import Path
from typing import Any

from ..domain.analysis_error import AnalysisError, AnalysisInputError
from ..domain.analysis_profile import AnalysisProfile, ProviderIdentity
from ..domain.binary_target import BinaryTarget
from ..domain.result import Result, err, ok
from .base import AnalysisExecution, AnalysisProvider, CapabilityDescriptor, CapabilityEffects
from .registry import TargetSupport
from .upstream68 import _protobuf

_PROVIDER = ProviderIdentity(
    id="upstream7-more", name="REA-Python upstream 7.x extras", version="1"
)
_OPERATIONS = (
    "cluster_artifacts",
    "derive_byte_signature",
    "inspect_yara_matches",
    "inspect_macho_function_starts",
    "recover_protobuf_descriptors",
    "inventory_managed_features",
    "inspect_provisioning_profile",
    "inspect_delphi_map",
    "inspect_esp_nvs",
    "decode_solidity_abi_payload",
    "map_solidity_source",
    "verify_solidity_metadata",
)


class Upstream7MoreProvider(AnalysisProvider):
    def identity(self) -> ProviderIdentity:
        return _PROVIDER

    def capabilities(self) -> tuple[CapabilityDescriptor, ...]:
        return tuple(
            CapabilityDescriptor(
                operation=operation,
                provider=_PROVIDER,
                effects=CapabilityEffects(),
                limitations=("Static bounded inventory; no target execution.",),
            )
            for operation in _OPERATIONS
        )

    def supports(self, target: BinaryTarget) -> TargetSupport:
        return TargetSupport("supported")

    def analyze(
        self,
        operation: str,
        target: BinaryTarget,
        parameters: dict[str, Any],
        profile: AnalysisProfile | None,
    ) -> Result[AnalysisExecution, AnalysisError]:
        del profile
        if operation not in _OPERATIONS:
            return err(
                AnalysisInputError(
                    operation=operation, message=f"unsupported operation {operation}"
                )
            )
        path = Path(target.path)
        try:
            if operation == "cluster_artifacts":
                result = _cluster(path)
            elif operation == "derive_byte_signature":
                result = _signature(path, parameters)
            elif operation == "inspect_yara_matches":
                result = _yara(path, parameters)
            elif operation == "inspect_macho_function_starts":
                result = _macho_functions(path)
            elif operation == "recover_protobuf_descriptors":
                result = _protobuf_descriptor(path)
            elif operation == "inventory_managed_features":
                result = _managed_features(target)
            elif operation == "inspect_provisioning_profile":
                result = _profile(path)
            elif operation == "inspect_delphi_map":
                result = _delphi_map(path)
            elif operation == "inspect_esp_nvs":
                result = _esp_nvs(path)
            elif operation == "decode_solidity_abi_payload":
                result = _solidity_abi(path)
            elif operation == "map_solidity_source":
                result = _solidity_map(path)
            else:
                result = _solidity_metadata(path)
        except (OSError, ValueError, json.JSONDecodeError, plistlib.InvalidFileException) as cause:
            return err(AnalysisInputError(operation=operation, message=str(cause)))
        return ok(AnalysisExecution(result=result, provider=_PROVIDER))


def _cluster(path: Path) -> dict[str, Any]:
    files = [path] if path.is_file() else [item for item in path.rglob("*") if item.is_file()]
    clusters: dict[str, list[Path]] = {}
    for item in files[:10000]:
        key = item.suffix.lower() or "no-extension"
        clusters.setdefault(key, []).append(item)
    return {
        "format": "artifact-clusters",
        "path": str(path),
        "file_count": len(files),
        "clusters": [
            {"key": key, "count": len(items), "files": [str(item) for item in items[:100]]}
            for key, items in sorted(clusters.items())
        ],
    }


def _signature(path: Path, parameters: dict[str, Any]) -> dict[str, Any]:
    data = path.read_bytes()
    offset = max(0, int(parameters.get("offset") or 0))
    length = max(1, min(int(parameters.get("length") or 32), 256))
    sample = data[offset : offset + length]
    if not sample:
        raise ValueError("signature offset is outside the file")
    return {
        "format": "byte-signature",
        "offset": offset,
        "length": len(sample),
        "hex": sample.hex(),
        "sha256": hashlib.sha256(sample).hexdigest(),
        "yara_rule": "rule derived_signature { strings: $a = { "
        + " ".join(f"{b:02x}" for b in sample)
        + " } condition: $a }",
    }


def _yara(path: Path, parameters: dict[str, Any]) -> dict[str, Any]:
    rule_path = parameters.get("rule_path")
    if not rule_path:
        raise ValueError("rule_path is required")
    rules = Path(str(rule_path)).expanduser().read_text(encoding="utf-8", errors="replace")
    data = path.read_bytes()
    matches = []
    for match in re.finditer(r"rule\s+([A-Za-z_]\w*)\s*\{(.*?)\}", rules, re.DOTALL):
        name, body = match.group(1), match.group(2)
        for text in re.findall(r"\"([^\"]+)\"", body):
            if text.encode("utf-8", errors="replace") in data:
                matches.append({"rule": name, "string": text})
    return {"format": "yara-matches", "rule_count": len(matches), "matches": matches}


def _macho_functions(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) < 32 or data[:4] not in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"):
        raise ValueError("not a Mach-O image")
    endian = "<" if data[:4] == b"\xcf\xfa\xed\xfe" else ">"
    ncmds = struct.unpack_from(f"{endian}I", data, 16)[0]
    cursor = 32
    text_base = 0
    starts: list[str] = []
    for _ in range(min(ncmds, 10000)):
        if cursor + 8 > len(data):
            break
        cmd, size = struct.unpack_from(f"{endian}II", data, cursor)
        if size < 8 or cursor + size > len(data):
            break
        if cmd == 0x19 and size >= 72:
            name = data[cursor + 8 : cursor + 24].rstrip(b"\x00")
            if name == b"__TEXT":
                text_base = struct.unpack_from(f"{endian}Q", data, cursor + 24)[0]
        elif cmd == 0x26 and size >= 16:
            dataoff, datasize = struct.unpack_from(f"{endian}II", data, cursor + 8)
            block = data[dataoff : dataoff + datasize]
            address = text_base
            index = 0
            while index < len(block) and len(starts) < 10000:
                delta = 0
                shift = 0
                while index < len(block):
                    byte = block[index]
                    index += 1
                    delta |= (byte & 0x7F) << shift
                    if not byte & 0x80:
                        break
                    shift += 7
                if delta == 0:
                    break
                address += delta
                starts.append(hex(address))
        cursor += size
    return {"format": "macho-function-starts", "function_count": len(starts), "starts": starts}


def _protobuf_descriptor(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    parsed = _protobuf(data)
    return {
        "format": "protobuf-descriptors",
        "path": str(path),
        "field_count": len(parsed.get("fields") or []),
        "fields": (parsed.get("fields") or [])[:500],
        "truncated": parsed.get("truncated"),
    }


def _managed_features(target: BinaryTarget) -> dict[str, Any]:
    from .dotnet import ManagedStaticProvider

    result = ManagedStaticProvider().analyze("inspect_managed_artifact", target, {}, None)
    if not result.ok:
        raise result.error
    data = result.value.result if isinstance(result.value.result, dict) else {}
    return {
        "format": "managed-features",
        "assembly": data.get("assembly"),
        "type_count": (data.get("counts") or {}).get("types"),
        "method_count": (data.get("counts") or {}).get("methods"),
        "features": sorted(key for key in data if key not in ("limitations",)),
    }


def _profile(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    start = raw.find(b"<?xml")
    end = raw.find(b"</plist>", start)
    if start >= 0 and end >= 0:
        raw = raw[start : end + len(b"</plist>")]
    document = plistlib.loads(raw)
    if not isinstance(document, dict):
        raise ValueError("provisioning profile plist is not an object")
    return {
        "format": "provisioning-profile",
        "name": document.get("Name"),
        "uuid": document.get("UUID"),
        "team_identifier": document.get("TeamIdentifier"),
        "expiration_date": str(document.get("ExpirationDate")),
        "provisioned_device_count": len(document.get("ProvisionedDevices") or []),
        "entitlements": document.get("Entitlements") or {},
    }


def _delphi_map(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    segments = []
    for line in text.splitlines():
        match = re.match(r"\s*([0-9A-Fa-f]{4}):([0-9A-Fa-f]{8})\s+(\S+)", line)
        if match:
            segments.append(
                {"segment": match.group(1), "offset": match.group(2), "name": match.group(3)}
            )
    return {"format": "delphi-map", "entry_count": len(segments), "entries": segments[:1000]}


def _esp_nvs(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    pages = []
    for offset in range(0, len(data) - 32, 4096):
        page = data[offset : offset + 4096]
        entries = []
        for cursor in range(32, len(page) - 32, 32):
            state = struct.unpack_from("<I", page, cursor)[0]
            if state in (0xFFFFFFFF, 0xFFFFFFFE):
                continue
            namespace = page[cursor + 4]
            kind = page[cursor + 5]
            span = page[cursor + 6]
            if namespace == 255 or kind > 0x0F or span == 0 or span > 126:
                continue
            key = (
                page[cursor + 8 : cursor + 24]
                .split(b"\x00", 1)[0]
                .decode("utf-8", errors="replace")
            )
            entries.append(
                {
                    "offset": offset + cursor,
                    "namespace": namespace,
                    "type": kind,
                    "span": span,
                    "key": key,
                }
            )
        if entries:
            pages.append({"offset": offset, "entry_count": len(entries), "entries": entries[:200]})
    return {"format": "esp-nvs", "page_count": len(pages), "pages": pages[:64]}


def _solidity_abi(path: Path) -> dict[str, Any]:
    raw = path.read_bytes().strip()
    if raw.startswith(b"0x"):
        raw = raw[2:]
    try:
        data = bytes.fromhex(raw.decode("ascii"))
    except ValueError:
        data = raw
    words = ["0x" + data[index : index + 32].hex() for index in range(0, len(data) - 31, 32)]
    return {"format": "solidity-abi-payload", "word_count": len(words), "words": words[:1000]}


def _solidity_map(path: Path) -> dict[str, Any]:
    document = json.loads(path.read_text(encoding="utf-8"))
    mappings = str(document.get("mappings") or "") if isinstance(document, dict) else ""
    return {
        "format": "solidity-source-map",
        "source_count": len(document.get("sources") or []) if isinstance(document, dict) else 0,
        "mapping_segments": len([item for item in mappings.split(";") if item]),
        "keys": sorted(document) if isinstance(document, dict) else [],
    }


def _solidity_metadata(path: Path) -> dict[str, Any]:
    document = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(document, dict) and "metadata" in document:
        document = json.loads(str(document["metadata"]))
    return {
        "format": "solidity-metadata",
        "compiler": (document.get("compiler") or {}) if isinstance(document, dict) else {},
        "language": document.get("language") if isinstance(document, dict) else None,
        "source_count": len(document.get("sources") or {}) if isinstance(document, dict) else 0,
        "keys": sorted(document) if isinstance(document, dict) else [],
    }


__all__ = ["Upstream7MoreProvider"]

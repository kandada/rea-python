"""Pure-Python package and shell-link artifacts from upstream REA 6.10."""

from __future__ import annotations

import io
import json
import struct
import tarfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from ..domain.analysis_error import AnalysisError, AnalysisInputError
from ..domain.analysis_profile import AnalysisProfile, ProviderIdentity
from ..domain.binary_target import BinaryTarget
from ..domain.result import Result, err, ok
from .base import AnalysisExecution, AnalysisProvider, CapabilityDescriptor, CapabilityEffects
from .registry import TargetSupport

_PROVIDER = ProviderIdentity(
    id="package-artifacts", name="REA-Python package artifacts", version="1"
)
_OPERATIONS = (
    "inspect_deb_package",
    "inspect_nuget_nupkg",
    "inspect_vsix_package",
    "inspect_oci_image_layout",
    "inspect_windows_shortcut",
)
_LNK_HEADER = 0x4C
_MAX_MEMBERS = 20000
_MAX_CONTROL_BYTES = 2 * 1024 * 1024
_MAX_BLOB_READ = 32 * 1024 * 1024


class PackageArtifactsProvider(AnalysisProvider):
    def identity(self) -> ProviderIdentity:
        return _PROVIDER

    def capabilities(self) -> tuple[CapabilityDescriptor, ...]:
        return tuple(
            CapabilityDescriptor(
                operation=operation,
                provider=_PROVIDER,
                effects=CapabilityEffects(),
                limitations=("Static package inventory only; payloads are not executed.",),
            )
            for operation in _OPERATIONS
        )

    def supports(self, target: BinaryTarget) -> TargetSupport:
        path = Path(target.path)
        suffix = path.suffix.lower()
        if path.is_dir() and ((path / "oci-layout").is_file() or (path / "index.json").is_file()):
            return TargetSupport("supported")
        if suffix in (".deb", ".nupkg", ".vsix", ".lnk"):
            return TargetSupport("supported")
        return TargetSupport(
            "unsupported",
            reason="not a DEB, NuGet, VSIX, OCI layout, or Windows shortcut",
            code="target_format_unsupported",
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
        path = Path(target.path)
        try:
            if operation == "inspect_deb_package":
                result = _deb(path)
            elif operation == "inspect_nuget_nupkg":
                result = _nuget(path)
            elif operation == "inspect_vsix_package":
                result = _vsix(path)
            elif operation == "inspect_oci_image_layout":
                result = _oci(path)
            else:
                result = _lnk(path)
        except (OSError, ValueError, KeyError, zipfile.BadZipFile, tarfile.TarError) as cause:
            return err(AnalysisInputError(operation=operation, message=str(cause)))
        return ok(AnalysisExecution(result=result, provider=_PROVIDER))


def _ar_members(data: bytes) -> list[dict[str, Any]]:
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("Not a Debian ar archive")
    cursor = 8
    members: list[dict[str, Any]] = []
    while cursor + 60 <= len(data) and len(members) < _MAX_MEMBERS:
        header = data[cursor : cursor + 60]
        name = header[:16].decode("utf-8", errors="replace").strip().rstrip("/")
        try:
            size = int(header[48:58].decode("ascii", errors="replace").strip() or "0")
        except ValueError as cause:
            raise ValueError("Invalid ar member size") from cause
        start = cursor + 60
        end = start + size
        if end > len(data):
            raise ValueError("ar member extends past the file")
        members.append({"name": name, "size": size, "data": data[start:end]})
        cursor = end + (size & 1)
    return members


def _tar_members(data: bytes) -> tarfile.TarFile:
    if data[:2] == b"\x1f\x8b":
        return tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
    if data[:6] == b"\xfd7zXZ\x00":
        return tarfile.open(fileobj=io.BytesIO(data), mode="r:xz")
    if data[:3] == b"BZh":
        return tarfile.open(fileobj=io.BytesIO(data), mode="r:bz2")
    return tarfile.open(fileobj=io.BytesIO(data), mode="r:")


def _control_fields(raw: bytes) -> dict[str, str]:
    text = raw.decode("utf-8", errors="replace")
    fields: dict[str, str] = {}
    current = None
    for line in text.splitlines():
        if line.startswith(" ") and current:
            fields[current] += " " + line.strip()
        elif ":" in line:
            key, value = line.split(":", 1)
            current = key.strip()
            fields[current] = value.strip()
    return fields


def _deb(path: Path) -> dict[str, Any]:
    members = _ar_members(path.read_bytes())
    control: dict[str, str] = {}
    scripts: list[str] = []
    data_count = 0
    data_bytes = 0
    for member in members:
        name = str(member["name"])
        if name.startswith("control.tar"):
            with _tar_members(member["data"]) as tar:
                for info in tar.getmembers():
                    if info.name.lstrip("./") == "control":
                        extracted = tar.extractfile(info)
                        if extracted is not None:
                            control = _control_fields(extracted.read(_MAX_CONTROL_BYTES))
                    elif info.name.lstrip("./").startswith(
                        ("preinst", "postinst", "prerm", "postrm")
                    ):
                        scripts.append(info.name.lstrip("./"))
        elif name.startswith("data.tar"):
            with _tar_members(member["data"]) as tar:
                for info in tar.getmembers():
                    if info.isfile():
                        data_count += 1
                        data_bytes += info.size
    return {
        "format": "deb",
        "package": control.get("Package"),
        "version": control.get("Version"),
        "architecture": control.get("Architecture"),
        "maintainer": control.get("Maintainer"),
        "depends": control.get("Depends"),
        "description": control.get("Description"),
        "control": control,
        "maintainer_scripts": scripts,
        "members": [{"name": item["name"], "size": item["size"]} for item in members],
        "data_entry_count": data_count,
        "data_bytes": data_bytes,
        "limitations": ("Payload contents are inventoried, not extracted.",),
    }


def _zip_names(path: Path) -> tuple[zipfile.ZipFile, list[str]]:
    archive = zipfile.ZipFile(path)
    return archive, archive.namelist()


def _nuget(path: Path) -> dict[str, Any]:
    archive, names = _zip_names(path)
    with archive:
        nuspec = next((name for name in names if name.lower().endswith(".nuspec")), None)
        metadata: dict[str, Any] = {}
        dependencies: list[dict[str, Any]] = []
        if nuspec:
            root = ET.fromstring(archive.read(nuspec))
            for element in root.iter():
                tag = element.tag.rsplit("}", 1)[-1]
                if tag in ("id", "version", "authors", "description", "projectUrl"):
                    metadata[tag] = (element.text or "").strip()
                elif tag == "dependency":
                    dependencies.append(
                        {"id": element.attrib.get("id"), "version": element.attrib.get("version")}
                    )
        return {
            "format": "nuget",
            "id": metadata.get("id"),
            "version": metadata.get("version"),
            "authors": metadata.get("authors"),
            "description": metadata.get("description"),
            "project_url": metadata.get("projectUrl"),
            "dependencies": dependencies[:1000],
            "dependency_count": len(dependencies),
            "entries": names[:_MAX_MEMBERS],
            "entry_count": len(names),
            "limitations": ("Package contents are listed, not executed.",),
        }


def _vsix(path: Path) -> dict[str, Any]:
    archive, names = _zip_names(path)
    with archive:
        manifest = next(
            (name for name in names if name.lower() in ("extension.vsixmanifest", "manifest.json")),
            None,
        )
        metadata: dict[str, Any] = {}
        if manifest:
            raw = archive.read(manifest)
            if manifest.lower().endswith(".json"):
                document = json.loads(raw.decode("utf-8", errors="replace"))
                metadata = {
                    "id": document.get("id") or document.get("name"),
                    "publisher": document.get("publisher"),
                    "version": document.get("version"),
                }
            else:
                root = ET.fromstring(raw)
                for element in root.iter():
                    tag = element.tag.rsplit("}", 1)[-1]
                    if tag in ("Identity", "DisplayName", "Description"):
                        for key, value in element.attrib.items():
                            metadata[key] = value
                        if element.text and element.text.strip():
                            metadata[tag] = element.text.strip()
        return {
            "format": "vsix",
            "manifest": manifest,
            "metadata": metadata,
            "entries": names[:_MAX_MEMBERS],
            "entry_count": len(names),
            "limitations": ("Extension payloads are inventoried, not executed.",),
        }


def _oci(path: Path) -> dict[str, Any]:
    if not path.is_dir():
        raise ValueError("OCI layout must be a directory")
    layout_path = path / "oci-layout"
    index_path = path / "index.json"
    if not layout_path.is_file() or not index_path.is_file():
        raise ValueError("OCI layout requires oci-layout and index.json")
    layout = json.loads(layout_path.read_text(encoding="utf-8"))
    index = json.loads(index_path.read_text(encoding="utf-8"))
    manifests = []
    for descriptor in index.get("manifests") or []:
        digest = str(descriptor.get("digest") or "")
        blob = path / "blobs" / digest.replace(":", "/", 1) if digest else None
        manifests.append(
            {
                "media_type": descriptor.get("mediaType"),
                "digest": digest,
                "size": descriptor.get("size"),
                "blob_present": bool(blob and blob.is_file()),
                "annotations": descriptor.get("annotations") or {},
            }
        )
    return {
        "format": "oci-image-layout",
        "image_layout_version": layout.get("imageLayoutVersion"),
        "media_type": index.get("mediaType"),
        "manifest_count": len(manifests),
        "manifests": manifests[:_MAX_MEMBERS],
        "limitations": ("Descriptor blobs are checked for presence, not verified for content.",),
    }


def _utf16_cstring(data: bytes, offset: int, limit: int = 4096) -> str:
    end = offset
    while end + 1 < len(data) and end < offset + limit:
        if data[end : end + 2] == b"\x00\x00":
            break
        end += 2
    return data[offset:end].decode("utf-16-le", errors="replace")


def _ansi_cstring(data: bytes, offset: int, limit: int = 4096) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("utf-8", errors="replace")


def _lnk(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) < _LNK_HEADER or struct.unpack_from("<I", data, 0)[0] != _LNK_HEADER:
        raise ValueError("Not a Windows shell link")
    flags = struct.unpack_from("<I", data, 20)[0]
    attributes = struct.unpack_from("<I", data, 24)[0]
    file_size = struct.unpack_from("<I", data, 52)[0]
    show_command = struct.unpack_from("<I", data, 60)[0] & 0xFFFF
    cursor = _LNK_HEADER
    id_list_size = None
    target_path = None
    arguments = None
    working_dir = None
    icon_location = None
    if flags & 0x1 and cursor + 2 <= len(data):
        id_list_size = struct.unpack_from("<H", data, cursor)[0]
        cursor += 2 + id_list_size
    if flags & 0x2 and cursor + 4 <= len(data):
        link_info_size = struct.unpack_from("<I", data, cursor)[0]
        if link_info_size >= 0x1C and cursor + link_info_size <= len(data):
            link_info = data[cursor : cursor + link_info_size]
            local_offset = struct.unpack_from("<I", link_info, 16)[0]
            if local_offset:
                target_path = _ansi_cstring(link_info, local_offset)
        cursor += link_info_size
    if flags & 0x80:
        # Unicode StringData. Each entry is count(2) + UTF-16 code units.
        for mask, key in (
            (0x4, "name"),
            (0x8, "relative_path"),
            (0x10, "working_dir"),
            (0x20, "arguments"),
            (0x40, "icon"),
        ):
            if not flags & mask or cursor + 2 > len(data):
                continue
            count = struct.unpack_from("<H", data, cursor)[0]
            cursor += 2
            if cursor + count * 2 > len(data):
                break
            value = data[cursor : cursor + count * 2].decode("utf-16-le", errors="replace")
            cursor += count * 2
            if key == "relative_path" and target_path is None:
                target_path = value
            elif key == "working_dir":
                working_dir = value
            elif key == "arguments":
                arguments = value
            elif key == "icon":
                icon_location = value
    return {
        "format": "windows-shortcut",
        "flags": flags,
        "file_attributes": attributes,
        "target_file_size": file_size,
        "show_command": show_command,
        "has_id_list": bool(flags & 0x1),
        "id_list_size": id_list_size,
        "target_path": target_path,
        "arguments": arguments,
        "working_directory": working_dir,
        "icon_location": icon_location,
        "limitations": ("Shell-item and environment-variable expansion are not resolved.",),
    }


__all__ = ["PackageArtifactsProvider"]

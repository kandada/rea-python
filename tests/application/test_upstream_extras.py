from __future__ import annotations

import json
import zipfile
from pathlib import Path

from rea_mcp.application.upstream_extras import (
    compare_static_and_observed_endpoints,
    decode_interface_builder,
    guided_workflows,
    inspect_android_jni_bindings,
    inspect_kernel_build_config,
    inspect_native_initializers,
    open_bundle_resources,
)
from tests.conftest import build_elf


def test_guided_workflows_and_kernel_config(tmp_path: Path) -> None:
    workflows = guided_workflows()
    assert workflows["workflow_count"] >= 3
    config = tmp_path / "config"
    config.write_text(
        "CONFIG_A=y\nCONFIG_B=n\n# CONFIG_C is not set\nCONFIG_D=m\n", encoding="utf-8"
    )
    result = inspect_kernel_build_config(str(config))
    assert result["config_count"] == 4
    assert result["enabled_count"] == 2
    assert result["disabled_count"] == 2


def test_compare_static_observed_endpoints(tmp_path: Path) -> None:
    static = tmp_path / "static.json"
    observed = tmp_path / "observed.json"
    static.write_text(json.dumps({"paths": ["/a", "/b"], "url": "https://x/a"}), encoding="utf-8")
    observed.write_text(
        json.dumps({"requests": [{"url": "https://x/a"}, {"path": "/c"}]}), encoding="utf-8"
    )
    result = compare_static_and_observed_endpoints(str(static), str(observed))
    assert "https://x/a" in result["matched"]
    assert "/b" in result["static_only"]
    assert "/c" in result["observed_only"]


def test_interface_builder_xml_and_resources(tmp_path: Path) -> None:
    xib = tmp_path / "view.xib"
    xib.write_text(
        '<document><objects><view customClass="DemoView" identifier="root"/></objects></document>',
        encoding="utf-8",
    )
    result = decode_interface_builder(str(xib))
    assert result["classes"] == ["DemoView"]
    assert result["identifiers"] == ["root"]
    bundle = tmp_path / "bundle"
    (bundle / "envs/demo").mkdir(parents=True)
    (bundle / "envs/demo/manifest.json").write_text("{}", encoding="utf-8")
    resources = open_bundle_resources(str(bundle))
    assert resources["resource_count"] == 1


def test_android_jni_and_native_initializers(tmp_path: Path) -> None:
    library = build_elf({".text": b"\x00" * 16})
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("lib/arm64-v8a/libdemo.so", library)
    result = inspect_android_jni_bindings(str(apk))
    assert result["library_count"] == 1
    assert result["libraries"][0]["architecture"] == "x86_64"

    elf = tmp_path / "init.elf"
    elf.write_bytes(build_elf({".init_array": b"\x00" * 8, ".fini_array": b"\x00" * 8}))
    initializers = inspect_native_initializers(str(elf))
    assert {item["section"] for item in initializers["initializers"]} == {
        ".init_array",
        ".fini_array",
    }


def test_audit_release_exposure(tmp_path: Path) -> None:
    from rea_mcp.application.upstream_extras import audit_release_exposure

    app = tmp_path / "app"
    app.mkdir()
    (app / "main.js").write_text(
        "const x = 1;\n//# sourceMappingURL=main.js.map\n"
        "webPreferences = { contextIsolation: false, nodeIntegration: true };\n"
        "const key = '-----BEGIN PRIVATE KEY-----';\n",
        encoding="utf-8",
    )
    result = audit_release_exposure(str(app))
    assert result["file_count"] == 1
    assert result["severity"] == "critical"
    assert {item["kind"] for item in result["findings"]} >= {
        "source-map",
        "context-isolation-off",
        "node-integration",
        "private-key",
    }

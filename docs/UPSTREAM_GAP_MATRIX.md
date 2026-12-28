# Upstream Gap Matrix

Baseline: upstream `morluto/rea` **7.2.0** (main tool list 301) vs local `rea-mcp` **0.1.82**.

This matrix is the working contract for the two-batch parity effort. It tracks
capability, not just command names. A command can exist locally while its
implementation is shallow, provider-gated, or externally unavailable.

## Status legend

| Status | Meaning |
|---|---|
| aligned | Behavior and contract are intentionally compatible |
| partial | Command/operation exists, but analysis depth, fields, or semantics differ |
| missing | No local equivalent exists |
| local-only | Extension not present upstream; retain for project needs |

## Overall counts

| Metric | Value |
|---|---:|
| Upstream advertised tools | 301 |
| Local MCP tools | 386 |
| Upstream tools with an exact local name | 301 |
| Missing upstream tool names | 0 |
| Local-only tools | 85 |
| Upstream providers externally unavailable in a clean environment | 16 provider groups |

The 386 count is not evidence of parity: it includes 85 local extensions
(`craft`, `project`, Java, packaged readers, debug adapters, etc.).

## Domain matrix

| Domain | Upstream capability | Local state | Status | Batch |
|---|---|---|---|---|
| Evidence/session | Evidence, snapshots, bundles, unknown registry | Implemented; CLI persistence added | aligned/partial | 1 |
| Project/unknowns | Evidence-backed unknowns and project workflows | Project + persistent `.rea` sidecar | partial | 1 |
| Tool discovery | `discover_tools`, catalog/toolset selection | `list_toolsets`, `enable_toolset`, providers | partial | 1 |
| Analysis settings | Inspect/update settings | No tool; env/config only | missing | 1 |
| Investigation reset | Clear session/project records | No equivalent | missing | 1 |
| Guidance | Guided workflows and installed guidance search | `skill.md` only | missing | 1 |
| JavaScript static graph | Babel AST, Application Graph, semantic graph | Regex module/import/dataflow graph | partial | 1 then 2 |
| JavaScript semantics | `trace_javascript_semantics` over semantic Evidence | Module import/outgoing/incoming only | partial | 2 |
| JavaScript routes/source maps/WebMCP | Static and runtime-aware analysis | Regex inventory | partial | 1 |
| JavaScript source recovery | Wakaru-backed recovery | No Wakaru adapter | missing | 2 |
| JavaScript runtime | Observe/reconcile runtime targets | CDP/Playwright subset | partial | 2 |
| Release exposure | `audit_release_exposure` | No equivalent | missing | 2 |
| Electron | Main/preload/renderer, IPC, contextBridge, fuses | Fuses + regex boundaries | partial | 1 then 2 |
| Native layout | ELF/PE/Mach-O layout and mitigations | Implemented as combined `inspect_binary_layout` | aligned/partial | 1 |
| Native diagnostics | ELF deps, hardening, DWARF, unwind, kernel modules | Mostly missing or only raw layout | missing | 1 then 2 |
| PE details | Imports, delay imports, TLS, load config, overlay | Imports/TLS/load config under `inspect_pe_native_metadata`; no dedicated aliases | partial | 1 |
| Mach-O details | Dedicated Mach-O/signature inspection | Layout/fat slices only | partial | 1 |
| Apple artifacts | IPS, Interface Builder, entitlements, asset catalogs | Entitlements/asset catalog/IPS partial | partial | 1 |
| Android | Manifest/DEX/classes/methods/JNI, SDK metadata | APK/DEX/JADX subset | partial | 1 then 2 |
| Java | Archive/class metadata/decompile | Implemented; CFR + Vineflower | aligned/partial | 1 |
| Managed/.NET | Metadata, CIL, decompile, native boundaries | Implemented subset | partial | 1 |
| Package artifacts | DEB, NuGet, VSIX, OCI, tar/zip | tar/zip/artifact inventory only | partial | 1 |
| Firmware | UEFI, NVAR, Switch, NDS, kernel modules | Firmware signatures/PCK/DOL only | partial | 1 then 2 |
| GPU assets | DDS/GLB/KTX/KTX2 headers | GPU code objects only | partial | 1 |
| Windows formats | LNK, PE imports, unwind ranges, signatures | PE layout subset | partial | 1 then 2 |
| Runtime/UI | Native calls, UI scenarios, process capture | Process capture only | partial | 2 |
| Build computer | Build environment/tasks/consent/measurement | No equivalent | missing | 2 |
| Network/packet | PCAP, HAR/SAZ, live mitmproxy | HAR/SAZ + tshark/mitmproxy adapters | partial | 1 |
| Commercial engines | IDA/Hopper/JEB/Ghidra/Frida | Optional adapters present | partial | 2 |
| External tools | Rizin/ADB/JADX/Apktool/ILSpy | Optional adapters present | partial | 2 |

## Missing upstream tools by batch

### Batch 1: pure-Python parity and UX

These should be implemented without requiring Node, Babel, Wakaru, pwntools, or a
commercial engine. Some may delegate to existing pure providers.

| Tool | Intended local approach |
|---|---|

### Batch 2: advanced, runtime, or external-engine parity

These have higher cost, platform constraints, or require optional engines. They
must exist functionally, but may report an actionable unavailable state by
default.

| Tool | Dependency / reason |
|---|---|

## Dependency policy

### Default install

The default package must remain pure Python for static analysis. No new mandatory
dependency on Node, Babel, Wakaru, pwntools, Ghidra, IDA, JEB, Hopper, or Frida.

Batch 1 additions must use only the standard library plus existing dependencies.

### Optional integration

- Node/Babel/Wakaru: optional JavaScript semantic provider, disabled by default.
- pwntools: optional native diagnostics provider.
- Commercial IDA/Hopper/JEB/Ghidra/Frida: caller-supplied, disabled by default.
- OS UI/build computer: explicit opt-in with permission checks.
- External tools must be reported through `doctor`/`capabilities` with an
  actionable reason, never a generic `CAPABILITY_UNAVAILABLE`.

### Experience contract

Every operation must expose:

- supported target formats
- availability and reason
- required external dependency
- actionable remediation
- limitations and Evidence identity

## Batch exit criteria

### Batch 1

- All Batch 1 tools have CLI and MCP entry points.
- No new mandatory dependency.
- Targeted tests for each parser and error path.
- `doctor`/`capabilities` show availability and reasons.
- Full suite, no-vendor CI simulation, ruff, mypy pass.

### Batch 2

- All Batch 2 tools exist with explicit dependency checks.
- Unavailable paths are tested and actionable.
- Optional Node/JS bridge cannot block the core package.
- Full cross-platform CI passes.

## Current progress

Completed in the foundation pass:

- JavaScript single-file, directory, and ASAR target handling.
- `inspect_apple_ips`, `inspect_binary_hardening`, `inspect_devicetree`,
  `inspect_il2cpp_metadata` (MCP), `inspect_macho`, `inspect_pe_imports`,
  `inspect_pe_load_config`, and `inspect_pe_overlay`.
- `inspect_elf_dependencies`, `inspect_elf_debug_link`, `inspect_kernel_module`,
  `inspect_deb_package`, `inspect_nuget_nupkg`, `inspect_vsix_package`,
  `inspect_oci_image_layout`, and `inspect_windows_shortcut`.
- `discover_tools`, `inspect_analysis_settings`, `reset_investigation`,
  `search_guidance`, `read_guidance_section`, `list_architectures`,
  `inspect_api_contract`, `inspect_maven_gradle_metadata`, and
  `inspect_playwright_trace`.
- `demangle_swift`, `extract_artifact`, `export_environment_bundle`,
  `guided_workflows`, `compare_static_and_observed_endpoints`,
  `decode_interface_builder`, `inspect_android_jni_bindings`,
  `inspect_kernel_build_config`, `inspect_native_initializers`, and
  `open_bundle_resources`.
- `decompile_all`, `inspect_native_dispatch_metadata`, and
  `update_analysis_settings`.

Upstream 6.10.1 tool-surface parity is complete. Upstream 7.x added 32 names; all 32 are represented locally.

Depth pass: optional JavaScript upstream bridge, Wakaru source recovery adapter, UEFI FFS files/sections plus GUID LZMA, ELF FDE range decoding with aligned/indirect pointers, JavaScript module fact tracing, offline NTFS MFT/USN correlation, selected upstream 7.x value tools, unified delivery.next summaries, and retry_class/failure_kind error metadata.
- Provider availability and target-mismatch improvements.
- `package.json` directories no longer misdetected as ASAR.
- Provider `available` / `unavailable_operations` reporting.
- `capabilities` reports available and unavailable operations.
- Target mismatch errors include format and remediation.
- Evidence/unknown persistence and Evidence query commands.
- Java format/class-name/CFR/nested-archive improvements.

## Upstream 7.x delta

Implemented locally from the 7.x additions:

- `inspect_file_strings`
- `identify_native_toolchain`
- `inspect_cargo_manifest`
- `inspect_python_wheel`
- `inspect_firmware_architecture_candidates`
- `inspect_firmware_vector_table`
- `inspect_jvm_members`
- `inspect_jvm_decompiler`
- `decompile_jvm_artifact`
- `cluster_artifacts`
- `derive_byte_signature`
- `inspect_yara_matches`
- `inspect_macho_function_starts`
- `recover_protobuf_descriptors`
- `inventory_managed_features`
- `inspect_provisioning_profile`
- `inspect_delphi_map`
- `inspect_esp_nvs`
- `decode_solidity_abi_payload`
- `map_solidity_source`
- `verify_solidity_metadata`
- `inspect_baml`
- `inspect_labview_artifact`
- `inspect_evtx_archive`
- `inspect_windows_minidump`
- `inspect_nettrace`
- `inspect_firmware_mmio`
- `inspect_procedure_hardware_instructions`
- `search_instructions`
- `define_native_data_types`
- `sample_windows_process`

Remaining upstream 7.x names:

None.


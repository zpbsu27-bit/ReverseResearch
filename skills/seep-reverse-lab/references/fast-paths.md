# ReverseResearch Fast Paths

Purpose: adopt leanrea's efficient first-pass method without creating a second router, tool registry, evidence store or execution owner.

A Fast Path is a bounded, read-only first measurement. It is not a substitute for complete inspection, a Core result, runtime proof or a reviewed Case.

## Contract

1. Run the canonical task prepare/route and refresh ToolIndex first. Use only tools whose ToolIndex record is available and identity-verified. A missing optional CLI is a fallback decision, not an installation request.
2. Freeze the input identity before analysis: resolved path, size, SHA-256, detected format/architecture and relevant package/build version. File extensions are hints, not proof.
3. Choose the cheapest measurement that can answer the stated question. Batch independent read-only probes, label their outputs and cap the displayed output.
4. Preserve full command output in a task-owned file when needed; quote bounded excerpts and exact file/line/offset locations in the result.
5. Stop when the requested question is answered. Escalate only when the first measurement leaves a concrete unanswered question.
6. Record each claim as observed, inferred or unverified in the existing Casebook. "Not found in this search" is not "absent".

## Tool discovery and search

Refresh ToolIndex using the canonical MCP tool_index_scan or CLI ReverseResearch tools scan. Optional ripgrep is exposed as ToolIndex tool ripgrep and resolves rg.exe / rg through the existing project, REVERSERESEARCH_TOOLS and PATH discovery order. Its executable SHA-256 and file identity are recorded by ToolIndex.

Use ripgrep only when its ToolIndex record is available and health_status is identity-verified. Do not guess an executable path, invoke an unindexed PATH binary, or auto-install it. If unavailable, use the existing Core query/search operation or a bounded PowerShell Select-String / system grep fallback.

For extracted source trees, include hidden and ignored files only within the task-owned extraction directory. Electron's .webpack and .vite folders can contain application code, but broad -uu searches at the repository root can expose secrets, .git internals, runtime bundles, caches and unrelated data. Explicitly exclude .git and dependency/build directories unless they are the subject of the question.

Example Windows PowerShell search, after ToolIndex has supplied the verified path:

~~~powershell
$rg = '<ToolIndex ripgrep.Path>'
$root = (Resolve-Path -LiteralPath $ExtractedRoot).Path
$out = Join-Path $env:TEMP ("rr-fastpath-search-" + [guid]::NewGuid().ToString("N") + ".txt")
& $rg -uu -n -m 20 --max-columns 240 --max-columns-preview -g '!**/.git/**' -g '!**/node_modules/**' -g '!**/dist/**' -g '!**/build/**' -g '*.js' -g '*.cjs' -g '*.mjs' 'ipcMain|ipcRenderer|contextBridge|exposeInMainWorld' $root > $out
$rgExit = $LASTEXITCODE
Get-Content -LiteralPath $out -TotalCount 200
if ($rgExit -gt 1) { throw "ripgrep failed with exit code $rgExit" }
~~~

The command limits matches per file and columns; the displayed preview is limited to 200 lines. Exit code 1 means no matches, not a tool failure. A capped preview is not complete coverage.

## Universal first move: identify before interpreting

Windows PowerShell:

~~~powershell
$target = (Resolve-Path -LiteralPath $Target).Path
$item = Get-Item -LiteralPath $target
$sha = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
$stream = [IO.File]::OpenRead($target)
try {
    $head = New-Object byte[] 32
    $count = $stream.Read($head, 0, $head.Length)
    $magic = [BitConverter]::ToString($head, 0, $count)
} finally {
    $stream.Dispose()
}
[pscustomobject]@{
    path = $target
    bytes = $item.Length
    modified_utc = $item.LastWriteTimeUtc.ToString('o')
    sha256 = $sha
    first_32_bytes = $magic
}
~~~

Linux/macOS:

~~~sh
T="$(realpath -- "$TARGET")"
stat --printf='%n %s bytes\n' "$T"
sha256sum -- "$T"
file -b -- "$T"
od -An -tx1 -N32 -- "$T"
~~~

Use the native equivalent of stat/sha256sum/file on platforms that do not provide GNU flags. Do not read an entire large file into memory just to inspect its header.

## Fast Path matrix

| Target | First measurement | Escalate only when |
|---|---|---|
| PE / ELF / Mach-O | Format, architecture, sections, imports/exports, strings | A concrete function, dataflow, call target or runtime behavior is still unknown |
| Go executable | go version -m | Build metadata is stripped or the question concerns behavior rather than build identity |
| Rust executable | Build IDs, strings, dependency/auditable metadata if present | Exact crate/function behavior or symbol recovery is required |
| .NET | PE/CLI metadata, assembly references, entry points | Specific IL control flow or native boundary is required |
| Electron / ASAR | Existing appinspect ASAR integrity/inventory and package entry metadata; then scoped hidden-file search | Need to trace renderer -> preload -> IPC -> main -> native behavior |
| Android APK | Existing app package / app dex offline readers; ABI and split-set inventory | Need method bodies, native .so behavior or exact-device runtime behavior |
| Web JS / source maps | Existing web source-map inventory and bounded source read | Need module linkage, runtime values or network behavior |
| WASM | wasm-objdump -x / existing WASM inspect | Need selected function body or execution semantics |
| PCAP | tshark conversation/protocol summary or existing HAR/traffic inspector | Need one bounded stream, request or application payload |
| SQLite | Open read-only; inspect schema and selected tables | Need a particular record's provenance or application-level serializer |
| Firmware | Format/partition inventory and signature scan | Need a selected member or filesystem; extract only to a new task-owned directory |

### PE / ELF / Mach-O

Prefer the existing Core format-specific inspection and ToolIndex-selected Ghidra/radare2 owners. If radare2 is identity-verified, a compact native inventory can use:

~~~powershell
& $Radare2 -q -e bin.relocs.apply=true -c 'iI; iS; ii; iE; iz' $Target
~~~

On Linux ELF, when the corresponding system tools are already available:

~~~sh
file -b "$T"
readelf -h -l -d "$T"
nm -D --defined-only "$T" | head -100
strings -a -n 6 "$T" | head -120
~~~

On macOS Mach-O:

~~~sh
file -b "$T"
otool -L "$T"
xcrun dyld_info -exports -imports "$T"
nm -gU "$T" | head -100
strings -a -n 6 "$T" | head -120
~~~

These are inventories, not a full call graph. A missing symbol in a stripped binary is not evidence that a function is absent.

### Go and Rust

Go build identity:

~~~sh
go version -m "$T"
~~~

This is usually sufficient for toolchain, module path, dependencies and build flags. Use go tool nm only when symbol evidence is required and symbols remain.

Rust first pass: inspect strings for compiler/build IDs and embedded crate paths; use cargo-auditable metadata only when the binary actually contains it. Missing audit metadata does not prove there are no dependencies.

### Electron and JavaScript

1. Pin the ASAR or directory SHA and use existing appinspect to validate archive structure, entry ranges and integrity declarations.
2. Read package.json entry metadata and list selected JS/Native modules.
3. Search only the task-owned extraction with hidden-file inclusion. Keep .webpack/.vite visible; exclude .git, node_modules and unrelated generated trees by default.
4. Follow the smallest chain: renderer call -> exposed preload API -> IPC channel -> main handler -> optional native addon.
5. Use existing AST/module graph and Case Evidence owners for durable conclusions. A text match is a candidate, not proof of a call edge or runtime execution.

### Android

1. Start with a read-only ZIP inventory: list AndroidManifest.xml, resources.arsc, classes*.dex and lib/<abi>/*.so entries, then pin the APK/split-set SHA. This answers container and ABI questions only; it does not parse package declarations or DEX methods.
2. If package/version, permissions, components or DEX declarations are required, escalate to android-static and the built-in package/DEX readers. Record selected member hashes and byte ranges.
3. Inspect manifest/resources/DEX declarations before invoking JADX or a device.
4. A native method declaration is not proof of JNI binding. A DEX reference is not proof of reachability. Static success is not runtime success.
5. For runtime questions, use the manifest-selected Frida Host/Server and the existing Engagement -> Job -> Prepare -> Execute -> Receipt -> Reconcile path. Do not bypass authorization, attach to an unrelated PID, spawn a target merely for convenience or automatically replay uncertain effects.

### Web, WASM and traffic

- JavaScript/source maps: use web_source_analyze, locate and SHA-fenced source reads before broad text search. Verify that the map belongs to the target build.
- HAR/SSE: use the existing offline inspectors. Preserve original ordinals, byte ranges, capture SHA and paging digest. A captured request is historical evidence; inspection does not replay it.
- WASM: use wasm-objdump/validated Core structure first. Decoded WAT is not source, runtime proof or byte-round-trip proof.
- PCAP: begin with protocol and conversation inventory. Do not infer application message boundaries from packet/chunk boundaries.

### SQLite and firmware

Open SQLite read-only and inspect schema before querying selected rows. Keep WAL/SHM sidecars with the frozen copy when they are part of the database state.

For firmware, begin with a read-only signature/partition inventory. If extraction is required, pin the original hash and extract into a fresh task-owned directory; never overwrite the source or reuse an extraction from a different SHA.

## Escalation ladder

1. Metadata answers the question -> stop and cite the exact source/offset.
2. Strings/imports/exports identify a candidate -> inspect only the selected file, section, symbol or function.
3. A specific control-flow or dataflow gap remains -> use the existing Ghidra/radare2 Core owner, not a second disassembler pipeline.
4. A runtime behavior gap remains -> prepare the appropriate authorized Job and use the existing debugger/browser/ADB/Frida owner.
5. A mutation is requested -> require the existing Engagement/Scope, lease, currentness, operation ID, receipt and rollback/reconcile boundaries. A Fast Path never grants mutation authority.

Two failures with the same observable shape trigger the existing two-strike rule. Change the measurement layer, not just command flags.

## Output and evidence discipline

- Label every probe and preserve its exit code.
- Bound displayed results; retain full logs in the task workspace if required.
- Record input SHA, tool identity/version and relevant offsets.
- Distinguish observed, inferred and unverified claims.
- State the search scope and exclusions. A truncated result is partial coverage.
- Stop when the requested question is answered. Do not launch Ghidra, a browser, ADB or Frida just because they are available.

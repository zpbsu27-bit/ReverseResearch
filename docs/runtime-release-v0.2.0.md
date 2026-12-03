# ReverseResearch v0.2.0 Runtime Release

## Source inventory

- 294 MCP tools, matching the unified MCP catalog integration-test assertion.
- 16 Skill directories.
- 61 files in the tools tree after adding the release packaging and installation scripts.
- The repository carries the current source, configuration, patches, tool scripts, Skills, and documentation. Large runtime binaries are separate Release assets.


## Source verification

- First-party regression: 73 packages; 63 PASS, 10 no-test SKIP, 0 FAIL, 0 TIMEOUT.
- Go tests: 981 PASS, 6 SKIP, 0 FAIL; command: go test -json -p 1 -count=1 -timeout=15m ./...
- Go vet: PASS; command: go vet -p 1 ./...
- Runtime ZIPs, embedded manifests, exclusions, and archive SHA-256 values: PASS.
- Multipart installer smoke (local mocked download transport): Android (20 parts), Ghidra (42 parts), and Native (6 parts) reconstructed; all 68 part hashes and 3 complete ZIP hashes verified; embedded manifests, archive paths/sizes, and extraction passed; key Android and Native binaries are present.
## Runtime packages

| Logical package | Files | Uncompressed | Reassembled ZIP | Upload parts |
|---|---:|---:|---:|---:|
| Android | 1,327 | 592,210,890 bytes | 400,447,109 bytes | 20 |
| Ghidra | 9,159 | 1,284,540,263 bytes | 875,423,622 bytes | 42 |
| Native | 3,417 | 221,665,403 bytes | 114,818,870 bytes | 6 |

Each logical ZIP is split into transfer parts no larger than 20 MB. The installer downloads every part, verifies each part SHA-256, reassembles the ZIP, verifies the complete archive SHA-256, and only then extracts it.

The unique runtime payload, including runtime/README.md and runtime/licenses once, is 2095331595 bytes. Each archive also carries the full runtime license directory and THIRD_PARTY_NOTICES.md, so shared files are duplicated across archives. The release manifest records exact per-archive byte counts and SHA-256 values.

## Exclusions

The public runtime packages deliberately omit:

- 2,055 Python bytecode/cache files, totaling 28,316,637 bytes.
- 15 files from the old Frida 17.28.0 backup, totaling 462,297,339 bytes. The active Frida server is 16.7.19.
- The local runtime/network-lab/debian directory, including the 778,043,392-byte WSL ext4.vhdx and its 118,671-byte shortcut icon.

These exclusions affect only the public package contents. The local WSL image, old Frida backup, and other original local resources are not deleted.

## Runtime versions

- Android Platform Tools 37.0.3
- Apktool 3.0.3
- Frida server 16.7.19; Frida tools 14.13.2
- JADX 0.7.1
- Android Python runtime 3.14.10
- Ghidra 12.1.4 with the bundled Temurin JDK 21.0.12.1+1
- DiE 3.21
- radare2 6.2.2; r2mcp 1.8.8
- WABT 1.0.42

The Native package includes Linux helper packages. The current runtime tree does not contain a native Linux Ghidra Python/JDK profile; the machine-local WSL Debian image is not part of the release.

## Integrity and installation

- The top-level version manifest identifies the source commit, tool inventory, runtime versions, exclusions, package file counts, uncompressed sizes, archive sizes, and SHA-256 values.
- Each archive contains a PACKAGE-MANIFEST.json with its version, package name, file list, and uncompressed byte sizes.
- SHA256SUMS covers all 68 transfer-part assets, the version manifest, installer, notices, and release notes.
- The installer downloads and verifies each transfer-part size and SHA-256, reconstructs the original ZIP, verifies its complete size and SHA-256, validates package paths and file sizes, then merges into runtime/ without deleting existing files.
- All 23 files under runtime/licenses are included in every split archive.

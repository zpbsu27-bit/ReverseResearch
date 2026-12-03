# MuMu Android 15 / Frida Runtime Verification — 2026-12-01

This record captures the live MuMu CLI, ADB and Frida checks performed from the
ReverseResearch workspace. It distinguishes VM lifecycle from ADB daemon
lifecycle and preserves the original VM 0 Frida 17.28.0 binary.

## Project-selected Frida runtime profile

The active project profile is selected by runtime/android/TOOLS-MANIFEST.json:

- Frida Host: 16.7.19 at frida/python/3.14.10/Scripts/frida.exe
- frida-tools: 14.13.2
- Python interpreter: 3.14.10
- Host CLI SHA-256: 470f145a6040e2d8092792dced3760d4f264de762bccd6fd59a97177cfc42bc1
- Frida Server 16.7.19 is manifest-pinned for all supported Android ABIs:
  - android-arm64: 4eebf1fbc66ff54aba9a9124c2ef8b32b566616388c60e2caa65148a529d826a
  - android-arm: fc60c38a6acb42d9eb2d5c0474bf84fd671c14870b9cab43129b38c5e364bb13
  - android-x86_64: d27e9eba721e623e6b39186f98cf9f03f77be5ac0e3870edb158db62e24318eb

ToolIndex selects this single manifest-declared Host/Server version pair. It captures the Python interpreter, full site-packages tree, frida-ls-devices/frida-ps CLI identities and each Server identity; the Server hashes are checked against the manifest pins. The active profile does not depend on a manual PATH switch.

The previous Frida 17.28.0 Host payload remains under frida/17.28.0/host-backup-20261201, and its ARM64/ARM32/x86_64 Server files remain under frida/17.28.0/server/. Those files are a preserved non-active backup and are deliberately absent from the active TOOLS-MANIFEST.json profile. VM 0's device-side 17.28.0 binary hash matches the preserved x86_64 Server backup.

## MuMu CLI lifecycle

The read-only command mumu-cli info --vmindex all reported both instances as
Android 15.0 and start_finished:

| Instance | ADB TCP port | Android | MuMu state |
|---|---:|---|---|
| VM 0 (MuMuPlayerGlobal-15.0-0) | 16384 | 15.0 x86_64 | start_finished |
| VM 1 (MuMuPlayerGlobal-15.0-1) | 16416 | 15.0 x86_64 | start_finished |

The Windows MuMu main process and both VM device processes were present. Neither
VM was stopped, restarted, cloned or modified during this verification.

## VM 0 — original instance preserved

- ADB serial: 127.0.0.1:16384
- Model: SM_G9980
- app.lawnchair: PID 1076
- Android release / ABI: 15 / x86_64
- Shell identity: uid 2000 (shell)
- SELinux: Permissive
- su was not found in the shell PATH.
- /data/local/tmp/frida-server exists, is version 17.28.0, and is not running.
- Device binary SHA-256: 5b2a0dfda2c827dd719b2f2ef0db22d61fb3f1ed89c11b24a2a12b2e4b3d3f15
- The device binary hash matches the preserved project Frida 17.28.0 x86_64 server backup.

No attempt was made to start the 17.28.0 server on this Android 15 VM. It remains
the original VM and its original server binary remains untouched.

## VM 1 — validated dynamic test instance

- ADB serial: 127.0.0.1:16416
- Model: SM_A546E
- app.lawnchair: PID 1074
- Android release / ABI: 15 / x86_64
- Shell identity: uid 2000 (shell)
- SELinux: Permissive
- Frida server process: frida-server-16.7.19, PID 2194
- Frida server process Uid/Gid: 0/0 (root)
- Frida server version: 16.7.19

The new tools/smoke/frida-live command used the project-pinned ADB to connect
the selected TCP serial before read-only Frida device discovery. It then passed
the real Core sequence:

Plan -> Prepare -> Execute -> Receipt -> Reconcile

The existing app.lawnchair PID 1074 received the send-only JavaScript smoke
marker RR_FRIDA_CORE_E2E. The Job and durable receipt were applied, and
Reconcile returned applied.

A separate deterministic fault injection moved a second prepared Job to
running without writing a started receipt. Reconcile moved it to
uncertain/manual_review, and replay of the same operation ID was rejected.
This recovery check did not perform a second Attach.

## Lifecycle finding

The MuMu VM lifecycle is independent from the short-lived ADB server used by an
automation task. The ADB daemon may disappear between managed tasks, while the
MuMu CLI continues to report both Android VMs as start_finished. The live
smoke therefore establishes ADB transport inside its own execution context
before asking Frida to enumerate devices.

Current disposition:

- VM 0: running, original Frida 17.28.0 server binary preserved, server not running.
- VM 1: running, Frida 16.7.19 server active as root, Core live Attach verified.
- No Frida download, reinstall, VM downgrade, VM shutdown or VM data deletion was performed.

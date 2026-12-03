# Frida live Core smoke

Run from the ReverseResearch project root after the selected MuMu VM is running
and its Frida Server 16.7.19 is reachable. The smoke first uses the project-pinned ADB to connect host:port and verify devices -l, then performs Frida device enumeration.

Command:
go run ./tools/smoke/frida-live --host 127.0.0.1 --port 16416 --pid 1074 --process app.lawnchair

The smoke uses the project-pinned Frida 16.7.19 runtime and verifies:
1. Fresh device and process enumeration.
2. Core Plan -> Prepare -> Execute.
3. A bounded JavaScript send() marker from the existing PID.
4. Durable Execution Receipt -> Reconcile.
5. Fault injection after Job enters running but before a receipt exists.
6. Reconciliation to uncertain/manual_review and rejection of the same operation ID.
7. Casebook Evidence, Finding and Hypothesis links, followed by case_verify.

It does not start frida-server, spawn, eternalize or kill the target process,
install packages, or replay an uncertain operation. The recovery scenario is a
deterministic local fault injection; it does not perform a second Frida Attach.

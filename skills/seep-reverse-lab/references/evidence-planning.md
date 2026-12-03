# Evidence-aware task planning

Use `task_prepare` before a multi-step reverse-engineering task. The planner is read-only: it identifies the route, freezes an optional target identity, checks ToolIndex identities, and recommends the next evidence-producing step. It does not run the target or start a backend.

## Invocation

- MCP: `task_prepare({text, target_path?, case_id?})`
- CLI: `ReverseResearch prepare [--target-path <path>] [--case-id <id>] <task text>`

If a local target is available, pass `target_path`. If prior evidence is stored in a Case, pass both `case_id` and `target_path`; the target SHA must match exactly.

## Decision loop

1. Read `evidence_plan.mode`, `next_stage`, and `next_step_ids`.
2. Execute only those steps. Do not run every configured stage.
3. Store outputs in Casebook with the exact requirement kind, source path/SHA-256, confidence, authority, and coverage.
4. Call `task_prepare` again with the same task, target path, and Case ID.
5. Stop on `complete`; escalate only on `core_escalation`; if `blocked`, resolve the named identity/tool gap without automatic installation.

## Case evidence reuse

Evidence is reused only when the Case route matches, the Case has exactly one SHA-256-bound target artifact matching the current target, and each evidence source is still current. Stale, unbound, partial, low-confidence, or wrong-route evidence does not close a requirement. Split multi-target investigations into separate Cases.

## Important boundaries

- `measured` target identity is ephemeral until saved as a Case artifact.
- `coverage_complete=false` means pagination or additional collection remains; do not mark the evidence complete.
- Fast Path output can support a narrow answer but does not imply source byte ranges, AST facts, runtime behavior, or complete coverage.
- Dynamic Android, active network testing, and other effectful routes stay outside the offline profiles.
- Unclassified routes are not force-fit to an evidence profile.

See `docs/evidence-aware-task-planning.md` for the route matrix, evidence statuses, and real-sample validation.


## Execute only the planned step

After `task_prepare`, use `task_execute` only when the Case already has exactly one SHA-256-bound artifact matching the target. It consumes the exact `next_step_ids` from the refreshed plan; it never interprets arbitrary configured command strings. The current allowlist is `go-build-metadata`, `go-metadata-core`, `asar-inventory`, `javascript-ast`, `radare2-inventory`, and `die-signature`. `asar-inventory` uses the existing appinspect reader to hash the complete normalized ASAR entry list, retain up to 64 entry samples, and summarize up to 8 JavaScript modules with bounded Webpack/Rspack/esbuild facts and relations. It does not extract or execute target content. `javascript-ast` pages a source-linked module graph with file/virtual nodes and import/export, factory, entry and chunk-candidate relations (16 records per page), retaining a bounded graph-record sample, complete graph digest and SHA fence in `module-graph` Evidence. A unique literal concatenation filename template for the same runtime may produce an inferred filename candidate; multiple templates remain ambiguous, and dynamic IDs, publicPath, content hashes, computed maps, file existence and runtime reachability remain unverified. The radare2 step is read-only and retains all sections plus bounded samples of up to 1,024 imports, 1,024 exports, and 256 strings (512 bytes per string); it records full counts and the raw-output SHA-256. `die-signature` runs two read-only DiE JSON commands, retains up to 256 signature values and 4,096 entropy records, and records counts plus raw-output hashes. Its Evidence kind is `packer-triage`; signature and entropy results remain heuristic. Unsupported steps fail closed.

- MCP: `task_execute({text, target_path, case_id})`
- CLI: `ReverseResearch execute --target-path <path> --case-id <id> <task text>`

The executor rechecks target and tool identities, commits source-bound Evidence against the planned Case revision, then refreshes the plan. Use the returned Evidence ID to create a Finding; use the Finding ID and Evidence ID in Path steps. Do not create a Finding automatically from inventory metadata.

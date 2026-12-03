# Evidence-plan validation

`real-go-binary.json` records a read-only validation of evidence-aware `task_prepare` against the project-owned 42 MB `ReverseResearch-MCP.exe` executable.

The JSON stores target SHA-256, ToolIndex identities, one warmup and three measured runs for `go version -m` and Core `app go-read`, output hashes/bytes, and the planner decision. Raw command logs remain in the ignored local `.tmp/evidenceplan-real-go-20261201/` directory and are not committed.

Important: Core `app go-read` first-page output reported 43 of 61 records with `coverage_complete=false` and `next_offset=43`. Its first-page timing is not a full-coverage Core benchmark.
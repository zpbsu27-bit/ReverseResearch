# 证据驱动的任务规划

## 目标

让 ReverseResearch 的任务规划从“选路由、列工具”升级为“按请求确定证据要求、先做低成本只读检查、按缺口升级”。规划阶段不执行目标、不自动启动 Ghidra/JADX/调试器/浏览器，也不自动安装工具。

## 入口

CLI：

```powershell
ReverseResearch.exe prepare --target-path <本地文件> "inspect Go build info dependencies"
ReverseResearch.exe prepare --target-path <本地文件> --case-id <Case ID> "inspect native PE sections and imports"
```

MCP `task_prepare` 接受：

- `text`：任务描述，必填。
- `target_path`：可选。本地只读识别目标，返回 SHA-256、大小、格式/架构。
- `case_id`：可选。引用已有 Case，复用已经记录的证据。

返回的 `evidence_plan` 主要字段：

- `mode`：`fast_first`、`core_escalation`、`blocked`、`complete`。
- `requirements`：本次任务实际选择的证据要求及状态。
- `next_stage` / `next_step_ids`：当前唯一推荐执行的阶段和步骤。
- `stages`：各阶段步骤、命令和 ToolIndex 身份状态。
- `missing_requirements`：尚未满足的证据要求。
- `escalations`：仅在前一阶段不能满足缺口时考虑的后续阶段。

`target_path` 只做目标身份测量；它不会自动执行 `next_step_ids`。调用方执行并记录证据后，再次调用 `task_prepare`，由新证据决定是否升级。

## 证据状态

| 状态 | 含义 | 是否满足 |
|---|---|---:|
| `measured` | 本次 prepare 已测量目标身份，但尚未持久化到 Case | 是，非持久 |
| `covered` | Case 中存在来源绑定、当前、等级/权威/覆盖范围达标的证据 | 是，持久 |
| `missing` | 没有匹配的证据 | 否 |
| `stale` | 来源文件已变化、不可用或验证失败 | 否 |
| `unbound` | 缺少来源路径或来源 SHA-256 | 否 |
| `insufficient_confidence` | 置信等级低于要求 | 否 |
| `insufficient_authority` | 权威来源不明确或只是分析者推断 | 否 |
| `partial` | 覆盖范围未标记为 complete | 否 |

置信等级由高到低：Observed、Derived、Inferred、Unverified。要求的最低等级由配置文件逐项定义。

## Case 证据复用门槛

只有同时满足以下条件才复用 Case 证据：

1. Case 的 route 与当前任务路由完全一致。
2. 调用时提供 `target_path`，并对当前文件重新计算 SHA-256。
3. Case 中恰好有一个 SHA-256 绑定的目标 artifact，且哈希与当前目标一致。多目标 Case 暂不自动归属证据，应该拆分为单目标 Case。
4. 每条证据有来源路径和来源 SHA-256，且 Case Verify 确认来源仍然当前。
5. Evidence 的 kind 与配置的 requirement kind 匹配，置信等级、authority 和 coverage 均达标。

路由不匹配、目标哈希不匹配、Case 有多个目标 artifact，或证据来源已变化时，证据不会被计入覆盖率。规划会明确显示绑定状态和缺口，而不是猜测。

## 已配置的路由

| 路由 | Fast Path | 按缺口升级 |
|---|---|---|
| `pe-static` / `native-static` / `linux-native` | 目标身份、radare2 原生清单；Go 任务可单独选择 `go version -m`；加壳问题可选 DiE | Ghidra/radare2 语义分析；Go 原始 framing/记录/字节范围由 Core go-read 补充 |
| `android-static` | APK ZIP/ABI 清单 | 只在请求 Manifest/权限/组件/DEX 时调用内置 package/DEX reader |
| `android-code` | 目标身份、DEX 方法结构 | 只在请求方法源码恢复时调用身份验证通过的 Java21/JADX |
| `js-web` | Node + Ripgrep 的限定提取/搜索 | 只在请求 AST/模块图/HAR 来源时调用内置解析器 |

动态 Android 路由、主动网络安全测试及未配置路由不会被强行套用上述离线路径。未命中证据配置的 route 不返回 evidence plan。

## 42 MB 项目真实样本验证

2026-12-01 使用项目自身的 `ReverseResearch-MCP.exe` 做只读验证：

- 大小：42,316,800 bytes。
- SHA-256：见 `testdata/evidence-plan-validation-20261201/real-go-binary.json`。
- `task_prepare` 命中 `pe-static`，只选择 `target-identity` 和 `go-build-info`，下一步为 `go-build-metadata`；没有因为文件是 PE 就强制运行 radare2。
- Fast `go version -m`：中位数 225 ms（214–228 ms），输出 4,621 bytes；列出 1 条主模块 path、1 条 module/version、48 条 dependency 和 build setting。
- Core `app go-read --part records --limit 50`：首屏中位数 745 ms（703–1,267 ms），输出 69,452 bytes；解析总计 61 条记录、grammar complete、module framing recognized，但首屏只返回 43 条，`coverage_complete=false`，`next_offset=43`。完整 Core 证据必须按返回游标继续分页，并绑定同一目标 SHA-256；本轮耗时只代表首屏，不能冒充完整 Core 耗时。
- 首屏比较中 Fast 约快 3.31 倍，输出约小 15.0 倍；这不是完整 Core 路径的速度比，也不是 Token/Agent Turn 节省量。

样本未被执行，没有启动动态分析、调试器或网络请求。每个模式 1 次预热、3 次测量，不清缓存；结果是单一样本的方向性验证。

## 实施原则

- 只执行 `next_step_ids` 中当前可用、身份验证通过的只读步骤。
- Fast 已满足本次选择的所有 requirement 时立即停止，不要为了“完整流程”自动跑 Core。
- 只有仍缺少用户明确要求的证据时才升级。
- Core 分页必须使用同一目标 SHA 和返回游标；`coverage_complete=false` 不能标记为完整。
- 工具缺失或身份未验证时显示 blocked/fallback，不自动安装、不猜路径。
- Turns、Tokens、MCP 传输耗时必须由平台实际提供，不能从输出字节或本地 CLI 时间推算。

## 配置与代码

- `config/evidence-plans.json`：路由证据要求、信号、阶段、步骤和工具。
- `internal/evidenceplan/`：配置验证、请求信号选择、ToolIndex 可用性、Case evidence 质量与下一阶段决策。
- `internal/core/prepare.go`：将 EvidencePlan 并入 Preparation；一次 ToolIndex snapshot 供能力、工具、沙箱和证据规划共用。

## 输入与配置校验

- `target_path` 先经过只读目标识别；只有有效的 64 位十六进制 SHA-256 才能作为目标身份。
- Case 证据只有在目标 SHA-256 有效、路由一致且恰好绑定一个匹配的 SHA-256 目标工件时才可复用；缺少有效目标身份时返回 `target_identity_required`，不复用 Case 证据。
- 每个 requirement 声明的 `stage_id` 必须至少包含一个生产该证据的步骤；后续阶段可以提供备用生产步骤。
- 升级建议只列出当前确实有可用生产步骤的证据缺口。工具步骤仍要求 ToolIndex 身份状态为 `identity-verified`。
- CLI 用法：`ReverseResearch prepare [--target-path <path>] [--case-id <id>] <task text>`。


## 执行与证据持久化

`task_prepare` remains read-only. Use the separate `task_execute` entry only after a Case has exactly one SHA-256-bound target artifact matching `target_path`.

- MCP: `task_execute({text, target_path, case_id})`
- CLI: `ReverseResearch execute --target-path <path> --case-id <id> <task text>`

`task_execute` reruns `task_prepare` and consumes only the returned `next_step_ids`. The current executor allowlist is deliberately narrow:

- `go-build-metadata` runs the identity-verified Go CLI as `go version -m <target>`. ToolIndex executable SHA-256 is checked against the planned identity and rechecked after execution.
- `go-metadata-core` uses the built-in Go metadata parser. It pins every page to the target SHA-256, reads 50 records per page, caps the run at 16 pages, and requires the collected record count to match the declared total.

- `asar-inventory` uses the existing appinspect ASAR/application readers. It validates the complete ASAR header and entry boundaries, computes inventory_sha256 over the normalized full entry list, and records aggregate file/directory/link/unpacked/integrity/extension counts plus up to 64 entry samples (paths capped at 256 bytes). It then analyzes selected JavaScript/package inputs under the existing 128 MiB ASAR, 2,048-file, 1 MiB-per-file, 32 MiB-total budgets and records up to 8 module summaries, 4 bundle facts and 3 relations per sampled module. Webpack/Rspack/esbuild candidates, virtual-module counts and a module-summary digest are retained. The archive inventory is complete; module and fact previews are explicitly bounded. The step does not extract files, execute JavaScript, start Electron, or use the network. Its Evidence kind is `bundle-inventory`.

- `javascript-ast` uses `appinspect.InspectApplicationGraph` to build file-module nodes, virtual bundle-factory nodes and source-linked import/export/module/chunk relation records. Every record carries a stable ID; relation records retain source file SHA-256, AST node, resolution state and bounded target candidates. Webpack entry candidates, module requests, chunk registrations and async chunk requests remain separate static candidate kinds. The complete module graph is represented by `graph_sha256` and aggregate counts; records are paged at up to 16 per page with `offset` and the original target SHA-256. Core persists `module-graph` Evidence with a bounded graph-record sample, complete graph digest and aggregate counts; the separate graph API pages every record. A single literal concatenation filename template is expanded only when unique for the same runtime; multiple templates remain ambiguous. Dynamic IDs, publicPath, content hashes, computed filename maps, file existence and runtime reachability remain unverified.- `radare2-inventory` invokes only the read-only JSON commands `ij; iSj; iij; iEj; izj`. It verifies the planned ToolIndex SHA-256 against the current executable before and after execution and checks the reported file size against the pinned target identity. All sections are retained (maximum 4,096); imports and exports retain up to 1,024 records each; strings retain up to 256 records with each string capped at 512 bytes. Total counts, sample-limit flags, raw stdout byte count, and raw stdout SHA-256 are recorded. The raw tool output is capped at 16 MiB and is not persisted; the structured Evidence excerpt is capped at 1 MiB.
- `die-signature` runs `diec --json <target>` and `diec --json --info --entropy <target>` as separate read-only invocations. It verifies the planned DiE executable SHA-256 before and after both runs. It retains up to 256 signature values and up to 4,096 entropy records, plus file type, detection/signature counts, entropy status/total, per-command output hashes, and a combined raw-output SHA-256. Each command stdout is capped at 4 MiB; the persisted Evidence excerpt is capped at 1 MiB. The resulting Evidence kind is `packer-triage`.

Unknown or mixed unsupported step IDs fail closed before any step starts. Each supported step is bounded to 90 seconds and 64 KiB of diagnostics. Go CLI stdout is capped at 1 MiB; radare2 stdout is capped at 16 MiB; each DiE command stdout is capped at 4 MiB; persisted ASAR/application summaries are capped at 1 MiB. Persisted Evidence excerpts are capped at 1 MiB. The target SHA-256 is rechecked before and after execution. Evidence is committed only if the Case revision and source SHA-256 still match the snapshot used for planning.

Successful Go metadata execution writes a source-bound `go-build-info` Evidence record (`observed` confidence, `original-files` authority, complete inventory coverage). Successful ASAR execution writes `bundle-inventory` Evidence with a complete normalized archive-entry digest, aggregate counts, bounded entry samples, and static Webpack module clues. Successful Native execution writes `native-inventory` Evidence with the section inventory, bounded import/export and string samples, total record counts, and the raw-output digest. DiE execution writes `packer-triage` Evidence with bounded signature matches, entropy records/status, and raw-output digests. Signature matches are heuristic indicators; entropy does not by itself prove packing or encryption. The Evidence limitations state that omitted sample records are not persisted and that static metadata does not establish runtime behavior. The response includes the step ID, output hash, Evidence ID, and a refreshed `task_prepare` result. `plan_refresh_error` means the Evidence was already persisted but the refreshed plan could not be confirmed; inspect the Case and rerun `task_prepare` before taking another action.

The executor does not invent a Finding or Path from metadata alone. Use the returned Evidence ID when creating a Finding, then link that Finding ID and the Evidence ID from the Path steps. This preserves the explicit Evidence → Finding → Path chain without manufacturing a security conclusion.

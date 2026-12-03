# Fast Path 基准结果（2026-12-01）

## 结论摘要

在四个 RR 自有小型样本上，Fast Path 的命令级中位耗时均低于 Core CLI；但 Fast 单独运行的答案键覆盖不足。Mixed 组合路径达到本轮全部答案键项，但并非总比 Core 快。本轮是方向性实验，不是生产负载性能承诺。

## 实验范围

- 4 类样本：Go PE、Electron ASAR、Native PE、Android APK。
- 3 种模式：Fast、Core CLI、Mixed。
- 12 次预热，36 次正式测量；每个任务/模式重复 3 次，随机排序。
- ToolIndex 身份验证通过：Go 1.27.4、Node 26.13.1、Ripgrep 15.2.0、radare2 6.2.2、PowerShell 7.6.10、DiE 3.21。
- 展示预算 8 KiB；完整输出保存在本机忽略目录，逐次记录保存输出哈希和字节数。
- Core CLI 是 ReverseResearch 本地 CLI 对既有 Core 能力的调用，不包含 MCP 服务端/网络传输耗时。
- 未执行样本、未连接 Android 设备、未运行 Frida、未重放网络流量。

## 耗时结果

单位：毫秒；Wall time 为三次测量的中位数。

| 任务 | Fast | Core CLI | Mixed | Fast 相对 Core |
|---|---:|---:|---:|---:|
| Go 元数据 | 66 | 1,749 | 884 | 26.5 倍 |
| Electron / ASAR | 141 | 1,738 | 1,646 | 12.3 倍 |
| Native PE | 326 | 2,509 | 3,790 | 7.7 倍 |
| Android APK | 517 | 2,279 | 3,268 | 4.4 倍 |

Native 快速路径随后进行了独立修订补测：radare2 命令加入 iS，1 次预热、3 次测量，中位数 247 ms（范围 221–269 ms），输出 2,885 字节；四个节名、导入、导出和字符串五项答案键全部覆盖。相对主基准 Core CLI 的 2,509 ms，中位数约快 10.2 倍。该补测不计入上面的 36 次主基准，Core/Mixed 未同步重跑。

## 输出量与子进程数

| 任务 | Fast 输出字节 | Core CLI 输出字节 | Mixed 输出字节 | 子进程数（Fast / Core / Mixed） |
|---|---:|---:|---:|---:|
| Go | 390 | 15,140 | 15,530 | 1 / 1 / 2 |
| Electron / ASAR | 395 | 25,565 | 25,960 | 2 / 2 / 4 |
| Native PE | 2,263 | 3,229 | 5,492 | 1 / 2 / 3 |
| Android APK | 595 | 10,617 | 11,212 | 1 / 2 / 3 |

Core 和 Mixed 中超过 8 KiB 的输出均按预算截断展示；完整输出仍保存在本机任务工作区。Output bytes 不是模型 Token 数。

## 答案键核对

| 任务 | Fast | Core CLI | Mixed | 主要差异 |
|---|---:|---:|---:|---|
| Go（5 项） | 4/5 | 5/5 | 5/5 | Fast 能列出版本、模块、依赖和 replace；Core 额外给出 12 条记录、framing、原始字节范围与哈希 |
| Electron / ASAR（6 项） | 5/6 | 6/6 | 6/6 | ripgrep 找到模块/请求/异步 chunk/导出候选；Core 补充 AST 事实、来源范围和 SHA |
| Native PE（5 项） | 4/5（基线）→ 5/5（iS 补测） | 2/5 | 5/5 | iS 补齐节表；目标 SHA 对所有模式共享 |
| Android APK（7 项） | 1/7 | 6/7 | 7/7 | ZIP 清单只能确认 Manifest、DEX、资源表和 ABI 目录；Core 解析包名、权限、组件和 DEX 方法 |

目标 SHA 和长度在 environment.json 中预先固定，对三种模式共享，不计入单模式得分。主基准按答案键声明数加权：Fast 14/23，Core CLI 19/23，Mixed 23/23；加入 Native iS 独立补测后，Fast 为 15/23。该评分是针对这四个合成样本的人工核对，不代表通用逆向准确率。

## 解释与改进

1. **Fast 的价值是快速回答窄问题，不是替代 Core。** Go 和 ASAR 的轻量输出足以回答多数初步问题，但无法提供所有原始字节/AST 证据。
2. **Native 快速命令漏了节表。** 本轮测量的 radare2 命令包含 iI、ii、iE、iz，没有 iS；因此节名由 Core 补齐。随后已将 iS 加入 Fast Paths 参考，并做过一次只读 smoke：确认四个节名能输出，原有导入/导出/字符串输出仍保留。该 smoke 不计入 36 次基准，Native 数字仍是修订前基线，下一轮应重新测量。
3. **Android 应先做容器清单，再按问题升级。** ZIP 成员和 ABI 清单很快，但包名/权限/组件/DEX 声明仍需 app package 与 app dex。
4. **Mixed 不是固定双跑策略。** 本轮每项问题都预先要求 Fast 无法单独提供的证据，因此都升级了 Core。生产路由应先看答案键/用户问题；Fast 已充分回答就停止。
5. **缓存会影响组合路径。** Go Mixed 的中位耗时低于 Core CLI，可能受到 Fast 先读文件带来的缓存效应影响；不能把它解释成 Mixed 算法更快。Native 和 Android Mixed 分别比 Core CLI 慢约 51% 和 43%。
6. **本轮没有测量模型层指标。** Turns、Tokens 和 MCP 传输耗时均不可得，不作推断。

## 可追溯记录

- 固定目标、工具版本与 SHA：testdata/fastpath-benchmark-20261201/environment.json
- 36 次逐次记录：testdata/fastpath-benchmark-20261201/runs.json
- 中位数汇总：testdata/fastpath-benchmark-20261201/summary.json
- 12 次预热记录：testdata/fastpath-benchmark-20261201/warmups.json
- 预注册答案键与逐项得分：testdata/fastpath-benchmark-20261201/answer-key.json
- Native iS 修订补测：testdata/fastpath-benchmark-20261201/native-fast-v2.json
- 完整逐命令日志仍保留在本机忽略目录 .tmp/fastpath-benchmark-20261201/runset-02/；版本库保存逐次记录、输出哈希和摘要，不提交本机绝对路径。

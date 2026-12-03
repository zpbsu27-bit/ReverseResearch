# 第一方 Go 回归记录（2026-12-01）

## 范围

使用明确的第一方包根：

    ./cmd/...
    ./internal/...
    ./tools/...

go list 枚举得到 72 个包。根目录的 go list ./... 在 60 秒观察窗口内没有完成，因此本轮不把根通配目录遍历作为回归结果依据；显式包根可以快速枚举第一方 Go 包，并避免把本地运行时、参考资料和研究数据目录混入测试范围。

本轮未修改、删除或暂存 Netease/、internal/core/state/、tmp-R08-49FA90.txt。

## 测试结果

第一段按包顺序执行：

    go test -p 1 -count=1 -json -timeout=3m ./cmd/... ./internal/... ./tools/...

在到达 tools/ops 包时停止了该长任务。停止前的 JSON 事件记录为 59 个包 PASS、7 个包无测试文件、0 个 FAIL 事件。tools/ops 当时已开始，但尚未完成。

随后补齐最后一组：

    go test -p 1 -count=1 -timeout=3m ./tools/ops ./tools/smoke/...

结果：
- tools/ops：PASS，32.969s
- tools/smoke/native-dispatch：PASS，0.160s
- tools/smoke/research-workflows：PASS，0.046s
- tools/smoke/frida-live、ghidra-isolated、x32-effect：无测试文件

合并两段覆盖结果：72 个第一方包全部覆盖，其中 62 个含测试的包通过，10 个包没有测试文件；没有测试失败。第一段长任务被停止不是测试失败，最后的 tools/ops 与 tools/smoke 包已由第二段完整执行。

## 可复用入口

在仓库根目录执行：

    .\tools\ops\test-firstparty.ps1

Go 可从 PATH、标准安装目录或 RR_GO_EXE 解析；也可以显式传入 -GoExe。默认每个测试包超时为 180 秒，报告与完整 stdout/stderr 日志写入系统临时目录。需要固定报告位置时传入 -ReportPath。
## 可复用脚本实跑验证

2026-12-01 19:15:20 +08:00，在仓库根目录直接执行：

    .\tools\ops\test-firstparty.ps1 -PackageTimeoutSeconds 180 -ReportPath .tmp\firstparty-regression-report.json

结果：
- Go 1.27.4 windows/amd64
- 动态枚举 72 个第一方包；62 个包 PASS，10 个无测试文件，0 个 FAIL，0 个缺失结果
- 测试用例：919 PASS、1 SKIP、0 FAIL
- go test 退出码 0；go vet 退出码 0；整体退出码 0
- 串行测试包耗时合计 244.197 秒
- JSON 回执：.tmp/firstparty-regression-report.json
- 完整 go test / go vet stdout、stderr 分别保存在系统临时目录；报告包含逐包状态、耗时、工具版本和实际退出码

本次已验证脚本本身能够完成枚举、测试、静态检查、报告写入和退出码汇总，不只是通过语法检查。

## 静态检查

    go vet -p 1 ./cmd/... ./internal/... ./tools/...

PASS，退出码 0，无诊断输出。

## 说明

- 使用 -p 1 串行执行，避免大量 Windows 测试同时竞争构建缓存、临时目录和宿主资源。
- 使用 -count=1 禁用测试缓存。
- -timeout=3m 是每个测试二进制的超时上限，不是整组命令的总时限。
- 本记录描述第一方 Go 包范围，不代表 Netease、runtime、reference-sources 等非第一方目录经过测试。

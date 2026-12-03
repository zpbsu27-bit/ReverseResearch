#requires -Version 7.0
[CmdletBinding()]
param(
    [switch]$KeepArtifacts
)

Set-StrictMode -Version Latest
if (-not $IsWindows) { throw 'This process-tree self-test requires Windows.' }
$ErrorActionPreference = 'Stop'

function Assert-Equal {
    param([object]$Expected, [object]$Actual, [string]$Message)
    if ($Expected -ne $Actual) {
        throw ("{0}: expected '{1}', got '{2}'." -f $Message, $Expected, $Actual)
    }
}

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Resolve-GoExecutable {
    $command = Get-Command -Name 'go.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $command) { return $command.Source }
    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    $standardPath = Join-Path $programFiles 'Go\bin\go.exe'
    if (Test-Path -LiteralPath $standardPath -PathType Leaf) { return (Resolve-Path -LiteralPath $standardPath).Path }
    throw 'Go was not found. Add go.exe to PATH or install Go in Program Files.'
}

function Invoke-CapturedProcess {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [string]$WorkingDirectory,
        [int]$TimeoutMilliseconds = 180000
    )

    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $FilePath
    $startInfo.WorkingDirectory = $WorkingDirectory
    $startInfo.UseShellExecute = $false
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.CreateNoWindow = $true
    foreach ($argument in $Arguments) { [void]$startInfo.ArgumentList.Add([string]$argument) }

    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) { throw "Failed to start process: $FilePath" }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutMilliseconds)) {
            try { $process.Kill($true) } catch {
                try { $process.Kill() } catch { }
            }
            [void]$process.WaitForExit(5000)
            throw "Process exceeded the self-test deadline: $FilePath"
        }
        $process.WaitForExit()
        return [pscustomobject]@{
            exit_code = [int]$process.ExitCode
            stdout = $stdoutTask.GetAwaiter().GetResult()
            stderr = $stderrTask.GetAwaiter().GetResult()
        }
    } finally {
        $process.Dispose()
    }
}

function Get-PackageResultsByName {
    param([object[]]$Results)
    $index = @{}
    foreach ($result in $Results) { $index[[string]$result.package] = $result }
    return $index
}

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$runnerPath = Join-Path $PSScriptRoot 'test-firstparty.ps1'
$fixtureSource = Join-Path $repoRoot 'tools\fixtures\firstparty-runner-fake-go\main.go.txt'
$goPath = Resolve-GoExecutable
$powerShellExe = Join-Path $PSHOME 'pwsh.exe'
if (-not (Test-Path -LiteralPath $powerShellExe -PathType Leaf)) {
    $powerShellCommand = Get-Command -Name 'pwsh.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $powerShellCommand) { throw 'PowerShell 7 executable pwsh.exe was not found.' }
    $powerShellExe = $powerShellCommand.Source
}

foreach ($requiredPath in @($runnerPath, $fixtureSource)) {
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) { throw "Required self-test input is missing: $requiredPath" }
}

$environmentNames = @('FAKE_GO_CHATTER', 'FAKE_GO_FAIL_EXIT', 'FAKE_GO_TRACE', 'FAKE_GO_CHILD_PID', 'FAKE_GO_VET_HANG')
$originalEnvironment = @{}
foreach ($name in $environmentNames) {
    $originalEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('rr-firstparty-runner-selftest-' + [guid]::NewGuid().ToString('N'))
$success = $false
$childPid = $null

try {
    New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
    $fakeSourcePath = Join-Path $tempRoot 'fake-go-main.go'
    $fakeGoPath = Join-Path $tempRoot 'fakego.exe'
    $fixtureRoot = Join-Path $tempRoot 'project'
    $reportPath = Join-Path $fixtureRoot 'runner-report.json'
    $checkpointPath = Join-Path $fixtureRoot 'runner-checkpoint.json'
    $tracePath = Join-Path $tempRoot 'fake-go-trace.txt'
    $childPidPath = Join-Path $tempRoot 'chatty-child.pid'

    Copy-Item -LiteralPath $fixtureSource -Destination $fakeSourcePath
    $build = Invoke-CapturedProcess -FilePath $goPath -Arguments @('build', '-o', $fakeGoPath, $fakeSourcePath) -WorkingDirectory $repoRoot -TimeoutMilliseconds 120000
    if ($build.exit_code -ne 0) {
        throw ("Could not build the fake Go CLI. stdout={0} stderr={1}" -f $build.stdout, $build.stderr)
    }

    New-Item -ItemType Directory -Path $fixtureRoot -Force | Out-Null
    $goMod = @('module runnerfixture', '', 'go 1.20', '') -join [Environment]::NewLine
    [IO.File]::WriteAllText((Join-Path $fixtureRoot 'go.mod'), $goMod, [Text.UTF8Encoding]::new($false))
    $expectedGoPath = (Resolve-Path -LiteralPath $fakeGoPath).Path

    [Environment]::SetEnvironmentVariable('FAKE_GO_TRACE', $tracePath, 'Process')
    [Environment]::SetEnvironmentVariable('FAKE_GO_CHILD_PID', $childPidPath, 'Process')
    [Environment]::SetEnvironmentVariable('FAKE_GO_CHATTER', '1', 'Process')
    [Environment]::SetEnvironmentVariable('FAKE_GO_FAIL_EXIT', '1', 'Process')
[Environment]::SetEnvironmentVariable('FAKE_GO_VET_HANG', $null, 'Process')

    $firstArguments = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runnerPath,
        '-ProjectRoot', $fixtureRoot,
        '-GoExe', $fakeGoPath,
        '-PackageTimeoutSeconds', '17',
        '-ProcessTimeoutSeconds', '2',
        '-ReportPath', $reportPath,
        '-CheckpointPath', $checkpointPath
    )
    $firstRun = Invoke-CapturedProcess -FilePath $powerShellExe -Arguments $firstArguments -WorkingDirectory $repoRoot
    Assert-Equal 1 $firstRun.exit_code 'Initial regression run should fail because one package times out and one exits nonzero'
    if (-not (Test-Path -LiteralPath $reportPath -PathType Leaf)) {
        Write-Host 'Initial runner diagnostics:'
        Write-Host $firstRun.stdout
        Write-Host $firstRun.stderr
        if (Test-Path -LiteralPath $checkpointPath -PathType Leaf) {
            $failedCheckpoint = Get-Content -LiteralPath $checkpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
            Write-Host ("checkpoint current_package: " + [string]$failedCheckpoint.current_package.package)
            Write-Host ("checkpoint results: " + @($failedCheckpoint.package_results).Count)
            Write-Host ("checkpoint vet: " + (ConvertTo-Json -InputObject $failedCheckpoint.vet -Compress))
        }
    }
    Assert-True (Test-Path -LiteralPath $reportPath -PathType Leaf) 'Initial JSON report was not created'
    Assert-True (Test-Path -LiteralPath $checkpointPath -PathType Leaf) 'Initial checkpoint was not created'

    $firstReport = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json -ErrorAction Stop
    Assert-Equal 4 $firstReport.package_count 'Initial package count'
    Assert-Equal 1 $firstReport.tests.package_pass 'Initial package PASS count'
    Assert-Equal 1 $firstReport.tests.package_skip 'Initial package SKIP count'
    Assert-Equal 1 $firstReport.tests.package_fail 'Initial package FAIL count'
    Assert-Equal 1 $firstReport.tests.package_timeout 'Initial package TIMEOUT count'
    Assert-Equal 1 $firstReport.overall_exit_code 'Initial overall exit code'

    $passPackage = 'reverseresearch/internal/runnerfixture-pass'
    $chattyPackage = 'reverseresearch/internal/runnerfixture-chatty'
    $exitPackage = 'reverseresearch/internal/runnerfixture-exit'
    $skipPackage = 'reverseresearch/internal/runnerfixture-skip'
    $firstByPackage = Get-PackageResultsByName -Results @($firstReport.tests.package_results)
    Assert-Equal 'pass' $firstByPackage[$passPackage].action 'Normal package classification'
    Assert-Equal 'timeout' $firstByPackage[$chattyPackage].action 'Continuously-writing process timeout classification'
    Assert-Equal 124 $firstByPackage[$chattyPackage].process_exit_code 'Timeout exit code'
    Assert-True ([bool]$firstByPackage[$chattyPackage].process_timed_out) 'Timeout flag was not set'
    Assert-Equal 'fail' $firstByPackage[$exitPackage].action 'Nonzero process exit must override a package-level PASS event'
    Assert-Equal 7 $firstByPackage[$exitPackage].process_exit_code 'Nonzero process exit code'
    Assert-Equal 'skip' $firstByPackage[$skipPackage].action 'No-test package classification'
    Assert-True ([bool]$firstReport.vet.passed) 'Initial fake go vet did not pass'

    $checkpoint = Get-Content -LiteralPath $checkpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
    Assert-Equal $expectedGoPath $checkpoint.go_executable 'Checkpoint Go executable'
    Assert-Equal 17 $checkpoint.package_timeout_seconds 'Checkpoint package timeout'
    Assert-Equal 2 $checkpoint.process_timeout_seconds 'Checkpoint process timeout'
    Write-Host '[PASS] Continuous stdout still observes the process deadline.'
    Write-Host '[PASS] Nonzero process exit overrides a package-level PASS event.'

    Assert-True (Test-Path -LiteralPath $childPidPath -PathType Leaf) 'Chatty fake process did not create its child-process marker'
    $childPid = [int](Get-Content -LiteralPath $childPidPath -Raw)
    $childWatch = [Diagnostics.Stopwatch]::StartNew()
    $childProcess = $null
    while ($childWatch.Elapsed.TotalSeconds -lt 8) {
        $childProcess = Get-Process -Id $childPid -ErrorAction SilentlyContinue
        if ($null -eq $childProcess) { break }
        Start-Sleep -Milliseconds 100
    }
    Assert-True ($null -eq (Get-Process -Id $childPid -ErrorAction SilentlyContinue)) 'Timed-out process tree left its child process running'

    [Environment]::SetEnvironmentVariable('FAKE_GO_CHATTER', $null, 'Process')
    [Environment]::SetEnvironmentVariable('FAKE_GO_FAIL_EXIT', $null, 'Process')
    $resumeArguments = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runnerPath,
        '-ProjectRoot', $fixtureRoot,
        '-ResumeFrom', $checkpointPath
    )
    $resumeRun = Invoke-CapturedProcess -FilePath $powerShellExe -Arguments $resumeArguments -WorkingDirectory $repoRoot
    Assert-Equal 0 $resumeRun.exit_code 'Resume run exit code'
    Assert-True ($resumeRun.stdout.Contains('Process timeout: 2s; Go test timeout: 17s')) 'Resume did not restore the checkpoint timeout settings'
    Assert-True ($resumeRun.stdout.Contains('go vet already passed in checkpoint; skipping.')) 'Resume reran go vet despite a successful checkpoint'

    $finalReport = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json -ErrorAction Stop
    Assert-Equal 4 $finalReport.package_count 'Final package count'
    Assert-Equal 3 $finalReport.tests.package_pass 'Final package PASS count'
    Assert-Equal 1 $finalReport.tests.package_skip 'Final package SKIP count'
    Assert-Equal 0 $finalReport.tests.package_fail 'Final package FAIL count'
    Assert-Equal 0 $finalReport.tests.package_timeout 'Final package TIMEOUT count'
    Assert-Equal 0 $finalReport.overall_exit_code 'Final overall exit code'
    Assert-Equal $expectedGoPath $finalReport.go_executable 'Final report Go executable'

    $finalByPackage = Get-PackageResultsByName -Results @($finalReport.tests.package_results)
    Assert-Equal 1 $finalByPackage[$passPackage].attempt 'Previously passed package attempt count'
    Assert-Equal 2 $finalByPackage[$chattyPackage].attempt 'Timed-out package attempt count'
    Assert-Equal 2 $finalByPackage[$exitPackage].attempt 'Failed package attempt count'
    Assert-Equal 1 $finalByPackage[$skipPackage].attempt 'Previously skipped package attempt count'

    $finalCheckpoint = Get-Content -LiteralPath $checkpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
    Assert-Equal $expectedGoPath $finalCheckpoint.go_executable 'Resumed checkpoint Go executable'
    Assert-Equal 17 $finalCheckpoint.package_timeout_seconds 'Resumed checkpoint package timeout'
    Assert-Equal 2 $finalCheckpoint.process_timeout_seconds 'Resumed checkpoint process timeout'

    $traceLines = @(Get-Content -LiteralPath $tracePath)
    Assert-Equal 1 (@($traceLines | Where-Object { $_ -ceq ('test:' + $passPackage) }).Count) 'Previously passed package invocation count'
    Assert-Equal 2 (@($traceLines | Where-Object { $_ -ceq ('test:' + $chattyPackage) }).Count) 'Timed-out package invocation count'
    Assert-Equal 2 (@($traceLines | Where-Object { $_ -ceq ('test:' + $exitPackage) }).Count) 'Failed package invocation count'
    Assert-Equal 1 (@($traceLines | Where-Object { $_ -ceq ('test:' + $skipPackage) }).Count) 'Previously skipped package invocation count'
    Assert-Equal 1 (@($traceLines | Where-Object { $_ -ceq 'vet' }).Count) 'go vet invocation count'
    Assert-Equal 1 (@($traceLines | Where-Object { $_ -ceq 'vet:p1' }).Count) 'Serial go vet flag count'

    foreach ($entry in @(
        @{ package = $passPackage; count = 1 },
        @{ package = $chattyPackage; count = 2 },
        @{ package = $exitPackage; count = 2 },
        @{ package = $skipPackage; count = 1 }
    )) {
        Assert-Equal $entry.count (@($traceLines | Where-Object { $_ -ceq ('timeout:' + $entry.package + ':17s') }).Count) ("Restored Go test timeout for " + $entry.package)
        Assert-Equal $entry.count (@($traceLines | Where-Object { $_ -ceq ('flags:serial-json:' + $entry.package) }).Count) ("Serial uncached JSON test flags for " + $entry.package)
    }

    $testInvocationCountBeforeGuards = @(Get-Content -LiteralPath $tracePath | Where-Object { $_.StartsWith('test:') }).Count

    $truncatedCheckpointPath = Join-Path $tempRoot 'checkpoint-truncated.json'
    [IO.File]::WriteAllText($truncatedCheckpointPath, '{"schema_version":', [Text.UTF8Encoding]::new($false))
    $truncatedHashBefore = (Get-FileHash -LiteralPath $truncatedCheckpointPath -Algorithm SHA256).Hash
    $truncatedRun = Invoke-CapturedProcess -FilePath $powerShellExe -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runnerPath,
        '-ProjectRoot', $fixtureRoot, '-ResumeFrom', $truncatedCheckpointPath
    ) -WorkingDirectory $repoRoot
    Assert-True ($truncatedRun.exit_code -ne 0) 'Truncated checkpoint was accepted.'
    Assert-Equal $truncatedHashBefore (Get-FileHash -LiteralPath $truncatedCheckpointPath -Algorithm SHA256).Hash 'Truncated checkpoint must remain untouched'

    $unsupportedCheckpointPath = Join-Path $tempRoot 'checkpoint-unsupported.json'
    $unsupportedCheckpoint = Get-Content -LiteralPath $checkpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
    $unsupportedCheckpoint.schema_version = 'reverseresearch.first-party-regression-checkpoint.v999'
    [IO.File]::WriteAllText($unsupportedCheckpointPath, (ConvertTo-Json -InputObject $unsupportedCheckpoint -Depth 14), [Text.UTF8Encoding]::new($false))
    $unsupportedHashBefore = (Get-FileHash -LiteralPath $unsupportedCheckpointPath -Algorithm SHA256).Hash
    $unsupportedRun = Invoke-CapturedProcess -FilePath $powerShellExe -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runnerPath,
        '-ProjectRoot', $fixtureRoot, '-ResumeFrom', $unsupportedCheckpointPath
    ) -WorkingDirectory $repoRoot
    Assert-True ($unsupportedRun.exit_code -ne 0) 'Unsupported checkpoint schema was accepted.'
    Assert-True (($unsupportedRun.stdout + $unsupportedRun.stderr).Contains('Unsupported checkpoint schema')) 'Unsupported checkpoint failure was not explicit.'
    Assert-Equal $unsupportedHashBefore (Get-FileHash -LiteralPath $unsupportedCheckpointPath -Algorithm SHA256).Hash 'Unsupported checkpoint must remain untouched'

    $duplicateCheckpointPath = Join-Path $tempRoot 'checkpoint-duplicate-package.json'
    $duplicateCheckpoint = Get-Content -LiteralPath $checkpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
    $duplicateCheckpoint.package_results = @($duplicateCheckpoint.package_results) + @($duplicateCheckpoint.package_results[0])
    [IO.File]::WriteAllText($duplicateCheckpointPath, (ConvertTo-Json -InputObject $duplicateCheckpoint -Depth 14), [Text.UTF8Encoding]::new($false))
    $duplicateHashBefore = (Get-FileHash -LiteralPath $duplicateCheckpointPath -Algorithm SHA256).Hash
    $duplicateRun = Invoke-CapturedProcess -FilePath $powerShellExe -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runnerPath,
        '-ProjectRoot', $fixtureRoot, '-ResumeFrom', $duplicateCheckpointPath
    ) -WorkingDirectory $repoRoot
    Assert-True ($duplicateRun.exit_code -ne 0) 'Checkpoint with duplicate package results was accepted.'
    Assert-True (($duplicateRun.stdout + $duplicateRun.stderr).Contains('duplicate package result')) 'Duplicate package failure was not explicit.'
    Assert-Equal $duplicateHashBefore (Get-FileHash -LiteralPath $duplicateCheckpointPath -Algorithm SHA256).Hash 'Duplicate checkpoint must remain untouched'
    $testInvocationCountAfterGuards = @(Get-Content -LiteralPath $tracePath | Where-Object { $_.StartsWith('test:') }).Count
    Assert-Equal $testInvocationCountBeforeGuards $testInvocationCountAfterGuards 'Invalid checkpoints must not launch package tests'
    Write-Host '[PASS] Truncated and unsupported checkpoints are rejected without mutation.'
    Write-Host '[PASS] Duplicate or structurally inconsistent package results are rejected.'

    $checkpointBeforeReportRepair = Get-Content -LiteralPath $checkpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
    $secondsBeforeReportRepair = [double]$checkpointBeforeReportRepair.test_command_seconds
    $traceBeforeReportRepair = @(Get-Content -LiteralPath $tracePath | Where-Object { $_.StartsWith('test:') }).Count
    [IO.File]::WriteAllText($reportPath, '{"truncated_report":', [Text.UTF8Encoding]::new($false))
    $repairRun = Invoke-CapturedProcess -FilePath $powerShellExe -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runnerPath,
        '-ProjectRoot', $fixtureRoot, '-ResumeFrom', $checkpointPath
    ) -WorkingDirectory $repoRoot
    Assert-Equal 0 $repairRun.exit_code 'Resume should rebuild a corrupt report from a valid checkpoint'
    $repairedReport = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json -ErrorAction Stop
    Assert-Equal 4 @($repairedReport.tests.package_results).Count 'Repaired report package result count'
    Assert-Equal 3 $repairedReport.tests.package_pass 'Repaired report package PASS count'
    Assert-Equal 1 $repairedReport.tests.package_skip 'Repaired report package SKIP count'
    Assert-Equal 0 $repairedReport.tests.package_fail 'Repaired report package FAIL count'
    Assert-Equal 0 $repairedReport.tests.package_timeout 'Repaired report package TIMEOUT count'

    $repeatRun = Invoke-CapturedProcess -FilePath $powerShellExe -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runnerPath,
        '-ProjectRoot', $fixtureRoot, '-ResumeFrom', $checkpointPath
    ) -WorkingDirectory $repoRoot
    Assert-Equal 0 $repeatRun.exit_code 'Repeated successful resume exit code'
    $repeatedReport = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json -ErrorAction Stop
    $checkpointAfterRepeat = Get-Content -LiteralPath $checkpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
    Assert-Equal 4 @($repeatedReport.tests.package_results).Count 'Repeated resume package result count'
    Assert-Equal 3 $repeatedReport.tests.package_pass 'Repeated resume package PASS count'
    Assert-Equal 1 $repeatedReport.tests.package_skip 'Repeated resume package SKIP count'
    Assert-Equal $secondsBeforeReportRepair ([double]$checkpointAfterRepeat.test_command_seconds) 'Repeated resume must not accumulate test time'
    $traceAfterRepeat = @(Get-Content -LiteralPath $tracePath | Where-Object { $_.StartsWith('test:') }).Count
    Assert-Equal $traceBeforeReportRepair $traceAfterRepeat 'Repeated successful resume must not rerun completed packages'
    Write-Host '[PASS] Corrupt reports are rebuilt from the checkpoint.'
    Write-Host '[PASS] Repeated resume is idempotent and does not duplicate package results or elapsed time.'

    $legacyCheckpointPath = Join-Path $tempRoot 'checkpoint-legacy-shape.json'
    $legacyCheckpoint = Get-Content -LiteralPath $checkpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
    [void]$legacyCheckpoint.PSObject.Properties.Remove('overall_exit_code')
    [void]$legacyCheckpoint.PSObject.Properties.Remove('completed_at')
    [IO.File]::WriteAllText($legacyCheckpointPath, (ConvertTo-Json -InputObject $legacyCheckpoint -Depth 14), [Text.UTF8Encoding]::new($false))
    $legacyTraceBefore = @(Get-Content -LiteralPath $tracePath | Where-Object { $_.StartsWith('test:') }).Count
    $legacyResume = Invoke-CapturedProcess -FilePath $powerShellExe -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runnerPath,
        '-ProjectRoot', $fixtureRoot, '-ResumeFrom', $legacyCheckpointPath
    ) -WorkingDirectory $repoRoot
    Assert-Equal 0 $legacyResume.exit_code 'Legacy checkpoint resume exit code'
    $migratedCheckpoint = Get-Content -LiteralPath $legacyCheckpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
    Assert-Equal 0 ([int]$migratedCheckpoint.overall_exit_code) 'Legacy checkpoint final exit code migration'
    Assert-True (-not [string]::IsNullOrWhiteSpace([string]$migratedCheckpoint.completed_at)) 'Legacy checkpoint completion timestamp migration'
    $legacyTraceAfter = @(Get-Content -LiteralPath $tracePath | Where-Object { $_.StartsWith('test:') }).Count
    Assert-Equal $legacyTraceBefore $legacyTraceAfter 'Legacy checkpoint migration must not rerun completed packages'
    Write-Host '[PASS] Older checkpoints missing final-state fields are migrated and resumed without rerunning tests.'
    $interruptedFixtureRoot = Join-Path $tempRoot 'interrupted-project'
    $interruptedReportPath = Join-Path $interruptedFixtureRoot 'runner-report.json'
    $interruptedCheckpointPath = Join-Path $interruptedFixtureRoot 'runner-checkpoint.json'
    $interruptedTracePath = Join-Path $tempRoot 'interrupted-trace.txt'
    $interruptedChildPidPath = Join-Path $tempRoot 'interrupted-child.pid'
    New-Item -ItemType Directory -Path $interruptedFixtureRoot -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $interruptedFixtureRoot 'go.mod'), $goMod, [Text.UTF8Encoding]::new($false))

    [Environment]::SetEnvironmentVariable('FAKE_GO_TRACE', $interruptedTracePath, 'Process')
    [Environment]::SetEnvironmentVariable('FAKE_GO_CHILD_PID', $interruptedChildPidPath, 'Process')
    [Environment]::SetEnvironmentVariable('FAKE_GO_CHATTER', '1', 'Process')
    [Environment]::SetEnvironmentVariable('FAKE_GO_FAIL_EXIT', $null, 'Process')

    $interruptedArguments = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runnerPath,
        '-ProjectRoot', $interruptedFixtureRoot,
        '-GoExe', $fakeGoPath,
        '-PackageTimeoutSeconds', '60',
        '-ProcessTimeoutSeconds', '60',
        '-ReportPath', $interruptedReportPath,
        '-CheckpointPath', $interruptedCheckpointPath
    )
    $interruptedStartInfo = [Diagnostics.ProcessStartInfo]::new()
    $interruptedStartInfo.FileName = $powerShellExe
    $interruptedStartInfo.WorkingDirectory = $repoRoot
    $interruptedStartInfo.UseShellExecute = $false
    $interruptedStartInfo.RedirectStandardOutput = $true
    $interruptedStartInfo.RedirectStandardError = $true
    $interruptedStartInfo.CreateNoWindow = $true
    foreach ($argument in $interruptedArguments) { [void]$interruptedStartInfo.ArgumentList.Add([string]$argument) }

    $interruptedProcess = [Diagnostics.Process]::new()
    $interruptedProcess.StartInfo = $interruptedStartInfo
    $interruptedStdoutTask = $null
    $interruptedStderrTask = $null
    try {
        if (-not $interruptedProcess.Start()) { throw 'Could not start the interruptible runner process.' }
        $interruptedStdoutTask = $interruptedProcess.StandardOutput.ReadToEndAsync()
        $interruptedStderrTask = $interruptedProcess.StandardError.ReadToEndAsync()
        $interruptWatch = [Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-Path -LiteralPath $interruptedChildPidPath -PathType Leaf)) {
            $interruptedProcess.Refresh()
            if ($interruptedProcess.HasExited) {
                $earlyOutput = $interruptedStdoutTask.GetAwaiter().GetResult()
                $earlyError = $interruptedStderrTask.GetAwaiter().GetResult()
                throw ("Runner exited before the crash marker. stdout={0} stderr={1}" -f $earlyOutput, $earlyError)
            }
            if ($interruptWatch.Elapsed.TotalSeconds -gt 20) {
                try { $interruptedProcess.Kill($true) } catch { try { $interruptedProcess.Kill() } catch { } }
                throw 'Timed out waiting for the interrupted package marker.'
            }
            Start-Sleep -Milliseconds 50
        }

        $interruptedChildPid = [int](Get-Content -LiteralPath $interruptedChildPidPath -Raw)
        $childPid = $interruptedChildPid
        $crashCheckpoint = Get-Content -LiteralPath $interruptedCheckpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
        Assert-Equal $chattyPackage ([string]$crashCheckpoint.current_package.package) 'Interrupted checkpoint current package'
        Assert-Equal 1 @($crashCheckpoint.package_results).Count 'Interrupted checkpoint must retain only the completed package'
        Assert-Equal $passPackage ([string]$crashCheckpoint.package_results[0].package) 'Completed package before forced termination'
        Assert-True (-not (Test-Path -LiteralPath $interruptedReportPath -PathType Leaf)) 'Incomplete run must not publish a final report.'

        $interruptedProcess.Kill($true)
        if (-not $interruptedProcess.WaitForExit(10000)) { throw 'Runner process tree did not terminate after forced termination.' }
        $null = $interruptedStdoutTask.GetAwaiter().GetResult()
        $null = $interruptedStderrTask.GetAwaiter().GetResult()
    } finally {
        $interruptedProcess.Refresh()
        if (-not $interruptedProcess.HasExited) {
            try { $interruptedProcess.Kill($true) } catch { try { $interruptedProcess.Kill() } catch { } }
            [void]$interruptedProcess.WaitForExit(5000)
        }
        $interruptedProcess.Dispose()
    }

    $childCleanupWatch = [Diagnostics.Stopwatch]::StartNew()
    while ($childCleanupWatch.Elapsed.TotalSeconds -lt 8 -and $null -ne (Get-Process -Id $interruptedChildPid -ErrorAction SilentlyContinue)) {
        Start-Sleep -Milliseconds 100
    }
    Assert-True ($null -eq (Get-Process -Id $interruptedChildPid -ErrorAction SilentlyContinue)) 'Forced termination left the fake-Go child process running.'
    [Environment]::SetEnvironmentVariable('FAKE_GO_CHATTER', $null, 'Process')

    $interruptedResume = Invoke-CapturedProcess -FilePath $powerShellExe -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runnerPath,
        '-ProjectRoot', $interruptedFixtureRoot,
        '-ResumeFrom', $interruptedCheckpointPath
    ) -WorkingDirectory $repoRoot
    if ($interruptedResume.exit_code -ne 0) {
        Write-Host 'Forced-termination resume diagnostics:'
        Write-Host $interruptedResume.stdout
        Write-Host $interruptedResume.stderr
        $diagnosticCheckpoint = Get-Content -LiteralPath $interruptedCheckpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
        $diagnosticCurrentPackage = if ($null -ne $diagnosticCheckpoint.current_package) { [string]$diagnosticCheckpoint.current_package.package } else { '<none>' }
        Write-Host ("checkpoint current_package: " + $diagnosticCurrentPackage)
        Write-Host ("checkpoint attempts: " + (ConvertTo-Json -InputObject $diagnosticCheckpoint.package_attempts -Compress))
        Write-Host ("checkpoint results: " + (ConvertTo-Json -InputObject $diagnosticCheckpoint.package_results -Compress))
    }
    Assert-Equal 0 $interruptedResume.exit_code 'Resume after forced runner termination'
    $interruptedReport = Get-Content -LiteralPath $interruptedReportPath -Raw | ConvertFrom-Json -ErrorAction Stop
    $interruptedFinalCheckpoint = Get-Content -LiteralPath $interruptedCheckpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
    Assert-Equal 3 $interruptedReport.tests.package_pass 'Forced termination recovery package PASS count'
    Assert-Equal 1 $interruptedReport.tests.package_skip 'Forced termination recovery package SKIP count'
    Assert-Equal 0 $interruptedReport.tests.package_fail 'Forced termination recovery package FAIL count'
    Assert-Equal 0 $interruptedReport.tests.package_timeout 'Forced termination recovery package TIMEOUT count'
    Assert-True ($null -eq $interruptedFinalCheckpoint.current_package) 'Resume did not clear the interrupted package marker.'
    Assert-True ([bool]$interruptedFinalCheckpoint.vet.passed) 'go vet did not complete after forced termination recovery.'
    $interruptedByPackage = Get-PackageResultsByName -Results @($interruptedReport.tests.package_results)
    Assert-Equal 1 $interruptedByPackage[$passPackage].attempt 'Completed package must not rerun after forced termination'
    Assert-Equal 2 $interruptedByPackage[$chattyPackage].attempt 'Interrupted package retry attempt'
    Assert-Equal 1 $interruptedByPackage[$exitPackage].attempt 'Package after interrupted package attempt'
    Assert-Equal 1 $interruptedByPackage[$skipPackage].attempt 'Final no-test package attempt'
    $interruptedTraceLines = @(Get-Content -LiteralPath $interruptedTracePath)
    Assert-Equal 1 (@($interruptedTraceLines | Where-Object { $_ -ceq ('test:' + $passPackage) }).Count) 'Forced termination completed package invocation count'
    Assert-Equal 2 (@($interruptedTraceLines | Where-Object { $_ -ceq ('test:' + $chattyPackage) }).Count) 'Forced termination interrupted package invocation count'
    Assert-Equal 1 (@($interruptedTraceLines | Where-Object { $_ -ceq ('test:' + $exitPackage) }).Count) 'Forced termination later package invocation count'
    Assert-Equal 1 (@($interruptedTraceLines | Where-Object { $_ -ceq ('test:' + $skipPackage) }).Count) 'Forced termination final package invocation count'
    Write-Host '[PASS] Forced PowerShell termination resumes from the last atomic package checkpoint.'
    Write-Host '[PASS] Completed packages are retained; only the interrupted package and later packages run.'
    $vetFixtureRoot = Join-Path $tempRoot 'interrupted-vet-project'
    $vetReportPath = Join-Path $vetFixtureRoot 'runner-report.json'
    $vetCheckpointPath = Join-Path $vetFixtureRoot 'runner-checkpoint.json'
    $vetTracePath = Join-Path $tempRoot 'interrupted-vet-trace.txt'
    $vetChildPidPath = Join-Path $tempRoot 'interrupted-vet-child.pid'
    New-Item -ItemType Directory -Path $vetFixtureRoot -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $vetFixtureRoot 'go.mod'), $goMod, [Text.UTF8Encoding]::new($false))

    [Environment]::SetEnvironmentVariable('FAKE_GO_TRACE', $vetTracePath, 'Process')
    [Environment]::SetEnvironmentVariable('FAKE_GO_CHILD_PID', $vetChildPidPath, 'Process')
    [Environment]::SetEnvironmentVariable('FAKE_GO_CHATTER', $null, 'Process')
    [Environment]::SetEnvironmentVariable('FAKE_GO_FAIL_EXIT', $null, 'Process')
    [Environment]::SetEnvironmentVariable('FAKE_GO_VET_HANG', '1', 'Process')

    $vetInterruptedArguments = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runnerPath,
        '-ProjectRoot', $vetFixtureRoot,
        '-GoExe', $fakeGoPath,
        '-PackageTimeoutSeconds', '60',
        '-ProcessTimeoutSeconds', '60',
        '-ReportPath', $vetReportPath,
        '-CheckpointPath', $vetCheckpointPath
    )
    $vetStartInfo = [Diagnostics.ProcessStartInfo]::new()
    $vetStartInfo.FileName = $powerShellExe
    $vetStartInfo.WorkingDirectory = $repoRoot
    $vetStartInfo.UseShellExecute = $false
    $vetStartInfo.RedirectStandardOutput = $true
    $vetStartInfo.RedirectStandardError = $true
    $vetStartInfo.CreateNoWindow = $true
    foreach ($argument in $vetInterruptedArguments) { [void]$vetStartInfo.ArgumentList.Add([string]$argument) }

    $vetProcess = [Diagnostics.Process]::new()
    $vetProcess.StartInfo = $vetStartInfo
    $vetStdoutTask = $null
    $vetStderrTask = $null
    try {
        if (-not $vetProcess.Start()) { throw 'Could not start the interruptible vet runner process.' }
        $vetStdoutTask = $vetProcess.StandardOutput.ReadToEndAsync()
        $vetStderrTask = $vetProcess.StandardError.ReadToEndAsync()
        $vetInterruptWatch = [Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-Path -LiteralPath $vetChildPidPath -PathType Leaf)) {
            $vetProcess.Refresh()
            if ($vetProcess.HasExited) {
                $earlyOutput = $vetStdoutTask.GetAwaiter().GetResult()
                $earlyError = $vetStderrTask.GetAwaiter().GetResult()
                throw ("Runner exited before the vet crash marker. stdout={0} stderr={1}" -f $earlyOutput, $earlyError)
            }
            if ($vetInterruptWatch.Elapsed.TotalSeconds -gt 20) {
                try { $vetProcess.Kill($true) } catch { try { $vetProcess.Kill() } catch { } }
                throw 'Timed out waiting for the interrupted vet marker.'
            }
            Start-Sleep -Milliseconds 50
        }

        $vetChildPid = [int](Get-Content -LiteralPath $vetChildPidPath -Raw)
        $childPid = $vetChildPid
        $vetCrashCheckpoint = Get-Content -LiteralPath $vetCheckpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
        Assert-Equal 'vet' ([string]$vetCrashCheckpoint.current_stage) 'Interrupted vet stage marker'
        Assert-True ($null -ne $vetCrashCheckpoint.current_vet) 'Interrupted vet checkpoint metadata is missing'
        Assert-Equal 4 @($vetCrashCheckpoint.package_results).Count 'All package results must be checkpointed before vet starts'
        Assert-True ($null -eq $vetCrashCheckpoint.vet) 'Interrupted vet must not be marked complete'
        Assert-True (-not (Test-Path -LiteralPath $vetReportPath -PathType Leaf)) 'Interrupted vet must not publish a final report.'

        $vetProcess.Kill($true)
        if (-not $vetProcess.WaitForExit(10000)) { throw 'Vet runner process tree did not terminate after forced termination.' }
        $null = $vetStdoutTask.GetAwaiter().GetResult()
        $null = $vetStderrTask.GetAwaiter().GetResult()
    } finally {
        $vetProcess.Refresh()
        if (-not $vetProcess.HasExited) {
            try { $vetProcess.Kill($true) } catch { try { $vetProcess.Kill() } catch { } }
            [void]$vetProcess.WaitForExit(5000)
        }
        $vetProcess.Dispose()
    }

    $vetChildCleanupWatch = [Diagnostics.Stopwatch]::StartNew()
    while ($vetChildCleanupWatch.Elapsed.TotalSeconds -lt 8 -and $null -ne (Get-Process -Id $vetChildPid -ErrorAction SilentlyContinue)) {
        Start-Sleep -Milliseconds 100
    }
    Assert-True ($null -eq (Get-Process -Id $vetChildPid -ErrorAction SilentlyContinue)) 'Forced vet termination left the fake-Go child process running.'
    [Environment]::SetEnvironmentVariable('FAKE_GO_VET_HANG', $null, 'Process')

    $vetResume = Invoke-CapturedProcess -FilePath $powerShellExe -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runnerPath,
        '-ProjectRoot', $vetFixtureRoot,
        '-ResumeFrom', $vetCheckpointPath
    ) -WorkingDirectory $repoRoot
    Assert-Equal 0 $vetResume.exit_code 'Resume after forced vet termination'
    $vetFinalReport = Get-Content -LiteralPath $vetReportPath -Raw | ConvertFrom-Json -ErrorAction Stop
    $vetFinalCheckpoint = Get-Content -LiteralPath $vetCheckpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
    Assert-Equal 3 $vetFinalReport.tests.package_pass 'Vet interruption package PASS count'
    Assert-Equal 1 $vetFinalReport.tests.package_skip 'Vet interruption package SKIP count'
    Assert-Equal 0 $vetFinalReport.tests.package_fail 'Vet interruption package FAIL count'
    Assert-True ([bool]$vetFinalReport.vet.passed) 'go vet did not pass after interrupted vet recovery'
    Assert-True ($null -eq $vetFinalCheckpoint.current_stage) 'Resume did not clear interrupted vet stage'
    Assert-True ($null -eq $vetFinalCheckpoint.current_vet) 'Resume did not clear interrupted vet metadata'
    $vetTraceLines = @(Get-Content -LiteralPath $vetTracePath)
    Assert-Equal 4 (@($vetTraceLines | Where-Object { $_.StartsWith('test:') }).Count) 'Packages must not rerun after vet interruption'
    Assert-Equal 2 (@($vetTraceLines | Where-Object { $_ -ceq 'vet' }).Count) 'Interrupted vet must be retried exactly once'
    Assert-Equal 2 (@($vetTraceLines | Where-Object { $_ -ceq 'vet:p1' }).Count) 'Serial vet flag must remain enabled across retry'
    Write-Host '[PASS] Forced termination during go vet resumes vet without rerunning completed packages.'
    Write-Host '[PASS] Process-tree timeout terminates the spawned child process.'
    Write-Host '[PASS] Resume restores Go executable and both timeout settings.'
    Write-Host '[PASS] Resume reruns only failed and timed-out packages.'
    Write-Host '[PASS] A successful go vet checkpoint is not rerun.'
    Write-Host '[PASS] Serial, uncached JSON test flags remain in use.'
    Write-Host 'First-party regression runner self-test: PASS'
    $success = $true
} catch {
    Write-Host ("First-party regression runner self-test: FAIL - " + $_.Exception.Message) -ForegroundColor Red
    throw
} finally {
    foreach ($name in $environmentNames) {
        [Environment]::SetEnvironmentVariable($name, $originalEnvironment[$name], 'Process')
    }
    if ($null -ne $childPid) {
        $remainingChild = Get-Process -Id $childPid -ErrorAction SilentlyContinue
        if ($null -ne $remainingChild) {
            Stop-Process -Id $childPid -Force -ErrorAction SilentlyContinue
        }
    }
    if ($success -and -not $KeepArtifacts) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    } else {
        Write-Host ("Self-test artifacts retained: " + $tempRoot)
    }
}

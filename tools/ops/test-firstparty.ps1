[CmdletBinding()]
param(
    [string]$ProjectRoot = '',
    [string]$GoExe = '',
    [ValidateRange(0, 3600)][int]$PackageTimeoutSeconds = 0,
    [ValidateRange(0, 14400)][int]$ProcessTimeoutSeconds = 0,
    [string]$ReportPath = '',
    [string]$CheckpointPath = '',
    [string]$ResumeFrom = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-GoExecutable {
    param([string]$Requested)
    if ([string]::IsNullOrWhiteSpace($Requested) -and -not [string]::IsNullOrWhiteSpace($env:RR_GO_EXE)) { $Requested = $env:RR_GO_EXE }
    if (-not [string]::IsNullOrWhiteSpace($Requested)) {
        $command = Get-Command -Name $Requested -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $command) { return $command.Source }
        if (Test-Path -LiteralPath $Requested -PathType Leaf) { return (Resolve-Path -LiteralPath $Requested).Path }
        throw "Go executable was not found: $Requested"
    }
    $command = Get-Command -Name 'go.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $command) { return $command.Source }
    $standardPath = Join-Path $env:ProgramFiles 'Go\bin\go.exe'
    if (Test-Path -LiteralPath $standardPath -PathType Leaf) { return $standardPath }
    throw 'Go was not found. Add go.exe to PATH or set RR_GO_EXE.'
}

function Invoke-LoggedProcess {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [string]$WorkingDirectory,
        [string]$StdOutPath,
        [string]$StdErrPath,
        [ValidateRange(1, 14400)][int]$TimeoutSeconds,
        [scriptblock]$OnStdOutLine
    )
    foreach ($directory in @((Split-Path -Parent $StdOutPath), (Split-Path -Parent $StdErrPath))) {
        if ($directory -and -not (Test-Path -LiteralPath $directory -PathType Container)) {
            New-Item -ItemType Directory -Path $directory -Force | Out-Null
        }
    }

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
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $writer = $null
    $timedOut = $false
    try {
        if (-not $process.Start()) { throw "Failed to start process: $FilePath" }
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $writer = [IO.StreamWriter]::new($StdOutPath, $false, [Text.UTF8Encoding]::new($false))
        $readTask = $process.StandardOutput.ReadLineAsync()
        while ($true) {
            $process.Refresh()
            if (-not $process.HasExited -and -not $timedOut -and $watch.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                $timedOut = $true
                try { $process.Kill($true) } catch {
                    $process.Refresh()
                    if (-not $process.HasExited) {
                        try { $process.Kill() } catch { }
                    }
                }
                $process.Refresh()
                if (-not $process.HasExited -and -not $process.WaitForExit(5000)) {
                    throw "Timed-out process $($process.Id) did not exit after termination was requested."
                }
            }
            if ($readTask.Wait(100)) {
                $line = $readTask.GetAwaiter().GetResult()
                if ($null -eq $line) { break }
                $writer.WriteLine($line)
                $writer.Flush()
                if ($null -ne $OnStdOutLine) { try { & $OnStdOutLine $line } catch { } }
                $readTask = $process.StandardOutput.ReadLineAsync()
                continue
            }

        }
        $process.WaitForExit()
        $watch.Stop()
        $stderrText = $stderrTask.GetAwaiter().GetResult()
        [IO.File]::WriteAllText($StdErrPath, $stderrText, [Text.UTF8Encoding]::new($false))
        return [pscustomobject]@{
            exit_code = if ($timedOut) { 124 } else { [int]$process.ExitCode }
            timed_out = $timedOut
            elapsed_seconds = [math]::Round($watch.Elapsed.TotalSeconds, 3)
            process_id = $process.Id
        }
    } finally {
        if ($null -ne $writer) { $writer.Dispose() }
        $process.Dispose()
    }
}

function Read-NonEmptyLines {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
    return @(Get-Content -LiteralPath $Path -ErrorAction Stop | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
}

function Get-NumericSum {
    param([object[]]$Items, [string]$Property)
    if ($null -eq $Items -or $Items.Count -eq 0) { return 0.0 }
    $measures = @($Items | Measure-Object -Property $Property -Sum)
    if ($measures.Count -eq 0) { return 0.0 }
    $sumProperty = $measures[0].PSObject.Properties['Sum']
    if ($null -eq $sumProperty -or $null -eq $sumProperty.Value) { return 0.0 }
    return [double]$sumProperty.Value
}
function Add-LogFile {
    param([string]$Source, [string]$Destination)
    if (Test-Path -LiteralPath $Source -PathType Leaf) {
        $content = [IO.File]::ReadAllText($Source)
        if ($content.Length -gt 0) { [IO.File]::AppendAllText($Destination, $content, [Text.UTF8Encoding]::new($false)) }
    }
}

function Write-JsonAtomic {
    param([string]$Path, [object]$Value)
    $directory = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }
    $temporaryPath = $Path + '.' + $PID + '.tmp'
    $json = ConvertTo-Json -InputObject $Value -Depth 14
    [IO.File]::WriteAllText($temporaryPath, $json + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath $Path -PathType Leaf) { [IO.File]::Move($temporaryPath, $Path, $true) }
    else { [IO.File]::Move($temporaryPath, $Path) }
}

function Get-SourceFingerprint {
    param([string]$Root)
    $files = [Collections.Generic.List[string]]::new()
    foreach ($relativeRoot in @('cmd', 'internal', 'tools', 'config')) {
        $directory = Join-Path $Root $relativeRoot
        if (-not (Test-Path -LiteralPath $directory -PathType Container)) { continue }
        foreach ($file in (Get-ChildItem -LiteralPath $directory -File -Recurse -Force -ErrorAction Stop)) {
            if ($file.FullName.StartsWith((Join-Path $Root 'tools\vendor-snapshots') + '\', [StringComparison]::OrdinalIgnoreCase)) { continue }
            $files.Add($file.FullName)
        }
    }
    foreach ($relativeFile in @('go.mod', 'go.sum')) {
        $path = Join-Path $Root $relativeFile
        if (Test-Path -LiteralPath $path -PathType Leaf) { $files.Add($path) }
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        foreach ($path in @($files | Sort-Object -Unique)) {
            $relative = $path.Substring($Root.Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
            $pathBytes = [Text.Encoding]::UTF8.GetBytes($relative)
            [void]$sha.TransformBlock($pathBytes, 0, $pathBytes.Length, $pathBytes, 0)
            $body = [IO.File]::ReadAllBytes($path)
            if ($body.Length -gt 0) { [void]$sha.TransformBlock($body, 0, $body.Length, $body, 0) }
            $separator = [byte[]]@(0)
            [void]$sha.TransformBlock($separator, 0, 1, $separator, 0)
        }
        [void]$sha.TransformFinalBlock([byte[]]::new(0), 0, 0)
        return [Convert]::ToHexString($sha.Hash).ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Assert-CheckpointIntegrity {
    param([object]$Checkpoint, [string[]]$Packages, [string[]]$PackageRoots)

    if ($null -eq $Checkpoint) { throw 'Checkpoint integrity validation failed: checkpoint is null.' }
    $requiredProperties = @(
        'schema_version', 'repository_root', 'go_executable', 'go_version', 'source_fingerprint',
        'package_roots', 'packages', 'package_timeout_seconds', 'process_timeout_seconds',
        'report_path', 'test_stdout_log', 'test_stderr_log', 'vet_stdout_log', 'vet_stderr_log',
        'test_stdout_logs', 'test_stderr_logs', 'vet_stdout_logs', 'vet_stderr_logs',
        'package_results', 'package_attempts', 'test_command_seconds', 'json_parse_errors',
        'vet', 'current_package', 'current_stage', 'current_vet', 'overall_exit_code', 'completed_at'
    )
    foreach ($name in $requiredProperties) {
        if ($null -eq $Checkpoint.PSObject.Properties[$name]) {
            throw "Checkpoint integrity validation failed: required field '$name' is missing."
        }
    }

    foreach ($name in @('report_path', 'test_stdout_log', 'test_stderr_log', 'vet_stdout_log', 'vet_stderr_log')) {
        if ([string]::IsNullOrWhiteSpace([string]$Checkpoint.$name)) {
            throw "Checkpoint integrity validation failed: field '$name' is empty."
        }
    }

    if (@($Checkpoint.package_roots).Count -ne $PackageRoots.Count -or (@($Checkpoint.package_roots) -join [Environment]::NewLine) -ne ($PackageRoots -join [Environment]::NewLine)) {
        throw 'Checkpoint integrity validation failed: package roots do not match the runner.'
    }

    $packageSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($package in $Packages) { [void]$packageSet.Add([string]$package) }
    $seenPackages = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $resultAttempts = @{}
    $resultParseErrors = 0

    if ($null -eq $Checkpoint.package_results) {
        throw 'Checkpoint integrity validation failed: package_results is null.'
    }
    foreach ($result in @($Checkpoint.package_results)) {
        if ($null -eq $result) { throw 'Checkpoint integrity validation failed: package_results contains null.' }
        foreach ($name in @('package', 'action', 'attempt', 'process_exit_code', 'process_timed_out', 'process_elapsed_seconds', 'test_pass', 'test_fail', 'test_skip', 'json_parse_errors')) {
            if ($null -eq $result.PSObject.Properties[$name]) {
                throw "Checkpoint integrity validation failed: package result is missing '$name'."
            }
        }

        $package = [string]$result.package
        if ([string]::IsNullOrWhiteSpace($package) -or -not $packageSet.Contains($package)) {
            throw "Checkpoint integrity validation failed: package result references unknown package '$package'."
        }
        if (-not $seenPackages.Add($package)) {
            throw "Checkpoint integrity validation failed: duplicate package result '$package'."
        }
        if ([string]$result.action -notin @('pass', 'skip', 'fail', 'timeout')) {
            throw "Checkpoint integrity validation failed: invalid action for '$package'."
        }

        $attempt = 0
        if (-not [int]::TryParse([string]$result.attempt, [ref]$attempt) -or $attempt -lt 1) {
            throw "Checkpoint integrity validation failed: invalid attempt for '$package'."
        }
        $exitCode = 0
        if (-not [int]::TryParse([string]$result.process_exit_code, [ref]$exitCode)) {
            throw "Checkpoint integrity validation failed: invalid process exit code for '$package'."
        }
        $timedOut = [bool]$result.process_timed_out
        if ([string]$result.action -in @('pass', 'skip') -and ($exitCode -ne 0 -or $timedOut)) {
            throw "Checkpoint integrity validation failed: successful package '$package' has an inconsistent process result."
        }
        if ([string]$result.action -eq 'timeout' -and -not $timedOut) {
            throw "Checkpoint integrity validation failed: timeout package '$package' has no timeout flag."
        }

        $processElapsed = 0.0
        try { $processElapsed = [double]$result.process_elapsed_seconds } catch {
            throw "Checkpoint integrity validation failed: invalid process elapsed time for '$package'."
        }
        if ([double]::IsNaN($processElapsed) -or [double]::IsInfinity($processElapsed) -or $processElapsed -lt 0) {
            throw "Checkpoint integrity validation failed: invalid process elapsed time for '$package'."
        }

        foreach ($name in @('test_pass', 'test_fail', 'test_skip', 'json_parse_errors')) {
            $count = 0
            if (-not [int]::TryParse([string]$result.$name, [ref]$count) -or $count -lt 0) {
                throw "Checkpoint integrity validation failed: invalid '$name' count for '$package'."
            }
        }
        $resultParseErrors += [int]$result.json_parse_errors
        $resultAttempts[$package] = $attempt
    }

    if ($null -eq $Checkpoint.package_attempts) {
        throw 'Checkpoint integrity validation failed: package_attempts is null.'
    }
    $attemptCounts = @{}
    foreach ($property in $Checkpoint.package_attempts.PSObject.Properties) {
        $package = [string]$property.Name
        if (-not $packageSet.Contains($package)) {
            throw "Checkpoint integrity validation failed: attempt map references unknown package '$package'."
        }
        $count = 0
        if (-not [int]::TryParse([string]$property.Value, [ref]$count) -or $count -lt 1) {
            throw "Checkpoint integrity validation failed: invalid attempt count for '$package'."
        }
        $attemptCounts[$package] = $count
    }
    foreach ($package in $resultAttempts.Keys) {
        if (-not $attemptCounts.ContainsKey($package) -or $attemptCounts[$package] -lt $resultAttempts[$package]) {
            throw "Checkpoint integrity validation failed: attempt map is behind package result '$package'."
        }
    }

    $checkpointParseErrors = 0
    if (-not [int]::TryParse([string]$Checkpoint.json_parse_errors, [ref]$checkpointParseErrors) -or $checkpointParseErrors -lt 0 -or $checkpointParseErrors -ne $resultParseErrors) {
        throw 'Checkpoint integrity validation failed: aggregate JSON parse-error count is inconsistent.'
    }
    $testSeconds = 0.0
    try { $testSeconds = [double]$Checkpoint.test_command_seconds } catch {
        throw 'Checkpoint integrity validation failed: test_command_seconds is invalid.'
    }
    if ([double]::IsNaN($testSeconds) -or [double]::IsInfinity($testSeconds) -or $testSeconds -lt 0) {
        throw 'Checkpoint integrity validation failed: test_command_seconds is invalid.'
    }

    if ($null -ne $Checkpoint.current_package) {
        $currentPackage = [string]$Checkpoint.current_package.package
        $currentAttempt = 0
        if ([string]::IsNullOrWhiteSpace($currentPackage) -or -not $packageSet.Contains($currentPackage) -or
            -not [int]::TryParse([string]$Checkpoint.current_package.attempt, [ref]$currentAttempt) -or $currentAttempt -lt 1) {
            throw 'Checkpoint integrity validation failed: current_package is malformed.'
        }
        if (-not $attemptCounts.ContainsKey($currentPackage) -or $attemptCounts[$currentPackage] -lt $currentAttempt) {
            throw 'Checkpoint integrity validation failed: current_package attempt is not recorded.'
        }
        foreach ($name in @('stdout_log', 'stderr_log', 'started_at')) {
            if ([string]::IsNullOrWhiteSpace([string]$Checkpoint.current_package.$name)) {
                throw "Checkpoint integrity validation failed: current_package field '$name' is empty."
            }
        }
    }

    $currentStage = [string]$Checkpoint.current_stage
    if ($currentStage -notin @('', 'vet')) {
        throw "Checkpoint integrity validation failed: unsupported current_stage '$currentStage'."
    }
    if ($currentStage -eq 'vet' -and $null -eq $Checkpoint.current_vet) {
        throw 'Checkpoint integrity validation failed: current_vet is missing for an interrupted vet stage.'
    }
    if ($currentStage -ne 'vet' -and $null -ne $Checkpoint.current_vet) {
        throw 'Checkpoint integrity validation failed: current_vet exists without current_stage vet.'
    }
    if ($null -ne $Checkpoint.current_vet) {
        foreach ($name in @('stdout_log', 'stderr_log', 'started_at')) {
            if ([string]::IsNullOrWhiteSpace([string]$Checkpoint.current_vet.$name)) {
                throw "Checkpoint integrity validation failed: current_vet field '$name' is empty."
            }
        }
    }

    if ($null -ne $Checkpoint.vet) {
        foreach ($name in @('exit_code', 'timed_out', 'passed', 'elapsed_seconds', 'stdout_log', 'stderr_log')) {
            if ($null -eq $Checkpoint.vet.PSObject.Properties[$name]) {
                throw "Checkpoint integrity validation failed: vet result is missing '$name'."
            }
        }
        $vetExitCode = 0
        if (-not [int]::TryParse([string]$Checkpoint.vet.exit_code, [ref]$vetExitCode)) {
            throw 'Checkpoint integrity validation failed: vet exit code is invalid.'
        }
        if ([bool]$Checkpoint.vet.passed -and ($vetExitCode -ne 0 -or [bool]$Checkpoint.vet.timed_out)) {
            throw 'Checkpoint integrity validation failed: successful vet result has an inconsistent process result.'
        }
    }
}
function Get-PackageTestResult {
    param([string]$Package, [string]$StdOutPath, [object]$ProcessResult, [int]$Attempt)
    $packageAction = ''
    $packageElapsed = $null
    $testPasses = 0
    $testFailures = 0
    $testSkips = 0
    $parseErrors = 0
    foreach ($line in (Read-NonEmptyLines -Path $StdOutPath)) {
        try { $event = $line | ConvertFrom-Json -ErrorAction Stop }
        catch { $parseErrors++; continue }
        $testProperty = $event.PSObject.Properties['Test']
        $testName = if ($null -ne $testProperty) { [string]$testProperty.Value } else { '' }
        $action = [string]$event.Action
        if ($testName) {
            if ($action -eq 'pass') { $testPasses++ }
            elseif ($action -eq 'fail') { $testFailures++ }
            elseif ($action -eq 'skip') { $testSkips++ }
        } elseif ($action -in @('pass', 'fail', 'skip') -and [string]$event.Package -eq $Package) {
            $packageAction = $action
            if ($null -ne $event.PSObject.Properties['Elapsed']) { $packageElapsed = $event.Elapsed }
        }
    }
    if ($ProcessResult.timed_out) { $packageAction = 'timeout' }
    elseif ([int]$ProcessResult.exit_code -ne 0) { $packageAction = 'fail' }
    elseif (-not $packageAction) { $packageAction = 'fail' }
    return [pscustomobject]@{
        package = $Package
        action = $packageAction
        elapsed_seconds = $packageElapsed
        process_elapsed_seconds = $ProcessResult.elapsed_seconds
        process_exit_code = $ProcessResult.exit_code
        process_timed_out = [bool]$ProcessResult.timed_out
        attempt = $Attempt
        test_pass = $testPasses
        test_fail = $testFailures
        test_skip = $testSkips
        json_parse_errors = $parseErrors
        stdout_log = $StdOutPath
    }
}

$root = ''
$goPath = ''
$resolvedCheckpointPath = ''
$checkpoint = $null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
$tempRoot = [IO.Path]::GetTempPath()
$versionStdOut = Join-Path $tempRoot "rr-firstparty-$stamp-version.stdout.log"
$versionStdErr = Join-Path $tempRoot "rr-firstparty-$stamp-version.stderr.log"
$listStdOut = Join-Path $tempRoot "rr-firstparty-$stamp-list.stdout.log"
$listStdErr = Join-Path $tempRoot "rr-firstparty-$stamp-list.stderr.log"

try {
    if ([string]::IsNullOrWhiteSpace($ProjectRoot)) { $ProjectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot) }
    $root = (Resolve-Path -LiteralPath $ProjectRoot).Path
    if (-not (Test-Path -LiteralPath (Join-Path $root 'go.mod') -PathType Leaf)) { throw "Project root does not contain go.mod: $root" }

    if ($ResumeFrom) {
        if ($CheckpointPath) { throw 'Use either -ResumeFrom or -CheckpointPath, not both.' }
        $resolvedCheckpointPath = (Resolve-Path -LiteralPath $ResumeFrom).Path
        $checkpoint = Get-Content -LiteralPath $resolvedCheckpointPath -Raw | ConvertFrom-Json -ErrorAction Stop
        if ([string]$checkpoint.schema_version -ne 'reverseresearch.first-party-regression-checkpoint.v1') { throw 'Unsupported checkpoint schema.' }
        foreach ($field in @('overall_exit_code', 'completed_at')) {
            if ($null -eq $checkpoint.PSObject.Properties[$field]) {
                $checkpoint | Add-Member -NotePropertyName $field -NotePropertyValue $null
            }
        }
        if ([string]::IsNullOrWhiteSpace($GoExe)) { $GoExe = [string]$checkpoint.go_executable }
        if ($PackageTimeoutSeconds -eq 0) {
            $storedPackageTimeout = [int]$checkpoint.package_timeout_seconds
            if ($storedPackageTimeout -lt 1 -or $storedPackageTimeout -gt 3600) { throw 'Checkpoint package timeout is invalid.' }
            $PackageTimeoutSeconds = $storedPackageTimeout
        }
        if ($ProcessTimeoutSeconds -eq 0) {
            $storedProcessTimeout = [int]$checkpoint.process_timeout_seconds
            if ($storedProcessTimeout -lt 1 -or $storedProcessTimeout -gt 14400) { throw 'Checkpoint process timeout is invalid.' }
            $ProcessTimeoutSeconds = $storedProcessTimeout
        }
    } else {
        if ($PackageTimeoutSeconds -eq 0) { $PackageTimeoutSeconds = 180 }
        if ($ProcessTimeoutSeconds -eq 0) { $ProcessTimeoutSeconds = 600 }
    }

    $goPath = Resolve-GoExecutable -Requested $GoExe
    $versionTimer = [Diagnostics.Stopwatch]::StartNew()
    $versionProcess = Invoke-LoggedProcess -FilePath $goPath -Arguments @('version') -WorkingDirectory $root -StdOutPath $versionStdOut -StdErrPath $versionStdErr -TimeoutSeconds $ProcessTimeoutSeconds
    $versionTimer.Stop()
    if ($versionProcess.timed_out -or $versionProcess.exit_code -ne 0) { throw "go version failed or timed out (exit=$($versionProcess.exit_code))." }
    $goVersion = (Read-NonEmptyLines -Path $versionStdOut) -join ' '

    $packageRoots = @('./cmd/...', './internal/...', './tools/...')
    $listTimer = [Diagnostics.Stopwatch]::StartNew()
    $listArguments = @('list', '-f={{.ImportPath}}') + $packageRoots
    $listProcess = Invoke-LoggedProcess -FilePath $goPath -Arguments $listArguments -WorkingDirectory $root -StdOutPath $listStdOut -StdErrPath $listStdErr -TimeoutSeconds $ProcessTimeoutSeconds
    $listTimer.Stop()
    if ($listProcess.timed_out -or $listProcess.exit_code -ne 0) {
        $listError = (Read-NonEmptyLines -Path $listStdErr) -join [Environment]::NewLine
        throw "go list failed or timed out (exit=$($listProcess.exit_code)). $listError"
    }
    $packages = @(Read-NonEmptyLines -Path $listStdOut | Select-Object -Unique)
    if ($packages.Count -eq 0) { throw 'go list returned no first-party packages.' }
    $sourceFingerprint = Get-SourceFingerprint -Root $root

    if ($ResumeFrom) {
        if ([string]$checkpoint.schema_version -ne 'reverseresearch.first-party-regression-checkpoint.v1') { throw 'Unsupported checkpoint schema.' }
        if ([string]$checkpoint.repository_root -ne $root) { throw 'Checkpoint repository root does not match this worktree.' }
        if ([string]$checkpoint.go_executable -ne $goPath -or [string]$checkpoint.go_version -ne $goVersion) { throw 'Go executable or version changed since checkpoint creation.' }
        if ([string]$checkpoint.source_fingerprint -ne $sourceFingerprint) { throw 'First-party source fingerprint changed; refusing stale resume.' }
        if (@($checkpoint.packages).Count -ne $packages.Count -or (@($checkpoint.packages) -join [Environment]::NewLine) -ne ($packages -join [Environment]::NewLine)) {
            throw 'First-party package list changed; refusing stale resume.'
        }
        Assert-CheckpointIntegrity -Checkpoint $checkpoint -Packages $packages -PackageRoots $packageRoots
        if (-not $ReportPath) { $ReportPath = [string]$checkpoint.report_path }
        $resolvedReportPath = if ([IO.Path]::IsPathRooted($ReportPath)) { [IO.Path]::GetFullPath($ReportPath) } else { [IO.Path]::GetFullPath((Join-Path $root $ReportPath)) }
        $checkpoint.package_timeout_seconds = $PackageTimeoutSeconds
        $checkpoint.process_timeout_seconds = $ProcessTimeoutSeconds
    } else {
        if (-not $ReportPath) { $resolvedReportPath = Join-Path $tempRoot "rr-firstparty-$stamp-report.json" }
        elseif ([IO.Path]::IsPathRooted($ReportPath)) { $resolvedReportPath = [IO.Path]::GetFullPath($ReportPath) }
        else { $resolvedReportPath = [IO.Path]::GetFullPath((Join-Path $root $ReportPath)) }

        if (-not $CheckpointPath) { $resolvedCheckpointPath = $resolvedReportPath + '.checkpoint.json' }
        elseif ([IO.Path]::IsPathRooted($CheckpointPath)) { $resolvedCheckpointPath = [IO.Path]::GetFullPath($CheckpointPath) }
        else { $resolvedCheckpointPath = [IO.Path]::GetFullPath((Join-Path $root $CheckpointPath)) }
        if (Test-Path -LiteralPath $resolvedCheckpointPath -PathType Leaf) { throw 'Checkpoint already exists; use -ResumeFrom to continue it or choose a new path.' }

        $testStdOut = Join-Path $tempRoot "rr-firstparty-$stamp-test.stdout.log"
        $testStdErr = Join-Path $tempRoot "rr-firstparty-$stamp-test.stderr.log"
        $vetStdOut = Join-Path $tempRoot "rr-firstparty-$stamp-vet.stdout.log"
        $vetStdErr = Join-Path $tempRoot "rr-firstparty-$stamp-vet.stderr.log"
        $checkpoint = [ordered]@{
            schema_version = 'reverseresearch.first-party-regression-checkpoint.v1'
            repository_root = $root
            go_executable = $goPath
            go_version = $goVersion
            source_fingerprint = $sourceFingerprint
            package_roots = $packageRoots
            packages = $packages
            package_timeout_seconds = $PackageTimeoutSeconds
            process_timeout_seconds = $ProcessTimeoutSeconds
            report_path = $resolvedReportPath
            test_stdout_log = $testStdOut
            test_stderr_log = $testStdErr
            vet_stdout_log = $vetStdOut
            vet_stderr_log = $vetStdErr
            test_stdout_logs = @()
            test_stderr_logs = @()
            vet_stdout_logs = @()
            vet_stderr_logs = @()
            package_results = @()
            package_attempts = @{}
            test_command_seconds = 0.0
            json_parse_errors = 0
            vet = $null
            current_package = $null
            current_stage = $null
            current_vet = $null
            started_at = (Get-Date).ToString('o')
            updated_at = (Get-Date).ToString('o')
            overall_exit_code = $null
            completed_at = $null
        }
    }

    $reportDirectory = Split-Path -Parent $resolvedReportPath
    if (-not (Test-Path -LiteralPath $reportDirectory -PathType Container)) { New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null }
    Write-JsonAtomic -Path $resolvedCheckpointPath -Value $checkpoint

    $testStdOut = [string]$checkpoint.test_stdout_log
    $testStdErr = [string]$checkpoint.test_stderr_log
    $vetStdOut = [string]$checkpoint.vet_stdout_log
    $vetStdErr = [string]$checkpoint.vet_stderr_log
    foreach ($logPath in @($testStdOut, $testStdErr, $vetStdOut, $vetStdErr)) {
        $directory = Split-Path -Parent $logPath
        if (-not (Test-Path -LiteralPath $directory -PathType Container)) { New-Item -ItemType Directory -Path $directory -Force | Out-Null }
        if (-not (Test-Path -LiteralPath $logPath -PathType Leaf)) { [IO.File]::WriteAllText($logPath, '', [Text.UTF8Encoding]::new($false)) }
    }

    $resultsByPackage = @{}
    foreach ($result in @($checkpoint.package_results)) {
        if ($result.package) { $resultsByPackage[[string]$result.package] = $result }
    }
    $attemptCounts = @{}
    if ($checkpoint.package_attempts -is [System.Collections.IDictionary]) {
        foreach ($key in $checkpoint.package_attempts.Keys) { $attemptCounts[[string]$key] = [int]$checkpoint.package_attempts[$key] }
    } else {
        foreach ($property in $checkpoint.package_attempts.PSObject.Properties) { $attemptCounts[$property.Name] = [int]$property.Value }
    }

    if ([string]$checkpoint.current_stage -eq 'vet' -and $null -ne $checkpoint.current_vet) {
        Add-LogFile -Source ([string]$checkpoint.current_vet.stdout_log) -Destination $vetStdOut
        Add-LogFile -Source ([string]$checkpoint.current_vet.stderr_log) -Destination $vetStdErr
        $checkpoint.vet_stdout_logs = @($checkpoint.vet_stdout_logs) + @([string]$checkpoint.current_vet.stdout_log)
        $checkpoint.vet_stderr_logs = @($checkpoint.vet_stderr_logs) + @([string]$checkpoint.current_vet.stderr_log)
        $checkpoint.current_stage = $null
        $checkpoint.current_vet = $null
        Write-JsonAtomic -Path $resolvedCheckpointPath -Value $checkpoint
    }
    if ($null -ne $checkpoint.current_package) {
        $interrupted = $checkpoint.current_package
        Add-LogFile -Source ([string]$interrupted.stdout_log) -Destination $testStdOut
        Add-LogFile -Source ([string]$interrupted.stderr_log) -Destination $testStdErr
        $checkpoint.test_stdout_logs = @($checkpoint.test_stdout_logs) + @([string]$interrupted.stdout_log)
        $checkpoint.test_stderr_logs = @($checkpoint.test_stderr_logs) + @([string]$interrupted.stderr_log)
        $attemptCounts[[string]$interrupted.package] = [Math]::Max([int]$interrupted.attempt, [int]$attemptCounts[[string]$interrupted.package])
        $checkpoint.package_attempts = $attemptCounts
        $checkpoint.current_package = $null
        Write-JsonAtomic -Path $resolvedCheckpointPath -Value $checkpoint
    }

    Write-Host "Repository: $root"
    Write-Host "Go: $goVersion"
    Write-Host "First-party packages: $($packages.Count) (cmd/internal/tools)"
    Write-Host "Process timeout: $($ProcessTimeoutSeconds)s; Go test timeout: $($PackageTimeoutSeconds)s"
    Write-Host "Checkpoint: $resolvedCheckpointPath"
    Write-Host ('Resume with: -ResumeFrom "' + $resolvedCheckpointPath + '"')

    $testTimer = [Diagnostics.Stopwatch]::StartNew()
    for ($index = 0; $index -lt $packages.Count; $index++) {
        $package = [string]$packages[$index]
        if ($resultsByPackage.ContainsKey($package) -and [string]$resultsByPackage[$package].action -in @('pass', 'skip')) { continue }

        $attempt = 1
        if ($attemptCounts.ContainsKey($package)) { $attempt = [int]$attemptCounts[$package] + 1 }
        $attemptCounts[$package] = $attempt
        $packageStdOut = Join-Path $tempRoot ("rr-firstparty-$stamp-package-{0:D3}-attempt-{1}.stdout.log" -f ($index + 1), $attempt)
        $packageStdErr = Join-Path $tempRoot ("rr-firstparty-$stamp-package-{0:D3}-attempt-{1}.stderr.log" -f ($index + 1), $attempt)
        $checkpoint.package_attempts = $attemptCounts
        $checkpoint.current_package = [ordered]@{
            package = $package
            attempt = $attempt
            stdout_log = $packageStdOut
            stderr_log = $packageStdErr
            started_at = (Get-Date).ToString('o')
        }
        $checkpoint.updated_at = (Get-Date).ToString('o')
        Write-JsonAtomic -Path $resolvedCheckpointPath -Value $checkpoint

        $ordinal = $index + 1
        Write-Host ("[{0}/{1}] START {2} (attempt {3})" -f $ordinal, $packages.Count, $package, $attempt)
        $onStdOutLine = {
            param([string]$line)
            try {
                $event = $line | ConvertFrom-Json -ErrorAction Stop
                if ([string]$event.Action -eq 'run' -and -not [string]::IsNullOrWhiteSpace([string]$event.Test)) {
                    Write-Progress -Id 1 -Activity ("go test [{0}/{1}] {2}" -f $ordinal, $packages.Count, $package) -Status ([string]$event.Test)
                }
            } catch { }
        }.GetNewClosure()

        $testArguments = @('test', '-p', '1', '-count=1', '-json', ('-timeout=' + $PackageTimeoutSeconds + 's'), $package)
        $processResult = Invoke-LoggedProcess -FilePath $goPath -Arguments $testArguments -WorkingDirectory $root -StdOutPath $packageStdOut -StdErrPath $packageStdErr -TimeoutSeconds $ProcessTimeoutSeconds -OnStdOutLine $onStdOutLine
        Write-Progress -Id 1 -Activity ("go test [{0}/{1}] {2}" -f $ordinal, $packages.Count, $package) -Completed

        Add-LogFile -Source $packageStdOut -Destination $testStdOut
        Add-LogFile -Source $packageStdErr -Destination $testStdErr
        $previousParseErrors = 0
        if ($resultsByPackage.ContainsKey($package)) { $previousParseErrors = [int]$resultsByPackage[$package].json_parse_errors }
        $packageResult = Get-PackageTestResult -Package $package -StdOutPath $packageStdOut -ProcessResult $processResult -Attempt $attempt
        $packageResult | Add-Member -NotePropertyName stderr_log -NotePropertyValue $packageStdErr
        $resultsByPackage[$package] = $packageResult
        $checkpoint.package_results = @(
            foreach ($knownPackage in $packages) {
                if ($resultsByPackage.ContainsKey([string]$knownPackage)) { $resultsByPackage[[string]$knownPackage] }
            }
        )
        $checkpoint.test_stdout_logs = @($checkpoint.test_stdout_logs) + @($packageStdOut)
        $checkpoint.test_stderr_logs = @($checkpoint.test_stderr_logs) + @($packageStdErr)
        $checkpoint.test_command_seconds = [double]$checkpoint.test_command_seconds + [double]$processResult.elapsed_seconds
        $checkpoint.json_parse_errors = [Math]::Max(0, [int]$checkpoint.json_parse_errors - $previousParseErrors) + [int]$packageResult.json_parse_errors
        $checkpoint.current_package = $null
        $checkpoint.updated_at = (Get-Date).ToString('o')
        Write-JsonAtomic -Path $resolvedCheckpointPath -Value $checkpoint

        $elapsedText = if ($null -ne $packageResult.elapsed_seconds) { '{0:N3}s' -f [double]$packageResult.elapsed_seconds } else { 'n/a' }
        if ($packageResult.action -eq 'pass') {
            Write-Host ("[{0}/{1}] PASS {2} (test={3}; process={4:N3}s)" -f $ordinal, $packages.Count, $package, $elapsedText, $packageResult.process_elapsed_seconds)
        } elseif ($packageResult.action -eq 'skip') {
            Write-Host ("[{0}/{1}] SKIP {2}" -f $ordinal, $packages.Count, $package)
        } elseif ($packageResult.action -eq 'timeout') {
            Write-Host ("[{0}/{1}] TIMEOUT {2} after {3:N3}s; resume will retry" -f $ordinal, $packages.Count, $package, $packageResult.process_elapsed_seconds) -ForegroundColor Yellow
        } else {
            Write-Host ("[{0}/{1}] FAIL {2} (exit={3}; process={4:N3}s); resume will retry" -f $ordinal, $packages.Count, $package, $packageResult.process_exit_code, $packageResult.process_elapsed_seconds) -ForegroundColor Red
        }
    }
    $testTimer.Stop()

    $packageResults = @(
        foreach ($package in $packages) {
            if ($resultsByPackage.ContainsKey([string]$package)) { $resultsByPackage[[string]$package] }
        }
    )
    $missingPackages = @($packages | Where-Object { -not $resultsByPackage.ContainsKey([string]$_) })
    $packagePasses = @($packageResults | Where-Object { $_.action -eq 'pass' }).Count
    $packageSkips = @($packageResults | Where-Object { $_.action -eq 'skip' }).Count
    $packageFailures = @($packageResults | Where-Object { $_.action -eq 'fail' }).Count
    $packageTimeouts = @($packageResults | Where-Object { $_.action -eq 'timeout' }).Count
    $testPasses = [int](Get-NumericSum -Items $packageResults -Property test_pass)
    $testFailures = [int](Get-NumericSum -Items $packageResults -Property test_fail)
    $testSkips = [int](Get-NumericSum -Items $packageResults -Property test_skip)
    $parseErrors = [int]$checkpoint.json_parse_errors

    $packageElapsedResults = @($packageResults | Where-Object {
        $null -ne $_.elapsed_seconds -and [double]$_.elapsed_seconds -ge 0
    } | Sort-Object -Property @{ Expression = { [double]$_.elapsed_seconds }; Descending = $true })
    $slowestPackages = @($packageElapsedResults | Select-Object -First 10)
    $packageElapsedValues = @($packageElapsedResults | ForEach-Object { [double]$_.elapsed_seconds } | Sort-Object)
    $packageElapsedTotal = 0.0
    $packageElapsedMedian = $null
    $packageElapsedMax = $null
    if ($packageElapsedValues.Count -gt 0) {
        $packageElapsedTotal = [double](($packageElapsedValues | Measure-Object -Sum).Sum)
        $packageElapsedMax = [double]$packageElapsedValues[-1]
        $middle = [int][Math]::Floor($packageElapsedValues.Count / 2)
        if (($packageElapsedValues.Count % 2) -eq 1) { $packageElapsedMedian = [double]$packageElapsedValues[$middle] }
        else { $packageElapsedMedian = ([double]$packageElapsedValues[$middle - 1] + [double]$packageElapsedValues[$middle]) / 2 }
    }

    $packageGroupSummary = @(
        foreach ($groupName in @('cmd', 'internal', 'tools')) {
            $prefix = 'reverseresearch/' + $groupName + '/'
            $groupPackages = @($packages | Where-Object { $_.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
            $groupResults = @($packageResults | Where-Object { $_.package.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
            $groupTimedResults = @($groupResults | Where-Object { $null -ne $_.elapsed_seconds })
            $groupElapsed = Get-NumericSum -Items $groupTimedResults -Property elapsed_seconds
            $groupSlowest = $groupResults | Where-Object { $null -ne $_.elapsed_seconds } | Sort-Object -Property @{ Expression = { [double]$_.elapsed_seconds }; Descending = $true } | Select-Object -First 1
            [pscustomobject]@{
                group = $groupName
                package_count = $groupPackages.Count
                result_count = $groupResults.Count
                pass = @($groupResults | Where-Object { $_.action -eq 'pass' }).Count
                skip = @($groupResults | Where-Object { $_.action -eq 'skip' }).Count
                fail = @($groupResults | Where-Object { $_.action -eq 'fail' }).Count
                timeout = @($groupResults | Where-Object { $_.action -eq 'timeout' }).Count
                test_elapsed_sum_seconds = [math]::Round($groupElapsed, 3)
                slowest_package = if ($null -ne $groupSlowest) { $groupSlowest.package } else { $null }
                slowest_elapsed_seconds = if ($null -ne $groupSlowest) { $groupSlowest.elapsed_seconds } else { $null }
            }
        }
    )

    if ($null -eq $checkpoint.vet -or -not [bool]$checkpoint.vet.passed) {
        $vetStdOutAttempt = Join-Path $tempRoot "rr-firstparty-$stamp-vet-attempt.stdout.log"
        $vetStdErrAttempt = Join-Path $tempRoot "rr-firstparty-$stamp-vet-attempt.stderr.log"
        $checkpoint.current_stage = 'vet'
        $checkpoint.current_vet = [ordered]@{ stdout_log = $vetStdOutAttempt; stderr_log = $vetStdErrAttempt; started_at = (Get-Date).ToString('o') }
        Write-JsonAtomic -Path $resolvedCheckpointPath -Value $checkpoint
        Write-Host 'Running go vet serially (-p 1)...'
        $vetArguments = @('vet', '-p', '1') + $packageRoots
        $vetProcess = Invoke-LoggedProcess -FilePath $goPath -Arguments $vetArguments -WorkingDirectory $root -StdOutPath $vetStdOutAttempt -StdErrPath $vetStdErrAttempt -TimeoutSeconds $ProcessTimeoutSeconds
        Add-LogFile -Source $vetStdOutAttempt -Destination $vetStdOut
        Add-LogFile -Source $vetStdErrAttempt -Destination $vetStdErr
        $checkpoint.vet_stdout_logs = @($checkpoint.vet_stdout_logs) + @($vetStdOutAttempt)
        $checkpoint.vet_stderr_logs = @($checkpoint.vet_stderr_logs) + @($vetStdErrAttempt)
        $checkpoint.vet = [ordered]@{
            exit_code = $vetProcess.exit_code
            timed_out = $vetProcess.timed_out
            passed = (-not $vetProcess.timed_out -and $vetProcess.exit_code -eq 0)
            elapsed_seconds = $vetProcess.elapsed_seconds
            stdout_log = $vetStdOutAttempt
            stderr_log = $vetStdErrAttempt
        }
        $checkpoint.current_stage = $null
        $checkpoint.current_vet = $null
        $checkpoint.updated_at = (Get-Date).ToString('o')
        Write-JsonAtomic -Path $resolvedCheckpointPath -Value $checkpoint
    } else {
        Write-Host 'go vet already passed in checkpoint; skipping.'
    }

    $testExitCode = if ($packageFailures -gt 0 -or $packageTimeouts -gt 0 -or $missingPackages.Count -gt 0 -or $parseErrors -gt 0) { 1 } else { 0 }
    $overallExitCode = if ($testExitCode -ne 0 -or -not [bool]$checkpoint.vet.passed) { 1 } else { 0 }
    $report = [ordered]@{
        schema_version = 'reverseresearch.first-party-regression.v1'
        generated_at = (Get-Date).ToString('o')
        repository_root = $root
        go_executable = $goPath
        go_version = $goVersion
        source_fingerprint = $sourceFingerprint
        package_roots = $packageRoots
        package_count = $packages.Count
        packages = $packages
        checkpoint_path = $resolvedCheckpointPath
        resume_command = ('-ResumeFrom "' + $resolvedCheckpointPath + '"')
        timings = [ordered]@{
            go_version_seconds = [math]::Round($versionTimer.Elapsed.TotalSeconds, 3)
            package_discovery_seconds = [math]::Round($listTimer.Elapsed.TotalSeconds, 3)
            test_command_seconds = [math]::Round([double]$checkpoint.test_command_seconds, 3)
            vet_command_seconds = [math]::Round([double]$checkpoint.vet.elapsed_seconds, 3)
        }
        package_groups = $packageGroupSummary
        tests = [ordered]@{
            exit_code = $testExitCode
            package_pass = $packagePasses
            package_skip = $packageSkips
            package_fail = $packageFailures
            package_timeout = $packageTimeouts
            package_results = $packageResults
            package_results_slowest_first = $packageElapsedResults
            slowest_packages = $slowestPackages
            package_timing_summary = [ordered]@{
                measured_package_count = $packageElapsedResults.Count
                test_elapsed_sum_seconds = [math]::Round($packageElapsedTotal, 3)
                test_elapsed_median_seconds = if ($null -ne $packageElapsedMedian) { [math]::Round($packageElapsedMedian, 3) } else { $null }
                test_elapsed_max_seconds = if ($null -ne $packageElapsedMax) { [math]::Round($packageElapsedMax, 3) } else { $null }
            }
            package_missing_results = $missingPackages
            test_pass = $testPasses
            test_fail = $testFailures
            test_skip = $testSkips
            json_parse_errors = $parseErrors
            stdout_log = $testStdOut
            stderr_log = $testStdErr
            stdout_logs = @($checkpoint.test_stdout_logs)
            stderr_logs = @($checkpoint.test_stderr_logs)
        }
        vet = $checkpoint.vet
        overall_exit_code = $overallExitCode
    }

    Write-JsonAtomic -Path $resolvedReportPath -Value $report
    $checkpoint.overall_exit_code = $overallExitCode
    $checkpoint.completed_at = (Get-Date).ToString('o')
    $checkpoint.updated_at = (Get-Date).ToString('o')
    Write-JsonAtomic -Path $resolvedCheckpointPath -Value $checkpoint

    Write-Host ''
    Write-Host '=== First-party regression summary ==='
    Write-Host ("Packages: {0}; PASS: {1}; no-test SKIP: {2}; FAIL: {3}; TIMEOUT: {4}; missing: {5}" -f $packages.Count, $packagePasses, $packageSkips, $packageFailures, $packageTimeouts, $missingPackages.Count)
    Write-Host ("Tests: PASS {0}; SKIP {1}; FAIL {2}" -f $testPasses, $testSkips, $testFailures)
    Write-Host 'Slowest packages (test-binary elapsed; compile time excluded):'
    foreach ($slow in $slowestPackages) { Write-Host ('  {0,8:N3}s  {1} [{2}]' -f [double]$slow.elapsed_seconds, $slow.package, $slow.action) }
    Write-Host 'Package groups:'
    foreach ($group in $packageGroupSummary) {
        Write-Host ('  {0}: {1}/{2}; pass={3}; skip={4}; fail={5}; timeout={6}; test_elapsed={7:N3}s' -f $group.group, $group.result_count, $group.package_count, $group.pass, $group.skip, $group.fail, $group.timeout, $group.test_elapsed_sum_seconds)
    }
    Write-Host ("Timings: list={0:N3}s; tests={1:N3}s; vet={2:N3}s" -f $listTimer.Elapsed.TotalSeconds, [double]$checkpoint.test_command_seconds, [double]$checkpoint.vet.elapsed_seconds)
    Write-Host ("go test exit code: {0}" -f $testExitCode)
    Write-Host ("go vet exit code: {0}" -f $checkpoint.vet.exit_code)
    Write-Host ("Report: {0}" -f $resolvedReportPath)
    Write-Host ("Checkpoint: {0}" -f $resolvedCheckpointPath)
    Write-Host ('Resume command: .\tools\ops\test-firstparty.ps1 -ResumeFrom "' + $resolvedCheckpointPath + '"')
    Write-Host ("Test logs: {0} ; {1}" -f $testStdOut, $testStdErr)

    if ($packageFailures -gt 0 -or $packageTimeouts -gt 0 -or $missingPackages.Count -gt 0) {
        Write-Host 'Failed, timed out, or missing packages:'
        foreach ($result in ($packageResults | Where-Object { $_.action -notin @('pass', 'skip') })) {
            Write-Host ("  {0}: {1} (exit={2}, timeout={3})" -f $result.package, $result.action, $result.process_exit_code, $result.process_timed_out)
        }
        foreach ($package in $missingPackages) { Write-Host "  $package : missing result" }
    }
    if ($overallExitCode -ne 0) {
        Write-Host 'Failure diagnostics (last 60 lines):'
        Get-Content -LiteralPath $testStdOut -Tail 60 -ErrorAction SilentlyContinue
        Get-Content -LiteralPath $testStdErr -Tail 60 -ErrorAction SilentlyContinue
        Get-Content -LiteralPath ([string]$checkpoint.vet.stdout_log) -Tail 60 -ErrorAction SilentlyContinue
        Get-Content -LiteralPath ([string]$checkpoint.vet.stderr_log) -Tail 60 -ErrorAction SilentlyContinue
    }
    exit $overallExitCode
} catch {
    Write-Host ("ERROR: " + $_.Exception.Message) -ForegroundColor Red
    if (-not [string]::IsNullOrWhiteSpace($resolvedCheckpointPath) -and (Test-Path -LiteralPath $resolvedCheckpointPath -PathType Leaf)) {
        Write-Host ("Checkpoint retained for inspection/resume: " + $resolvedCheckpointPath)
    }
    exit 1
}

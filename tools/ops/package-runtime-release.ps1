[CmdletBinding()]
param(
    [string]$ProjectRoot = '',
    [string]$Version = 'v0.2.0',
    [string]$OutputDirectory = '',
    [switch]$Preview
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($Version -notmatch '^v\d+\.\d+\.\d+$') { throw "Invalid release version: $Version" }
if ([string]::IsNullOrWhiteSpace($ProjectRoot)) { $ProjectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot) }
$root = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $ProjectRoot).Path)
if (-not (Test-Path -LiteralPath (Join-Path $root 'go.mod') -PathType Leaf)) { throw "Not a project root: $root" }
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = Join-Path $root ('dist/release/' + $Version) }
elseif (-not [IO.Path]::IsPathRooted($OutputDirectory)) { $OutputDirectory = Join-Path $root $OutputDirectory }
$outputRoot = [IO.Path]::GetFullPath($OutputDirectory)

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Get-Rel {
    param([string]$Path, [string]$Base)
    return $Path.Substring($Base.Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
}
function Is-Excluded {
    param([string]$Path)
    return ($Path -match '(^|/)__pycache__(/|$)' -or $Path -match '\.pyc$' -or
        $Path -match '^runtime/android/frida/17\.28\.0/' -or $Path -match '^runtime/network-lab/debian/')
}
function Add-Spec {
    param($List, $Seen, [string]$Source, [string]$Entry)
    if (Is-Excluded $Entry) { return }
    if (-not $Seen.Add($Entry)) { return }
    $f = Get-Item -LiteralPath $Source -Force
    if (($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse point is not allowed: $Entry" }
    $content = $null
    $length = [int64]$f.Length
    if ($Entry -eq 'runtime/android/TOOLS-MANIFEST.json') {
        $obj = [IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8) | ConvertFrom-Json
        if ($null -ne $obj.PSObject.Properties['root']) { $obj.PSObject.Properties.Remove('root') }
        $content = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $obj -Depth 32) + [Environment]::NewLine)
        $length = $content.Length
    }
    $List.Add([pscustomobject]@{ source = $f.FullName; path = $Entry; bytes = $length; content = $content })
}

$runtime = Join-Path $root 'runtime'
$allRuntime = @(Get-ChildItem -LiteralPath $runtime -Recurse -File -Force)
$cache = @($allRuntime | Where-Object { $_.Extension -eq '.pyc' -or $_.FullName -match '[\\/]+__pycache__[\\/]' })
$oldFrida = @($allRuntime | Where-Object { $_.FullName -match '[\\/]+android[\\/]+frida[\\/]+17\.28\.0[\\/]+' -and $_.FullName -notmatch '[\\/]+__pycache__[\\/]+' })
$wsl = @($allRuntime | Where-Object { $_.FullName -match '[\\/]+network-lab[\\/]+debian[\\/]' })
$vhdx = @($wsl | Where-Object { $_.Name -eq 'ext4.vhdx' })
if ($cache.Count -ne 2055) { throw "Expected 2055 Python cache files; found $($cache.Count)." }
if ($oldFrida.Count -ne 15) { throw "Expected 15 Frida 17.28.0 backup files; found $($oldFrida.Count)." }
if ($vhdx.Count -ne 1) { throw "Expected one local WSL ext4.vhdx; found $($vhdx.Count)." }

$exclusions = [ordered]@{
    python_bytecode_cache = [ordered]@{ files = $cache.Count; bytes = [int64](($cache | Measure-Object Length -Sum).Sum) }
    frida_17_28_0_backup = [ordered]@{ files = $oldFrida.Count; bytes = [int64](($oldFrida | Measure-Object Length -Sum).Sum) }
    local_wsl_debian_directory = [ordered]@{
        files = $wsl.Count
        bytes = [int64](($wsl | Measure-Object Length -Sum).Sum)
        ext4_vhdx_files = $vhdx.Count
        ext4_vhdx_bytes = [int64](($vhdx | Measure-Object Length -Sum).Sum)
    }
}

$roots = [ordered]@{
    Android = @('runtime/android')
    Ghidra = @('runtime/ghidra')
    Native = @('runtime/die', 'runtime/x32dbg', 'runtime/radare2', 'runtime/wabt', 'runtime/linux-supply')
}
$shared = @('runtime/licenses', 'runtime/README.md', 'THIRD_PARTY_NOTICES.md')
foreach ($p in @('runtime/android','runtime/ghidra','runtime/die','runtime/x32dbg','runtime/radare2','runtime/wabt','runtime/linux-supply','runtime/licenses')) {
    if (-not (Test-Path -LiteralPath (Join-Path $root $p) -PathType Container)) { throw "Missing runtime component: $p" }
}
foreach ($p in @('runtime/README.md','runtime/android/TOOLS-MANIFEST.json','THIRD_PARTY_NOTICES.md')) {
    if (-not (Test-Path -LiteralPath (Join-Path $root $p) -PathType Leaf)) { throw "Missing release file: $p" }
}
$androidManifest = Get-Content -LiteralPath (Join-Path $root 'runtime/android/TOOLS-MANIFEST.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$fridaHost = @($androidManifest.tools | Where-Object { [string]$_.name -eq 'frida-server' }) | Select-Object -First 1
if ($null -eq $fridaHost -or [string]$fridaHost.version -ne '16.7.19') { throw 'Active Frida server must be 16.7.19.' }
$licenses = @(Get-ChildItem -LiteralPath (Join-Path $root 'runtime/licenses') -Recurse -File -Force)
if ($licenses.Count -eq 0) { throw 'Runtime license directory is empty.' }

$partSpecs = [ordered]@{}
$previewRows = [Collections.Generic.List[object]]::new()
foreach ($part in $roots.Keys) {
    $list = [Collections.Generic.List[object]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $roots[$part]) {
        foreach ($f in (Get-ChildItem -LiteralPath (Join-Path $root $p) -Recurse -File -Force)) {
            Add-Spec $list $seen $f.FullName (Get-Rel $f.FullName $root)
        }
    }
    foreach ($p in $shared) {
        $src = Join-Path $root $p
        if (Test-Path -LiteralPath $src -PathType Container) {
            foreach ($f in (Get-ChildItem -LiteralPath $src -Recurse -File -Force)) {
                Add-Spec $list $seen $f.FullName (Get-Rel $f.FullName $root)
            }
        } elseif (Test-Path -LiteralPath $src -PathType Leaf) {
            Add-Spec $list $seen $src (Get-Rel $src $root)
        }
    }
    $partSpecs[$part] = @($list | Sort-Object path)
    $previewRows.Add([ordered]@{
        name = $part
        files = $partSpecs[$part].Count
        uncompressed_bytes = [int64](($partSpecs[$part] | Measure-Object bytes -Sum).Sum)
    })
}

$allowed = @('android','ghidra','die','x32dbg','radare2','wabt','linux-supply','licenses','README.md')
$unassigned = @()
foreach ($f in $allRuntime) {
    $rel = Get-Rel $f.FullName $root
    if (Is-Excluded $rel) { continue }
    $top = ($rel -split '/')[1]
    if ($allowed -notcontains $top) { $unassigned += $rel }
}
if ($unassigned.Count -gt 0) { throw ('Unassigned runtime files: ' + ($unassigned -join ', ')) }

if ($Preview) {
    Write-Output ('CACHE_EXCLUDED files={0} bytes={1}' -f $exclusions.python_bytecode_cache.files,$exclusions.python_bytecode_cache.bytes)
    Write-Output ('FRIDA_17_28_0_EXCLUDED files={0} bytes={1}' -f $exclusions.frida_17_28_0_backup.files,$exclusions.frida_17_28_0_backup.bytes)
    Write-Output ('WSL_LOCAL_EXCLUDED files={0} bytes={1} vhdx_bytes={2}' -f $exclusions.local_wsl_debian_directory.files,$exclusions.local_wsl_debian_directory.bytes,$exclusions.local_wsl_debian_directory.ext4_vhdx_bytes)
    $previewRows | ConvertTo-Json -Depth 5
    return
}

if (-not (Test-Path -LiteralPath $outputRoot -PathType Container)) { New-Item -ItemType Directory -Path $outputRoot -Force | Out-Null }
if (Get-ChildItem -LiteralPath $outputRoot -File -Force | Where-Object { $_.Name -like ('ReverseResearch-' + $Version + '-*') }) {
    throw "Output already contains release assets for $Version."
}

$packages = [Collections.Generic.List[object]]::new()
$uniqueRuntime = @{}
foreach ($part in $roots.Keys) {
    $asset = 'ReverseResearch-' + $Version + '-' + $part + '.zip'
    $zipPath = Join-Path $outputRoot $asset
    $partial = $zipPath + '.partial'
    if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Force }

    $stream = [IO.File]::Open($partial,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $zip = [IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Create,$true)
    $records = [Collections.Generic.List[object]]::new()
    try {
        foreach ($spec in $partSpecs[$part]) {
            $entry = $zip.CreateEntry([string]$spec.path,[IO.Compression.CompressionLevel]::Fastest)
            $out = $entry.Open()
            try {
                if ($null -ne $spec.content) {
                    $out.Write($spec.content,0,$spec.content.Length)
                } else {
                    $inputStream = [IO.File]::OpenRead([string]$spec.source)
                    try { $inputStream.CopyTo($out) } finally { $inputStream.Dispose() }
                }
            } finally { $out.Dispose() }
            $record = [pscustomobject]@{ path = [string]$spec.path; bytes = [int64]$spec.bytes }
            $records.Add($record)
            if ([string]$spec.path -like 'runtime/*' -and -not $uniqueRuntime.ContainsKey([string]$spec.path)) {
                $uniqueRuntime[[string]$spec.path] = $record
            }
        }
        $packageManifest = [ordered]@{
            schema_version = 1
            project = 'ReverseResearch'
            version = $Version
            name = $part
            generated_utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
            file_count = $records.Count
            uncompressed_bytes = [int64](($records | Measure-Object bytes -Sum).Sum)
            exclusions = @('**/__pycache__/**','**/*.pyc','runtime/android/frida/17.28.0/**','runtime/network-lab/debian/**')
            files = @($records.ToArray())
        }
        $manifestBytes = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $packageManifest -Depth 12) + [Environment]::NewLine)
        $manifestEntry = $zip.CreateEntry('PACKAGE-MANIFEST.json',[IO.Compression.CompressionLevel]::Fastest)
        $manifestOut = $manifestEntry.Open()
        try { $manifestOut.Write($manifestBytes,0,$manifestBytes.Length) } finally { $manifestOut.Dispose() }
    } finally {
        $zip.Dispose()
        $stream.Dispose()
    }

    $check = [IO.Compression.ZipFile]::OpenRead($partial)
    try {
        if ($check.Entries.Count -ne ($records.Count + 1)) { throw "Zip entry count mismatch: $asset" }
        $manifestEntry = $check.GetEntry('PACKAGE-MANIFEST.json')
        if ($null -eq $manifestEntry) { throw "Missing embedded manifest: $asset" }
        $reader = [IO.StreamReader]::new($manifestEntry.Open(),[Text.Encoding]::UTF8)
        try { $embedded = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
        if ($embedded.version -ne $Version -or $embedded.name -ne $part -or $embedded.file_count -ne $records.Count) {
            throw "Embedded manifest mismatch: $asset"
        }
        foreach ($record in $records) {
            $entry = $check.GetEntry([string]$record.path)
            if ($null -eq $entry -or [int64]$entry.Length -ne [int64]$record.bytes) { throw "Zip entry mismatch: $($record.path)" }
            if ([string]$record.path -match '(^|/)\.\.(/|$)|^/|\.pyc$|(^|/)__pycache__(/|$)|^runtime/android/frida/17\.28\.0/|^runtime/network-lab/debian/') {
                throw "Excluded or unsafe file in zip: $($record.path)"
            }
        }
    } finally { $check.Dispose() }

    Move-Item -LiteralPath $partial -Destination $zipPath
    $info = Get-Item -LiteralPath $zipPath
    $hash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $packages.Add([ordered]@{
        name = $part
        asset = $asset
        archive_bytes = [int64]$info.Length
        sha256 = $hash
        files = $records.Count
        uncompressed_bytes = [int64](($records | Measure-Object bytes -Sum).Sum)
    })
    Write-Output ("PACKAGE {0}: files={1}; uncompressed={2}; archive={3}; sha256={4}" -f $part,$records.Count,(($records | Measure-Object bytes -Sum).Sum),$info.Length,$hash)
}

$testText = Get-Content -LiteralPath (Join-Path $root 'internal/server/server_test.go') -Raw -Encoding UTF8
if ($testText -notmatch 'len\(tools\.Tools\),\s*(\d+)') { throw 'MCP tool count assertion not found.' }
$mcpCount = [int]$Matches[1]
$skillCount = (Get-ChildItem -LiteralPath (Join-Path $root 'skills') -Directory -Force).Count
$toolsCount = (Get-ChildItem -LiteralPath (Join-Path $root 'tools') -Recurse -File -Force).Count
$metadata = Get-Content -LiteralPath (Join-Path $root 'config/tool-metadata.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$metadataCount = 0
foreach ($p in $metadata.PSObject.Properties) { if ($p.Value -is [array]) { $metadataCount += $p.Value.Count } }
$jdk = Get-ChildItem -LiteralPath (Join-Path $root 'runtime/ghidra/java') -Directory -Force | Select-Object -First 1
$x32Path = Join-Path $root 'runtime/x32dbg/commithash.txt'
$x32Commit = if (Test-Path -LiteralPath $x32Path -PathType Leaf) { (Get-Content -LiteralPath $x32Path -Raw).Trim() } else { 'not-recorded' }
$uniqueBytes = [int64](($uniqueRuntime.Values | Measure-Object bytes -Sum).Sum)
$uniqueFiles = $uniqueRuntime.Count
$sourceCommit = (& git -C $root rev-parse HEAD 2>$null).Trim()
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($sourceCommit)) { throw 'Could not read source commit.' }

$versions = [ordered]@{
    Android = [ordered]@{
        apktool = '3.0.3'
        platform_tools = '37.0.3'
        frida_server = [string]$fridaHost.version
        frida_tools = '14.13.2'
        jadx = '0.7.1'
        python_runtime = [string]$androidManifest.python_runtime.version
    }
    Ghidra = '12.1.4'
    JDK = if ($null -ne $jdk) { [string]$jdk.Name } else { 'not-detected' }
    DiE = '3.21'
    radare2 = '6.2.2'
    r2mcp = '1.8.8'
    x32dbg_commit = $x32Commit
    WABT = '1.0.42'
}

$manifestName = 'ReverseResearch-' + $Version + '-MANIFEST.json'
$installerName = 'ReverseResearch-' + $Version + '-Install.ps1'
$noticesName = 'ReverseResearch-' + $Version + '-THIRD_PARTY_NOTICES.md'
$checksumsName = 'ReverseResearch-' + $Version + '-SHA256SUMS.txt'
$notesName = 'ReverseResearch-' + $Version + '-RELEASE-NOTES.md'
$manifest = [ordered]@{
    schema_version = 1
    project = 'ReverseResearch'
    version = $Version
    repository = 'https://github.com/zpbsu27-bit/ReverseResearch'
    source_commit = $sourceCommit
    generated_utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    inventory = [ordered]@{
        mcp_tools = $mcpCount
        skills = $skillCount
        tools_tree_files = $toolsCount
        external_tool_metadata_entries = $metadataCount
        runtime_license_files = $licenses.Count
    }
    runtime_versions = $versions
    runtime_unique_files = $uniqueFiles
    runtime_unique_uncompressed_bytes = $uniqueBytes
    exclusions = $exclusions
    packages = @($packages.ToArray())
    installer_asset = $installerName
    notices_asset = $noticesName
    checksums_asset = $checksumsName
    release_notes_asset = $notesName
}
$manifestPath = Join-Path $outputRoot $manifestName
[IO.File]::WriteAllText($manifestPath,(ConvertTo-Json -InputObject $manifest -Depth 16) + [Environment]::NewLine,[Text.UTF8Encoding]::new($false))

$installerPath = Join-Path $outputRoot $installerName
Copy-Item -LiteralPath (Join-Path $root 'tools/ops/install-runtime.ps1') -Destination $installerPath
$noticesPath = Join-Path $outputRoot $noticesName
Copy-Item -LiteralPath (Join-Path $root 'THIRD_PARTY_NOTICES.md') -Destination $noticesPath
$partLines = ($packages | ForEach-Object { '- ' + $_.name + ': ' + $_.uncompressed_bytes + ' bytes uncompressed' }) -join [Environment]::NewLine
$notes = @"
# ReverseResearch $Version

- Clean public source history; source commit: $sourceCommit
- MCP tools: $mcpCount; Skill packs: $skillCount
- Runtime packages:
$partLines
- Unique runtime payload: $uniqueFiles files, $uniqueBytes bytes
- Active Frida server: 16.7.19; Frida 17.28.0 backup is excluded
- Excluded: $($exclusions.python_bytecode_cache.files) Python bytecode cache files, $($exclusions.frida_17_28_0_backup.files) Frida 17.28.0 backup files, and the local WSL Debian directory
- All runtime license files and THIRD_PARTY_NOTICES.md are included in each package

Install all packages from a project directory:

Run: powershell -ExecutionPolicy Bypass -File .\tools\ops\install-runtime.ps1 -Version $Version

The installer verifies archive sizes and SHA-256 values before extraction. Existing runtime files are merged, not deleted.
"@
$notesPath = Join-Path $outputRoot $notesName
[IO.File]::WriteAllText($notesPath,$notes + [Environment]::NewLine,[Text.UTF8Encoding]::new($false))

$targets = @()
foreach ($p in $packages) { $targets += (Join-Path $outputRoot ([string]$p.asset)) }
$targets += @($manifestPath,$installerPath,$noticesPath,$notesPath)
$lines = foreach ($path in $targets) {
    (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + (Split-Path -Leaf $path)
}
[IO.File]::WriteAllLines((Join-Path $outputRoot $checksumsName),$lines,[Text.UTF8Encoding]::new($false))
Write-Output ('MANIFEST=' + $manifestPath)
Write-Output ('SHA256SUMS=' + (Join-Path $outputRoot $checksumsName))
Write-Output ('UNIQUE_RUNTIME files=' + $uniqueFiles + ' bytes=' + $uniqueBytes)
Write-Output ('INVENTORY mcp_tools=' + $mcpCount + ' skills=' + $skillCount + ' tools_tree_files=' + $toolsCount)

& (Join-Path $PSScriptRoot 'split-release-assets.ps1') -ProjectRoot $root -Version $Version -OutputDirectory $outputRoot
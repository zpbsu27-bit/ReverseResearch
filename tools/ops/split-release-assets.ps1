[CmdletBinding()]
param(
    [string]$ProjectRoot = '',
    [string]$Version = 'v0.2.0',
    [string]$OutputDirectory = '',
    [long]$MaxPartBytes = 20MB
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($Version -notmatch '^v\d+\.\d+\.\d+$') { throw "Invalid release version: $Version" }
if ($MaxPartBytes -lt 1MB -or $MaxPartBytes -gt 90MB) { throw 'MaxPartBytes must be between 1 MB and 90 MB.' }

if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    $ProjectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
$root = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $ProjectRoot).Path)
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $root ('dist/release/' + $Version)
} elseif (-not [IO.Path]::IsPathRooted($OutputDirectory)) {
    $OutputDirectory = Join-Path $root $OutputDirectory
}
$outputRoot = [IO.Path]::GetFullPath($OutputDirectory)
$manifestPath = Join-Path $outputRoot ('ReverseResearch-' + $Version + '-MANIFEST.json')
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'Release manifest is missing.' }

$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ([string]$manifest.version -ne $Version) { throw 'Release manifest version mismatch.' }

foreach ($package in $manifest.packages) {
    $archiveName = ''
    if ($null -ne $package.PSObject.Properties['archive_name']) {
        $archiveName = [string]$package.archive_name
    }
    if ([string]::IsNullOrWhiteSpace($archiveName)) {
        $archiveName = [string]$package.asset
    }
    if ([string]::IsNullOrWhiteSpace($archiveName) -or $archiveName -match '[/\\]') {
        throw "Invalid archive name for package $($package.name)."
    }

    $archivePath = Join-Path $outputRoot $archiveName
    if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf)) { throw "Archive is missing: $archiveName" }
    $archiveInfo = Get-Item -LiteralPath $archivePath
    if ([int64]$archiveInfo.Length -ne [int64]$package.archive_bytes) { throw "Archive size mismatch: $archiveName" }
    $archiveHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($archiveHash -ne ([string]$package.sha256).ToLowerInvariant()) { throw "Archive SHA-256 mismatch: $archiveName" }

    $oldParts = Get-ChildItem -LiteralPath $outputRoot -File -Filter ($archiveName + '.part*') -ErrorAction SilentlyContinue
    if ($null -ne $oldParts) { $oldParts | Remove-Item -Force }

    $parts = [Collections.Generic.List[object]]::new()
    $archiveInput = [IO.File]::OpenRead($archivePath)
    $partIndex = 1
    $buffer = New-Object byte[] (1024 * 1024)
    try {
        while ($archiveInput.Position -lt $archiveInput.Length) {
            $partName = $archiveName + '.part' + ('{0:D3}' -f $partIndex)
            $partPath = Join-Path $outputRoot $partName
            $partOutput = [IO.File]::Open($partPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            $remaining = [int64][Math]::Min($MaxPartBytes, $archiveInput.Length - $archiveInput.Position)
            $written = [int64]0
            try {
                while ($remaining -gt 0) {
                    $toRead = [int][Math]::Min($buffer.Length, $remaining)
                    $read = $archiveInput.Read($buffer, 0, $toRead)
                    if ($read -le 0) { throw "Unexpected end of archive while writing $partName." }
                    $partOutput.Write($buffer, 0, $read)
                    $written += $read
                    $remaining -= $read
                }
            } finally {
                $partOutput.Dispose()
            }

            $partInfo = Get-Item -LiteralPath $partPath
            if ([int64]$partInfo.Length -ne $written -or [int64]$partInfo.Length -gt $MaxPartBytes) {
                throw "Transfer-part size validation failed: $partName"
            }
            $partHash = (Get-FileHash -LiteralPath $partPath -Algorithm SHA256).Hash.ToLowerInvariant()
            $parts.Add([pscustomobject]@{
                asset = $partName
                bytes = [int64]$partInfo.Length
                sha256 = $partHash
            })
            $partIndex++
        }
    } finally {
        $archiveInput.Dispose()
    }

    $partBytes = [int64](($parts | Measure-Object -Property bytes -Sum).Sum)
    if ($partBytes -ne [int64]$package.archive_bytes) { throw "Transfer parts do not reconstruct $archiveName." }

    if ($null -eq $package.PSObject.Properties['archive_name']) {
        $package | Add-Member -NotePropertyName archive_name -NotePropertyValue $archiveName
    } else {
        $package.archive_name = $archiveName
    }
    $package.asset = $null
    if ($null -eq $package.PSObject.Properties['asset_parts']) {
        $package | Add-Member -NotePropertyName asset_parts -NotePropertyValue @($parts.ToArray())
    } else {
        $package.asset_parts = @($parts.ToArray())
    }
    if ($null -eq $package.PSObject.Properties['max_asset_part_bytes']) {
        $package | Add-Member -NotePropertyName max_asset_part_bytes -NotePropertyValue $MaxPartBytes
    } else {
        $package.max_asset_part_bytes = $MaxPartBytes
    }

    Write-Output ("SPLIT {0}: archive={1} bytes; parts={2}; max_part={3} bytes" -f $package.name, $package.archive_bytes, $parts.Count, $MaxPartBytes)
}

$manifest.source_commit = (& git -C $root rev-parse HEAD).Trim()
$manifest.inventory.tools_tree_files = (Get-ChildItem -LiteralPath (Join-Path $root 'tools') -Recurse -File -Force).Count
$manifest.generated_utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
if ($null -eq $manifest.PSObject.Properties['transfer_part_max_bytes']) {
    $manifest | Add-Member -NotePropertyName transfer_part_max_bytes -NotePropertyValue $MaxPartBytes
} else {
    $manifest.transfer_part_max_bytes = $MaxPartBytes
}
[IO.File]::WriteAllText($manifestPath, (ConvertTo-Json -InputObject $manifest -Depth 20) + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))

$notesName = 'ReverseResearch-' + $Version + '-RELEASE-NOTES.md'
$notesPath = Join-Path $outputRoot $notesName
$notes = [IO.File]::ReadAllText($notesPath)
$sourceCommitNote = '- Clean public source history; source commit: ' + $manifest.source_commit
$sourceCommitPattern = '(?m)^- Clean public source history; source commit:.*$'
if ($notes -notmatch $sourceCommitPattern) {
    throw 'Release notes are missing the source-commit line.'
}
$notes = [regex]::Replace($notes, $sourceCommitPattern, [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $sourceCommitNote }, 1)

foreach ($package in $manifest.packages) {
    $line = '- ' + $package.name + ': ' + $package.uncompressed_bytes + ' bytes uncompressed; ZIP ' + $package.archive_bytes + ' bytes; ' + @($package.asset_parts).Count + ' transfer parts'
    $pattern = '(?m)^- ' + [regex]::Escape([string]$package.name) + ':.*$'
    $notes = [regex]::Replace($notes, $pattern, [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $line }, 1)
}
$transferNote = '- Transfer packaging: each ZIP is split into parts no larger than ' + $MaxPartBytes + ' bytes; the installer reassembles and verifies the original ZIP before extraction.'
$transferPattern = '(?m)^- Transfer packaging:.*$'
if ($notes -match $transferPattern) {
    $notes = [regex]::Replace($notes, $transferPattern, [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $transferNote }, 1)
} else {
    $notes = $notes.TrimEnd() + [Environment]::NewLine + $transferNote + [Environment]::NewLine
}
[IO.File]::WriteAllText($notesPath, $notes, [Text.UTF8Encoding]::new($false))

$checksumsName = 'ReverseResearch-' + $Version + '-SHA256SUMS.txt'
$targets = [Collections.Generic.List[string]]::new()
foreach ($package in $manifest.packages) {
    foreach ($assetPart in $package.asset_parts) {
        $targets.Add((Join-Path $outputRoot ([string]$assetPart.asset)))
    }
}
$targets.Add($manifestPath)
$targets.Add((Join-Path $outputRoot ('ReverseResearch-' + $Version + '-Install.ps1')))
$targets.Add((Join-Path $outputRoot ('ReverseResearch-' + $Version + '-THIRD_PARTY_NOTICES.md')))
$targets.Add($notesPath)
$lines = foreach ($target in $targets) {
    if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { throw "Release asset missing: $target" }
    (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + (Split-Path -Leaf $target)
}
[IO.File]::WriteAllLines((Join-Path $outputRoot $checksumsName), $lines, [Text.UTF8Encoding]::new($false))

Write-Output ('SOURCE_COMMIT=' + $manifest.source_commit)
Write-Output ('TRANSFER_PART_MAX_BYTES=' + $MaxPartBytes)
Write-Output ('SHA256SUMS_ENTRIES=' + $lines.Count)
Write-Output 'TRANSFER_PART_MANIFEST_AND_CHECKSUMS_WRITTEN'

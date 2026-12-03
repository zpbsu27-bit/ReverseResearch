[CmdletBinding()]
param(
    [string]$Version = 'v0.2.0',
    [string]$Destination = '',
    [ValidateSet('Android', 'Ghidra', 'Native')]
    [string[]]$Parts = @('Android', 'Ghidra', 'Native'),
    [switch]$KeepDownloads
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($Version -notmatch '^v\d+\.\d+\.\d+$') { throw "Version must use vMAJOR.MINOR.PATCH: $Version" }
if ($Parts.Count -eq 0) { throw 'Select at least one package.' }

if ([string]::IsNullOrWhiteSpace($Destination)) {
    $candidateRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    if (Test-Path -LiteralPath (Join-Path $candidateRoot 'go.mod') -PathType Leaf) {
        $Destination = $candidateRoot
    } else {
        $Destination = (Get-Location).Path
    }
}

$destinationPath = [IO.Path]::GetFullPath($Destination)
if (-not (Test-Path -LiteralPath $destinationPath -PathType Container)) {
    New-Item -ItemType Directory -Path $destinationPath -Force | Out-Null
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$releaseUrl = 'https://github.com/zpbsu27-bit/ReverseResearch/releases/download/' + $Version
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('ReverseResearch-' + $Version + '-' + [guid]::NewGuid().ToString('N'))
$stageRoot = Join-Path $tempRoot 'stage'
New-Item -ItemType Directory -Path $stageRoot -Force | Out-Null

try {
    $manifestName = 'ReverseResearch-' + $Version + '-MANIFEST.json'
    $manifestPath = Join-Path $tempRoot $manifestName
    Invoke-WebRequest -UseBasicParsing -Headers @{ 'User-Agent' = 'ReverseResearch-runtime-installer' } -Uri ($releaseUrl + '/' + $manifestName) -OutFile $manifestPath
    $releaseManifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ([string]$releaseManifest.version -ne $Version) { throw "Release manifest version mismatch: $($releaseManifest.version)" }

    $verifiedParts = [Collections.Generic.List[string]]::new()
    foreach ($part in ($Parts | Select-Object -Unique)) {
        $package = @($releaseManifest.packages | Where-Object { [string]$_.name -eq $part }) | Select-Object -First 1
        if ($null -eq $package) { throw "Package '$part' is not listed in the release manifest." }

        $archiveName = ''
        if ($null -ne $package.PSObject.Properties['archive_name']) {
            $archiveName = [string]$package.archive_name
        }
        if ([string]::IsNullOrWhiteSpace($archiveName)) {
            $archiveName = [string]$package.asset
        }
        if ([string]::IsNullOrWhiteSpace($archiveName) -or $archiveName -match '[/\\]') {
            throw "Invalid reconstructed archive name for $part."
        }
        $archivePath = Join-Path $tempRoot $archiveName

        $assetParts = @()
        if ($null -ne $package.PSObject.Properties['asset_parts']) {
            $assetParts = @($package.asset_parts)
        }
        if ($assetParts.Count -eq 0) {
            $legacyAsset = [string]$package.asset
            if ([string]::IsNullOrWhiteSpace($legacyAsset) -or $legacyAsset -match '[/\\]') {
                throw "No valid release assets are listed for $part."
            }
            $assetParts = @([pscustomobject]@{
                asset = $legacyAsset
                bytes = [int64]$package.archive_bytes
                sha256 = [string]$package.sha256
            })
        }

        $partNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $archiveOutput = [IO.File]::Open($archivePath, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            foreach ($assetPart in $assetParts) {
                $assetName = [string]$assetPart.asset
                if ([string]::IsNullOrWhiteSpace($assetName) -or $assetName -match '[/\\]' -or
                    $assetName -match '(^|/)\.\.(/|$)') {
                    throw "Invalid transfer-part asset name for $part."
                }
                if (-not $partNames.Add($assetName)) {
                    throw ("Duplicate transfer-part asset for " + $part + ": " + $assetName)
                }

                $partPath = Join-Path $tempRoot $assetName
                Invoke-WebRequest -UseBasicParsing -Headers @{ 'User-Agent' = 'ReverseResearch-runtime-installer' } -Uri ($releaseUrl + '/' + $assetName) -OutFile $partPath
                $partInfo = Get-Item -LiteralPath $partPath
                if ([int64]$partInfo.Length -ne [int64]$assetPart.bytes) {
                    throw "Transfer-part size mismatch: $assetName"
                }
                $partHash = (Get-FileHash -LiteralPath $partPath -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($partHash -ne ([string]$assetPart.sha256).ToLowerInvariant()) {
                    throw "Transfer-part SHA-256 mismatch: $assetName"
                }

                $partInput = [IO.File]::OpenRead($partPath)
                try {
                    $partInput.CopyTo($archiveOutput)
                } finally {
                    $partInput.Dispose()
                }
                Write-Output ("Verified transfer part {0}: {1} bytes, SHA-256 {2}" -f $assetName, $partInfo.Length, $partHash)
            }
            $archiveOutput.Flush()
        } finally {
            $archiveOutput.Dispose()
        }

        $archiveInfo = Get-Item -LiteralPath $archivePath
        if ([int64]$archiveInfo.Length -ne [int64]$package.archive_bytes) {
            throw "Reconstructed archive size mismatch: $archiveName"
        }
        $archiveHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($archiveHash -ne ([string]$package.sha256).ToLowerInvariant()) {
            throw "Reconstructed archive SHA-256 mismatch: $archiveName"
        }
        $partStage = Join-Path $stageRoot $part
        New-Item -ItemType Directory -Path $partStage -Force | Out-Null
        $partStageFull = [IO.Path]::GetFullPath($partStage).TrimEnd([char[]]@('\', '/')) + [IO.Path]::DirectorySeparatorChar
        $archive = [IO.Compression.ZipFile]::OpenRead($archivePath)
        try {
            $manifestEntry = $archive.GetEntry('PACKAGE-MANIFEST.json')
            if ($null -eq $manifestEntry) { throw "Package manifest missing: $assetName" }
            $reader = [IO.StreamReader]::new($manifestEntry.Open(), [Text.Encoding]::UTF8)
            try { $packageManifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }

            if ([string]$packageManifest.version -ne $Version -or [string]$packageManifest.name -ne $part) {
                throw "Embedded package manifest mismatch: $assetName"
            }
            if ([int]$archive.Entries.Count -ne ([int]$packageManifest.file_count + 1)) {
                throw "Archive entry count mismatch: $assetName"
            }
            if (@($packageManifest.files).Count -ne [int]$packageManifest.file_count) {
                throw "Package file list count mismatch: $assetName"
            }
            if (@($packageManifest.files | Where-Object { [string]$_.path -eq 'THIRD_PARTY_NOTICES.md' }).Count -ne 1) {
                throw "Third-party notices are missing from $assetName"
            }
            $expectedBytes = [int64](($packageManifest.files | Measure-Object -Property bytes -Sum).Sum)
            if ($expectedBytes -ne [int64]$packageManifest.uncompressed_bytes) {
                throw "Package manifest byte total mismatch: $assetName"
            }

            $uniqueEntryNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($record in $packageManifest.files) {
                $entryName = ([string]$record.path).Replace('\', '/')
                if (-not $uniqueEntryNames.Add($entryName)) {
                    throw "Duplicate archive path: $entryName"
                }
                if ($entryName -notmatch '^(runtime/|THIRD_PARTY_NOTICES\.md$)' -or
                    $entryName -match '(^|/)\.\.(/|$)|^[A-Za-z]:|^/' -or
                    $entryName -match '(^|/)__pycache__(/|$)|\.pyc$|^runtime/android/frida/17\.28\.0/|^runtime/network-lab/debian/') {
                    throw "Unsafe or excluded archive path: $entryName"
                }

                $entry = $archive.GetEntry($entryName)
                if ($null -eq $entry -or [int64]$entry.Length -ne [int64]$record.bytes) {
                    throw "Archive entry size mismatch: $entryName"
                }

                $targetPath = Join-Path $partStage ($entryName.Replace('/', [IO.Path]::DirectorySeparatorChar))
                $targetFull = [IO.Path]::GetFullPath($targetPath)
                if (-not $targetFull.StartsWith($partStageFull, [StringComparison]::OrdinalIgnoreCase)) {
                    throw "Archive path escapes staging directory: $entryName"
                }
                $parent = Split-Path -Parent $targetPath
                if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
                    New-Item -ItemType Directory -Path $parent -Force | Out-Null
                }

                $entryInput = $entry.Open()
                $entryOutput = [IO.File]::Open($targetPath, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
                try {
                    $entryInput.CopyTo($entryOutput)
                } finally {
                    $entryInput.Dispose()
                    $entryOutput.Dispose()
                }

                if ([int64](Get-Item -LiteralPath $targetPath).Length -ne [int64]$record.bytes) {
                    throw "Extracted file size mismatch: $entryName"
                }
            }
        } finally {
            $archive.Dispose()
        }

        $verifiedParts.Add($part)
        Write-Output ("Verified {0}: {1} bytes, SHA-256 {2}" -f $part, $archiveInfo.Length, $archiveHash)
    }

    $runtimeDestination = Join-Path $destinationPath 'runtime'
    New-Item -ItemType Directory -Path $runtimeDestination -Force | Out-Null
    foreach ($part in $verifiedParts) {
        $sourceRuntime = Join-Path (Join-Path $stageRoot $part) 'runtime'
        if (Test-Path -LiteralPath $sourceRuntime -PathType Container) {
            Get-ChildItem -LiteralPath $sourceRuntime -Force | Copy-Item -Destination $runtimeDestination -Recurse -Force
        }

        $noticeSource = Join-Path (Join-Path $stageRoot $part) 'THIRD_PARTY_NOTICES.md'
        $noticeDestination = Join-Path $destinationPath 'THIRD_PARTY_NOTICES.md'
        if ((Test-Path -LiteralPath $noticeSource -PathType Leaf) -and
            -not (Test-Path -LiteralPath $noticeDestination -PathType Leaf)) {
            Copy-Item -LiteralPath $noticeSource -Destination $noticeDestination
        }
    }

    $androidManifestPath = Join-Path $runtimeDestination 'android/TOOLS-MANIFEST.json'
    if (Test-Path -LiteralPath $androidManifestPath -PathType Leaf) {
        $androidManifest = Get-Content -LiteralPath $androidManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $androidRoot = Join-Path $runtimeDestination 'android'
        if ($null -ne $androidManifest.PSObject.Properties['root']) {
            $androidManifest.root = $androidRoot
        } else {
            $androidManifest | Add-Member -NotePropertyName root -NotePropertyValue $androidRoot
        }
        $androidJson = ConvertTo-Json -InputObject $androidManifest -Depth 32
        [IO.File]::WriteAllText($androidManifestPath, $androidJson + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
    }

    Write-Output ("Installed packages: {0}" -f ($verifiedParts -join ', '))
    Write-Output ("Destination: {0}" -f $destinationPath)
    Write-Output 'Existing runtime files were merged, not deleted. Local WSL data and excluded backups are preserved.'
} finally {
    if ($KeepDownloads) {
        Write-Output ("Downloads and staging retained at: {0}" -f $tempRoot)
    } else {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
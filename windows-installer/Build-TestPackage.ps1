[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'dist')
)

$ErrorActionPreference = 'Stop'
$PackageName = 'XGTX-Windows-Installer-Test.zip'
$Files = @(
    'Install-XGTX.cmd',
    'Install-XGTX.ps1',
    'Uninstall-XGTX.cmd',
    'Uninstall-XGTX.ps1',
    'install-xgtx-wsl.sh',
    'first-run.sh',
    'xgtx-chain-launch.sh',
    'XGTX-Chain.ico',
    'TEST-REPORT.md',
    'README.md'
)

foreach ($name in $Files) {
    if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $name) -PathType Leaf)) {
        throw "Cannot build tester package: missing $name"
    }
}

New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$zip = Join-Path $OutputDirectory $PackageName
Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
$sources = $Files | ForEach-Object { Join-Path $PSScriptRoot $_ }
Compress-Archive -LiteralPath $sources -DestinationPath $zip -CompressionLevel Optimal

Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::OpenRead($zip)
try {
    $actual = @($archive.Entries | ForEach-Object { $_.FullName.TrimEnd('/') } | Where-Object { $_ } | Sort-Object)
    $expected = @($Files | Sort-Object)
    if (Compare-Object -ReferenceObject $expected -DifferenceObject $actual) {
        throw 'Tester ZIP contents differ from the approved file list.'
    }
}
finally {
    $archive.Dispose()
}

$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
$sumPath = Join-Path $OutputDirectory 'SHA256SUMS'
Set-Content -LiteralPath $sumPath -Encoding ascii -NoNewline -Value "$hash  $PackageName`n"
Write-Host "PASS: built $zip"
Write-Host "SHA-256: $hash"

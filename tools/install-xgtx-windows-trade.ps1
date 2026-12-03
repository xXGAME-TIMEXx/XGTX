#requires -Version 5.1
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Distro = 'Ubuntu-24.04'
$ExpectedBlob = '3435fcb9ac2d791e172957ea23d58d5edf699147'
$ApiUrl = 'https://api.github.com/repos/xXGAME-TIMEXx/XGTX/contents/tools/xgtx_desktop_swap.py?ref=main'

if (-not [Environment]::Is64BitOperatingSystem) {
    throw 'XGTX requires 64-bit Windows on an x86_64/AMD64 computer.'
}
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    throw 'Windows Subsystem for Linux is not installed. Complete WINDOWS-WSL.md first.'
}

$distros = @(wsl.exe --list --quiet | ForEach-Object { ($_ -replace [char]0, '').Trim() })
if ($LASTEXITCODE -ne 0 -or $distros -notcontains $Distro) {
    throw "$Distro is not installed. Complete WINDOWS-WSL.md first."
}

$linuxHome = (wsl.exe -d $Distro -- printenv HOME).Trim()
if ($LASTEXITCODE -ne 0 -or $linuxHome -notmatch '^/home/[a-zA-Z0-9_-]+$') {
    throw "Could not identify a regular $Distro user home."
}
$setupCheck = (wsl.exe -d $Distro -- test -d "$linuxHome/xgtx-local-setup"; $LASTEXITCODE)
if ($setupCheck -ne 0) {
    throw 'The private XGTX local setup is missing. Complete wallet setup before installing the trade shortcut.'
}
wsl.exe -d $Distro -- python3 --version | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Python 3 is missing inside Ubuntu-24.04.'
}

Write-Host 'Downloading the reviewed desktop signer from the XGTX repository...'
$response = Invoke-RestMethod -Uri $ApiUrl -Headers @{ 'User-Agent' = 'XGTX-Windows-Trade-Installer' }
if ($response.sha -ne $ExpectedBlob) {
    throw "Signer verification failed. Expected Git blob $ExpectedBlob but received $($response.sha)."
}
$signerText = [Text.Encoding]::UTF8.GetString(
    [Convert]::FromBase64String(($response.content -replace '\s', ''))
)

$linuxTools = "$linuxHome/xgtx-tools"
wsl.exe -d $Distro -- mkdir -p -- "$linuxTools"
if ($LASTEXITCODE -ne 0) { throw 'Could not create the private XGTX tools directory.' }
$windowsTools = "\\wsl.localhost\$Distro$($linuxTools -replace '/', '\')"
if (-not (Test-Path $windowsTools)) {
    $windowsTools = "\\wsl$\$Distro$($linuxTools -replace '/', '\')"
}
if (-not (Test-Path $windowsTools)) {
    throw 'Could not access the Ubuntu XGTX tools directory from Windows.'
}
$signerPath = Join-Path $windowsTools 'xgtx_desktop_swap.py'
[IO.File]::WriteAllText($signerPath, $signerText, [Text.UTF8Encoding]::new($false))
wsl.exe -d $Distro -- chmod 700 -- "$linuxTools/xgtx_desktop_swap.py"
if ($LASTEXITCODE -ne 0) { throw 'Could not secure the desktop signer permissions.' }

$appDir = Join-Path $env:LOCALAPPDATA 'XGTX'
New-Item -ItemType Directory -Force -Path $appDir | Out-Null
$runnerPath = Join-Path $appDir 'Start-XGTX-Trade.ps1'
$runner = @'
#requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Distro = 'Ubuntu-24.04'
$linuxHome = (wsl.exe -d $Distro -- printenv HOME).Trim()
if ($LASTEXITCODE -ne 0 -or $linuxHome -notmatch '^/home/[a-zA-Z0-9_-]+$') {
    throw 'Could not identify the Ubuntu-24.04 user home.'
}
Add-Type -AssemblyName System.Windows.Forms
$picker = New-Object System.Windows.Forms.OpenFileDialog
$picker.Title = 'Choose the XGTX desktop order exported by the app'
$picker.Filter = 'XGTX swap order (*.json)|*.json'
$picker.CheckFileExists = $true
$picker.Multiselect = $false
if ($picker.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) {
    Write-Host 'No order selected.'
    exit 0
}
$linuxOrder = (wsl.exe -d $Distro -- wslpath -a -- $picker.FileName).Trim()
if ($LASTEXITCODE -ne 0 -or -not $linuxOrder) {
    throw 'Could not translate the selected Windows file path for Ubuntu.'
}
Write-Host ''
Write-Host 'Keep the XGTX node and wallet shortcuts running.'
Write-Host 'The signer will stop if the order, wallet, network, fee, or expiry is unsafe.'
Write-Host ''
& wsl.exe -d $Distro -- python3 "$linuxHome/xgtx-tools/xgtx_desktop_swap.py" "$linuxOrder" --rpc-url http://127.0.0.1:48283 --setup-dir "$linuxHome/xgtx-local-setup"
$code = $LASTEXITCODE
Write-Host ''
if ($code -eq 0) {
    Write-Host 'The wallet reported that the transaction was broadcast. Confirm it on-chain.'
} elseif ($code -eq 2) {
    Write-Host 'Cancelled before a draft was created.'
} elseif ($code -eq 3) {
    Write-Host 'A local draft was created but was not broadcast.'
} else {
    Write-Host "Trade stopped safely (exit code $code). Read the error above."
}
Read-Host 'Press Enter to close'
exit $code
'@
[IO.File]::WriteAllText($runnerPath, $runner, [Text.UTF8Encoding]::new($false))

$desktop = [Environment]::GetFolderPath('Desktop')
$shell = New-Object -ComObject WScript.Shell
$shortcutPath = Join-Path $desktop 'XGTX 4 - Trade XGTX.lnk'
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
$shortcut.Arguments = "-NoLogo -NoProfile -ExecutionPolicy Bypass -File `"$runnerPath`""
$shortcut.WorkingDirectory = $appDir
$shortcut.Description = 'Review, sign locally, and relay an exported XGTX swap order'
$shortcut.Save()

Write-Host ''
Write-Host 'Installed: XGTX 4 - Trade XGTX'
Write-Host 'Use it only after shortcuts 1 (node) and 2 (wallet) are running and synchronized.'
Write-Host 'The shortcut never asks for recovery words and never sends wallet credentials to the website.'

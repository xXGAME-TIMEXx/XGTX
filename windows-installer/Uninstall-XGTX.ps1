[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$Distro = 'Ubuntu-24.04'
$StateRoot = Join-Path $env:LOCALAPPDATA 'XGTX\Installer'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdministrator)) {
    $arguments = @('-NoLogo', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    $process = Start-Process powershell.exe -ArgumentList $arguments -Verb RunAs -Wait -PassThru
    exit $process.ExitCode
}

Write-Host 'XGTX Uninstall' -ForegroundColor Yellow
Write-Host 'This removes XGTX program files and desktop shortcuts.'
Write-Host 'It does NOT delete Ubuntu, WSL, wallet files, recovery words, or user data.'
$answer = Read-Host 'Type REMOVE to continue'
if ($answer -cne 'REMOVE') {
    Write-Host 'Nothing was changed.'
    exit 0
}

$desktop = [Environment]::GetFolderPath('Desktop')
@(
    'XGTX Wallet Setup.lnk',
    'XGTX 1 - Start Node.lnk',
    'XGTX 2 - Open Wallet.lnk',
    'XGTX 3 - Open Interface.lnk',
    'XGTX Chain.lnk',
    'XGTX - Start Background Mining.cmd',
    'XGTX Test Report.md'
) | ForEach-Object {
    Remove-Item -LiteralPath (Join-Path $desktop $_) -Force -ErrorAction SilentlyContinue
}

$distros = @(& wsl.exe --list --quiet 2>$null | ForEach-Object { ($_ -replace "`0", '').Trim() })
if ($distros -contains $Distro) {
    & wsl.exe -d $Distro -u root -- bash -lc `
        'rm -rf -- /opt/xgtx /var/lib/xgtx-installer; echo "XGTX program files removed; wallet files were preserved."'
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not remove the XGTX program files inside Ubuntu.'
    }
}

Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' `
    -Name 'XGTXInstallerResume' -ErrorAction SilentlyContinue

Write-Host ''
Write-Host 'XGTX program files were removed. Wallet files and Ubuntu were preserved.' -ForegroundColor Green
Write-Host 'To remove wallet data later, first verify recovery using a disposable restored wallet.'

# The running script is stored here, so remove the installer cache after this process exits.
$escaped = $StateRoot.Replace('"', '""')
Start-Process cmd.exe -WindowStyle Hidden -ArgumentList '/c', "timeout /t 2 /nobreak >nul & rmdir /s /q `"$escaped`""

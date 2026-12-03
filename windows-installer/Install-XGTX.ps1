[CmdletBinding()]
param(
    [switch]$Resume,
    [switch]$ValidateOnly
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Distro = 'Ubuntu-24.04'
$InstallerVersion = '2026.12.03-preview2'
$RuntimeSha256 = '98884185e10bb09f8cdcd3bd55f5839129ab320168be33409164f7aea0624040'
$WalletUiSha256 = '8fae9db92c577331fc72dd5f517e87a56d1786eb01e0bf3e5b5bf92a5606019d'
$RequiredFiles = @(
    'Install-XGTX.cmd',
    'Install-XGTX.ps1',
    'Uninstall-XGTX.cmd',
    'Uninstall-XGTX.ps1',
    'install-xgtx-wsl.sh',
    'first-run.sh',
    'TEST-REPORT.md'
)
$StateRoot = Join-Path $env:LOCALAPPDATA 'XGTX\Installer'
$LogPath = Join-Path $StateRoot 'install.log'

function Write-Step([string]$Message) {
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Package {
    foreach ($name in $RequiredFiles) {
        $path = Join-Path $PSScriptRoot $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Installer package is incomplete: missing $name"
        }
    }
    if ($RuntimeSha256 -notmatch '^[0-9a-f]{64}$' -or $WalletUiSha256 -notmatch '^[0-9a-f]{64}$') {
        throw 'Embedded release checksums are invalid.'
    }
    foreach ($scriptName in @('Install-XGTX.ps1', 'Uninstall-XGTX.ps1')) {
        $tokens = $null
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile(
            (Join-Path $PSScriptRoot $scriptName),
            [ref]$tokens,
            [ref]$parseErrors
        )
        if ($parseErrors.Count -gt 0) {
            throw "PowerShell syntax validation failed for ${scriptName}: $($parseErrors[0].Message)"
        }
    }
}

function Copy-ToStateDirectory {
    $current = [IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\')
    $target = [IO.Path]::GetFullPath($StateRoot).TrimEnd('\')
    if ($current -ieq $target) { return $false }
    New-Item -ItemType Directory -Force -Path $StateRoot | Out-Null
    foreach ($name in $RequiredFiles) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination (Join-Path $StateRoot $name) -Force
    }
    return $true
}

function Start-StateCopy([switch]$AsAdministrator, [switch]$ResumeInstall) {
    $script = Join-Path $StateRoot 'Install-XGTX.ps1'
    $arguments = @('-NoLogo', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$script`"")
    if ($ResumeInstall) { $arguments += '-Resume' }
    $parameters = @{ FilePath = 'powershell.exe'; ArgumentList = $arguments; Wait = $true }
    if ($AsAdministrator) { $parameters.Verb = 'RunAs' }
    $process = Start-Process @parameters -PassThru
    exit $process.ExitCode
}

function Get-WslDistributions {
    $output = & wsl.exe --list --quiet 2>$null
    if ($LASTEXITCODE -ne 0) { return @() }
    return @($output | ForEach-Object { ($_ -replace "`0", '').Trim() } | Where-Object { $_ })
}

function Set-ResumeAfterLogin {
    $script = Join-Path $StateRoot 'Install-XGTX.ps1'
    $command = "powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File `"$script`" -Resume"
    New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' `
        -Name 'XGTXInstallerResume' -Value $command -PropertyType String -Force | Out-Null
}

function Request-Restart {
    Set-ResumeAfterLogin
    Write-Host ''
    Write-Host 'Windows must restart to finish installing WSL.' -ForegroundColor Yellow
    Write-Host 'XGTX setup will resume automatically after you sign back in.'
    $answer = Read-Host 'Restart now? Type Y to restart, or N to restart later'
    if ($answer -match '^[Yy]$') {
        Restart-Computer
    }
    Write-Host 'Restart Windows when convenient. Setup will resume after sign-in.'
    exit 0
}

function Ensure-Wsl {
    Write-Step 'Checking Windows and WSL'
    if (-not [Environment]::Is64BitOperatingSystem) {
        throw 'XGTX currently requires a 64-bit x86 Windows computer.'
    }
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($arch -notin @('AMD64', 'x86')) {
        throw "Unsupported Windows architecture: $arch. ARM Windows is not validated."
    }
    $wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
    if (-not $wsl) {
        throw 'wsl.exe is unavailable. Install current Windows updates, then run this installer again.'
    }

    $distros = Get-WslDistributions
    if ($distros -notcontains $Distro) {
        Write-Step 'Installing Ubuntu 24.04 through Windows Subsystem for Linux'
        & wsl.exe --install --distribution $Distro --no-launch
        if ($LASTEXITCODE -ne 0) {
            throw 'Windows could not install Ubuntu 24.04. Install pending Windows updates and try again.'
        }
        $distros = Get-WslDistributions
        if ($distros -notcontains $Distro) { Request-Restart }
    }

    & wsl.exe --set-version $Distro 2 | Out-Host
    if ($LASTEXITCODE -ne 0) { Request-Restart }
    & wsl.exe -d $Distro -u root -- /bin/true 2>$null
    if ($LASTEXITCODE -ne 0) { Request-Restart }
}

function Install-LinuxPayload {
    Write-Step 'Installing and verifying XGTX inside Ubuntu 24.04'
    $linuxSource = (& wsl.exe -d $Distro -u root -- wslpath -a $StateRoot).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $linuxSource.StartsWith('/mnt/')) {
        throw 'Could not map the Windows installer folder into Ubuntu.'
    }
    & wsl.exe -d $Distro -u root -- env `
        "XGTX_RUNTIME_SHA256=$RuntimeSha256" `
        "XGTX_WALLET_UI_SHA256=$WalletUiSha256" `
        "XGTX_INSTALLER_VERSION=$InstallerVersion" `
        bash "$linuxSource/install-xgtx-wsl.sh" "$linuxSource"
    if ($LASTEXITCODE -ne 0) {
        throw 'Ubuntu installation failed. Review the log above; no wallet recovery words were collected.'
    }
}

function New-Shortcut([string]$Name, [string]$LinuxCommand) {
    $desktop = [Environment]::GetFolderPath('Desktop')
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut((Join-Path $desktop "$Name.lnk"))
    $shortcut.TargetPath = "$env:WINDIR\System32\wsl.exe"
    $shortcut.Arguments = "-d $Distro -- bash -lc `"$LinuxCommand`""
    $shortcut.WorkingDirectory = $desktop
    $shortcut.Save()
}

function Install-Shortcuts {
    Write-Step 'Creating XGTX desktop shortcuts'
    New-Shortcut 'XGTX Wallet Setup' '~/xgtx-installer/first-run.sh; printf "\nPress Enter to close..."; read _'
    New-Shortcut 'XGTX 1 - Start Node' 'if [ -x ~/xgtx-local-setup/start-node.sh ]; then exec ~/xgtx-local-setup/start-node.sh; else echo "Run XGTX Wallet Setup first."; read _; fi'
    New-Shortcut 'XGTX 2 - Open Wallet' 'if [ -x ~/xgtx-local-setup/start-wallet.sh ]; then exec ~/xgtx-local-setup/start-wallet.sh; else echo "Run XGTX Wallet Setup first."; read _; fi'
    New-Shortcut 'XGTX 3 - Open Interface' 'if [ -x ~/xgtx-local-setup/start-interface.sh ]; then exec ~/xgtx-local-setup/start-interface.sh; else echo "Run XGTX Wallet Setup first."; read _; fi'
    $desktop = [Environment]::GetFolderPath('Desktop')
    Copy-Item -LiteralPath (Join-Path $StateRoot 'TEST-REPORT.md') `
        -Destination (Join-Path $desktop 'XGTX Test Report.md') -Force
}

Assert-Package
if ($ValidateOnly) {
    Write-Host "PASS: XGTX Windows installer package $InstallerVersion validated."
    exit 0
}

if (Copy-ToStateDirectory) {
    Start-StateCopy -AsAdministrator:(-not (Test-IsAdministrator)) -ResumeInstall:$Resume
}
if (-not (Test-IsAdministrator)) {
    Start-StateCopy -AsAdministrator -ResumeInstall:$Resume
}

New-Item -ItemType Directory -Force -Path $StateRoot | Out-Null
Start-Transcript -Path $LogPath -Append | Out-Null
try {
    Write-Host 'XGTX Windows Setup' -ForegroundColor Green
    Write-Host "Installer version: $InstallerVersion"
    Write-Host 'This setup never asks for or records wallet passwords or recovery words.'
    Ensure-Wsl
    Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' `
        -Name 'XGTXInstallerResume' -ErrorAction SilentlyContinue
    Install-LinuxPayload
    Install-Shortcuts
    Write-Host ''
    Write-Host 'XGTX installation or repair completed.' -ForegroundColor Green
    Write-Host 'Double-click "XGTX Wallet Setup" on the desktop to create or recover a disposable wallet.'
    Write-Host 'Keep recovery words private and offline. Never send them to support or paste them into a website.'
}
finally {
    Stop-Transcript -ErrorAction SilentlyContinue | Out-Null
}

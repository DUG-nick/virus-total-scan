# Installs the MSI for the current user, checks files, PATH and context menu,
# and removes it again. Usage: scripts/test-msi.ps1 <package.msi>
param([Parameter(Mandatory)] [string] $Package)
$ErrorActionPreference = 'Stop'

$msi = (Resolve-Path $Package).Path
function Invoke-Msi([string] $Arguments) {
    $process = Start-Process msiexec.exe -ArgumentList $Arguments -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "msiexec $Arguments failed with $($process.ExitCode)" }
}

Invoke-Msi "/i `"$msi`" /qn /l*v install.log"
$dir = Join-Path $env:LOCALAPPDATA 'Programs\vt-scan'
foreach ($file in 'vt-scan.exe', 'vt-scan-gui.exe', 'THIRD-PARTY-LICENSES.txt', 'LICENSE-MIT') {
    if (-not (Test-Path -LiteralPath (Join-Path $dir $file))) { throw "missing $file" }
}
& (Join-Path $dir 'vt-scan.exe') --version
if ($LASTEXITCODE -ne 0) { throw 'vt-scan --version failed' }

$keys = 'HKCU:\Software\Classes\*\shell\VtScan.Hash', 'HKCU:\Software\Classes\*\shell\VtScan.Upload',
        'HKCU:\Software\Classes\Directory\shell\VtScan.Hash', 'HKCU:\Software\Classes\Directory\shell\VtScan.Upload'
foreach ($key in $keys) {
    if (-not (Test-Path -LiteralPath $key)) { throw "missing $key" }
}
$command = (Get-ItemProperty -LiteralPath "$($keys[0])\command").'(default)'
if ($command -notlike "*$dir\vt-scan-gui.exe*") { throw "unexpected command: $command" }
$path = [Environment]::GetEnvironmentVariable('PATH', 'User')
if ($path -notlike "*$dir*") { throw "not in the PATH of the user: $path" }

Invoke-Msi "/x `"$msi`" /qn /l*v uninstall.log"
foreach ($key in $keys) {
    if (Test-Path -LiteralPath $key) { throw "left behind: $key" }
}
if (Test-Path -LiteralPath (Join-Path $dir 'vt-scan.exe')) { throw 'files left behind' }
Write-Output 'MSI OK'

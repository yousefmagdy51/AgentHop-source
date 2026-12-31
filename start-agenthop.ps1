# AgentHop launcher (PowerShell 5.1+): picks the build that matches this
# Windows and opens the dashboard. Works on Windows 10 (1809+) and Windows 11.
$ErrorActionPreference = 'Stop'

$arch = $env:PROCESSOR_ARCHITECTURE
if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }

$exe = Join-Path $PSScriptRoot 'agenthop.exe'
if ($arch -eq 'ARM64') {
    if (Test-Path (Join-Path $PSScriptRoot 'agenthop-arm64.exe')) {
        $exe = Join-Path $PSScriptRoot 'agenthop-arm64.exe'
    } elseif (Test-Path (Join-Path $PSScriptRoot 'agenthop-x86.exe')) {
        # Windows 10 on ARM runs x86 apps; x64 emulation exists only on Windows 11.
        $exe = Join-Path $PSScriptRoot 'agenthop-x86.exe'
    }
} elseif (-not [Environment]::Is64BitOperatingSystem) {
    if (Test-Path (Join-Path $PSScriptRoot 'agenthop-x86.exe')) {
        $exe = Join-Path $PSScriptRoot 'agenthop-x86.exe'
    }
}

if (-not (Test-Path $exe)) {
    Write-Host "AgentHop executable not found next to this script: $exe"
    exit 1
}
$exeName = Split-Path $exe -Leaf

& $exe up
if ($LASTEXITCODE -ne 0) {
    Write-Host ''
    Write-Host "AgentHop could not start. Run '.\$exeName doctor' for details."
    exit 1
}
& $exe status
Write-Host ''
Write-Host "AgentHop is running in the background ($exeName). You can close this window; the daemon keeps running."
Write-Host "To stop it later:  .\$exeName down"
Write-Host 'Dashboard:         http://127.0.0.1:18082'
& $exe dashboard

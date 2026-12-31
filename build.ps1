# Build, test and deploy AgentHop for 64-bit and 32-bit Windows (offline, stdlib only).
#   .\build.ps1
#
# Outputs in this folder:
#   agenthop.exe      64-bit (x64) build  — Windows 10/11 x64 (and ARM64 via emulation)
#   agenthop-x86.exe  32-bit (x86) build  — 32-bit Windows 10, and Windows 10/11 on ARM64
#
# The script never stops, kills or starts an AgentHop process. If a running
# AgentHop is locking the folder, stop it manually first and run the script again.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$env:CARGO_NET_OFFLINE = 'true'
# Guarantee the static C runtime (see .cargo/config.toml) even if the caller
# has a global RUSTFLAGS variable that would override the config file.
$env:RUSTFLAGS = '-C target-feature=+crt-static'

$targets = @(
    @{ Target = 'x86_64-pc-windows-msvc'; Out = 'agenthop.exe';     Label = 'x64 (64-bit)' },
    @{ Target = 'i686-pc-windows-msvc';   Out = 'agenthop-x86.exe'; Label = 'x86 (32-bit)' }
)

$installed = @()
try { $installed = @(rustup target list --installed 2>$null) } catch { }
foreach ($t in $targets) {
    if ($installed -notcontains $t.Target) {
        Write-Host "Missing Rust target $($t.Target). Install it once with:"
        Write-Host "  rustup target add $($t.Target)"
        exit 1
    }
}

foreach ($t in $targets) {
    # Run through cmd so cargo's stderr progress output does not trip
    # PowerShell 5.1's NativeCommandError handling; exit codes are checked.
    Write-Host "== tests: $($t.Label) =="
    cmd /c "cargo test --release --target $($t.Target) 2>&1"
    if ($LASTEXITCODE -ne 0) { Write-Host "tests failed ($($t.Label))"; exit 1 }

    Write-Host "== build: $($t.Label) =="
    cmd /c "cargo build --release --target $($t.Target) 2>&1"
    if ($LASTEXITCODE -ne 0) { Write-Host "build failed ($($t.Label))"; exit 1 }

    $src = Join-Path $PSScriptRoot "target\$($t.Target)\release\agenthop.exe"
    $dst = Join-Path $PSScriptRoot $t.Out
    try {
        Copy-Item $src $dst -Force
    } catch {
        Write-Host "Could not replace $($t.Out). Is an AgentHop from this folder running? Stop it first, then re-run."
        exit 1
    }
    Write-Host "deployed: $($t.Out) ($((Get-Item $dst).Length) bytes)"
}

Write-Host ''
Write-Host 'Done. Both builds are in this folder. Restart AgentHop if you want to run the new version.'

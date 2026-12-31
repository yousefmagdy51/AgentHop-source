# Build, test and deploy AgentHop from this folder (offline, stdlib only).
#   .\build.ps1
Set-Location $PSScriptRoot
$env:CARGO_NET_OFFLINE = 'true'

# Note: cargo prints progress to stderr; keep EAP permissive and check exit
# codes explicitly so PowerShell 5.1 does not abort on a native stderr line.
cargo test --release 2>&1 | ForEach-Object { "$_" }
if ($LASTEXITCODE -ne 0) { Write-Host 'tests failed'; exit 1 }
cargo build --release 2>&1 | ForEach-Object { "$_" }
if ($LASTEXITCODE -ne 0) { Write-Host 'build failed'; exit 1 }

if (Test-Path .\agenthop.exe) {
    & .\agenthop.exe down | Out-Null
    Start-Sleep -Milliseconds 800
    Get-Process agenthop -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
}
Copy-Item .\target\release\agenthop.exe .\agenthop.exe -Force
Write-Host "deployed: $((Get-Item .\agenthop.exe).Length) bytes"
& .\agenthop.exe up

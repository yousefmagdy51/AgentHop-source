# AgentHop device test (one report per machine)
# Copy this file next to agenthop.exe + agenthop-x86.exe (full v0.4.1 zip),
# then on each Windows device / VM run:
#   powershell -ExecutionPolicy Bypass -File .\device-test.ps1
# It does NOT hop WARP, does NOT set env vars, does NOT touch an existing
# install. It runs read-only `doctor` in this folder plus an isolated smoke
# test (temp folder, ports 28180-28182, guard off), and writes everything to
# agenthop-device-report.txt next to this script. Send that file back.
$ErrorActionPreference = 'Continue'
Remove-Item Env:AGENTHOP_HOME -ErrorAction SilentlyContinue

$report = Join-Path $PSScriptRoot 'agenthop-device-report.txt'
try { Set-Content -LiteralPath $report -Value '' -Encoding UTF8 }
catch { $report = Join-Path $env:USERPROFILE 'Desktop\agenthop-device-report.txt'; Set-Content -LiteralPath $report -Value '' -Encoding UTF8 }

function Log([string]$s) { $s; Add-Content -LiteralPath $report -Value $s -Encoding UTF8 }

Log "AgentHop device test report - $(Get-Date -Format o)"
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
Log "OS: $($os.Caption) $($os.Version) arch=$($os.OSArchitecture)"
Log "PROCESSOR_ARCHITECTURE=$env:PROCESSOR_ARCHITECTURE PROCESSOR_ARCHITEW6432=$env:PROCESSOR_ARCHITEW6432 Is64BitOS=$([Environment]::Is64BitOperatingSystem)"
Log "PowerShell: $($PSVersionTable.PSVersion)"
foreach ($tool in 'sqlite3', 'python', 'warp-cli', 'curl') {
    $c = Get-Command $tool -ErrorAction SilentlyContinue
    Log "$tool`: $(if ($c) { $c.Source } else { 'not on PATH' })"
}

$arch = $env:PROCESSOR_ARCHITECTURE
if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
$exeName = 'agenthop.exe'
if ($arch -eq 'ARM64') {
    if (Test-Path (Join-Path $PSScriptRoot 'agenthop-arm64.exe')) { $exeName = 'agenthop-arm64.exe' }
    elseif (Test-Path (Join-Path $PSScriptRoot 'agenthop-x86.exe')) { $exeName = 'agenthop-x86.exe' }
} elseif (-not [Environment]::Is64BitOperatingSystem) {
    if (Test-Path (Join-Path $PSScriptRoot 'agenthop-x86.exe')) { $exeName = 'agenthop-x86.exe' }
}
$exePath = Join-Path $PSScriptRoot $exeName
Log "Chosen exe: $exeName exists=$(Test-Path $exePath)"
if (-not (Test-Path $exePath)) {
    Log 'ERROR: chosen exe not found next to this script. Extract the full v0.4.1 zip first.'
    return
}

Log ''
Log '===== doctor (this folder, read-only) ====='
& $exePath doctor 2>&1 | ForEach-Object { Log "$_" }
Log "doctor exit=$LASTEXITCODE"

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$testDir = Join-Path $env:TEMP "agenthop-devtest-$stamp"
New-Item -ItemType Directory -Path $testDir -Force | Out-Null
Copy-Item -LiteralPath $exePath -Destination (Join-Path $testDir $exeName) -Force
$conf = @"
listen=127.0.0.1:28180
socks_listen=127.0.0.1:28181
dashboard_listen=127.0.0.1:28182
default_lane=direct
probe=one.one.one.one:443
guard=off
auto_continue=off
hop_cooldown_secs=20
max_hops_per_hour=10
route=*.local>direct
route=*.opencode.ai>warp
route=opencode.ai>warp

[lane.direct]
type=direct

[lane.warp]
type=socks5
addr=127.0.0.1:40000
"@
Set-Content -LiteralPath (Join-Path $testDir 'agenthop.conf') -Value $conf -Encoding ASCII

Push-Location $testDir
Log ''
Log '===== isolated smoke test (ports 28180-28182, guard off) ====='
& ".\$exeName" up 2>&1 | ForEach-Object { Log "$_" }
Log "up exit=$LASTEXITCODE"
& ".\$exeName" status 2>&1 | ForEach-Object { Log "$_" }
if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
    & curl.exe -s --max-time 10 -x http://127.0.0.1:28180 http://www.cloudflare.com/cdn-cgi/trace 2>&1 | ForEach-Object { Log "trace: $_" }
    & curl.exe -s -o NUL -w "https via http proxy => %{http_code}`n" --max-time 15 -x http://127.0.0.1:28180 https://example.com 2>&1 | ForEach-Object { Log "$_" }
    & curl.exe -s -o NUL -w "https via socks5 => %{http_code}`n" --max-time 15 --socks5-hostname 127.0.0.1:28181 https://example.com 2>&1 | ForEach-Object { Log "$_" }
    & curl.exe -s --max-time 5 http://127.0.0.1:28182/api/status 2>&1 | ForEach-Object { Log "dashboard api: $_" }
} else {
    Log 'curl.exe not found on this device (note it in your reply)'
}
& ".\$exeName" down 2>&1 | ForEach-Object { Log "$_" }
Pop-Location

Log ''
Log '===== smoke-test daemon log (last 15 lines) ====='
$logFile = Join-Path $testDir 'data\agenthop.log'
if (Test-Path $logFile) { Get-Content -LiteralPath $logFile -Tail 15 | ForEach-Object { Log "$_" } }
Remove-Item -LiteralPath $testDir -Recurse -Force -ErrorAction SilentlyContinue

Log ''
Log "DONE. Send this file back: $report"

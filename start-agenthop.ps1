$env:AGENTHOP_HOME = Join-Path $PSScriptRoot 'data'
$exe = Join-Path $PSScriptRoot 'agenthop.exe'
& $exe up
& $exe status
Write-Host ''
Write-Host 'AgentHop is running in the background. You can close this window; the daemon keeps running.'
Write-Host 'To stop it later:  .\agenthop.exe down'
Write-Host 'Dashboard:         http://127.0.0.1:18082'
& $exe dashboard

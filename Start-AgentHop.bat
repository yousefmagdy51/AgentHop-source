@echo off
rem AgentHop one-click launcher: starts the daemon and opens the dashboard.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-agenthop.ps1"

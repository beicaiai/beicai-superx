# 重启 DSH：先等一会儿让脚本窗口退出，再杀进程、起新进程
param([int]$Wait = 3)
$ErrorActionPreference = 'SilentlyContinue'
Start-Sleep -Seconds $Wait
Get-Process -Name 'DeepSeek*' | Stop-Process -Force
Start-Sleep -Seconds 2
$exe = Join-Path $env:LOCALAPPDATA 'Programs\DeepSeek Harness\DeepSeek Harness.exe'
if (Test-Path $exe) { Start-Process $exe }

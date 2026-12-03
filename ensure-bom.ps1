# Ensure install.ps1 has a UTF-8 BOM so Windows PowerShell 5.1 parses it as UTF-8.
$ErrorActionPreference = 'Stop'
$p = Join-Path $PSScriptRoot 'install.ps1'
if (-not (Test-Path -LiteralPath $p)) { Write-Host '[X] install.ps1 not found'; exit 1 }
$b = [System.IO.File]::ReadAllBytes($p)
$hasBom = ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)
if ($hasBom) { Write-Host '[OK] encoding ok (UTF-8 BOM present)'; exit 0 }
$txt = [System.Text.Encoding]::UTF8.GetString($b)
[System.IO.File]::WriteAllText($p, $txt, (New-Object System.Text.UTF8Encoding $true))
Write-Host '[OK] fixed: UTF-8 BOM added to install.ps1'
exit 0

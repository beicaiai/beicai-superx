@echo off
setlocal
title Beicai Armor Installer
cd /d "%~dp0"
echo.
echo Installing Beicai Armor...
echo.
rem step 0: ensure install.ps1 has UTF-8 BOM (PowerShell 5.1 needs it for CJK)
"%SystemRoot%/System32/WindowsPowerShell/v1.0/powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0ensure-bom.ps1"
if errorlevel 1 goto done

"%SystemRoot%/System32/WindowsPowerShell/v1.0/powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
if not "%RC%"=="0" echo Installation failed. See the message above.
if not "%RC%"=="0" echo Tip: run ensure-bom.ps1 manually, then install.ps1.
goto done2
:done
set "RC=1"
:done2
if not "%DSH_INSTALL_NO_PAUSE%"=="1" pause
exit /b %RC%
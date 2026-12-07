@echo off
setlocal EnableExtensions
title BLAZAR Portable - Enable Windows Sandbox (NO RESTART)
echo Windows Sandbox is a Windows system component; test files remain on E:.
echo This command DOES NOT reboot Windows or touch the live BLAZAR Bridge.
echo.

rem Require the normal Microsoft UAC administrator token. Never bypass UAC.
fltmc.exe >nul 2>&1
if errorlevel 1 (
  echo ERROR: Administrator approval is required.
  echo Right-click this file and select "Run as administrator".
  pause
  exit /b 5
)

set "BLAZAR_LOG=E:\BLAZAR-Portable-Sandbox-Test\results\dism-enable-sandbox.log"
if not exist "E:\BLAZAR-Portable-Sandbox-Test\results\" (
  echo ERROR: The dedicated E: results folder is missing. Nothing changed.
  pause
  exit /b 6
)

echo Enabling Containers-DisposableClientVM with /NoRestart...
dism.exe /Online /Enable-Feature /FeatureName:Containers-DisposableClientVM /All /NoRestart /LogPath:"%BLAZAR_LOG%"
set "BLAZAR_EXIT=%errorlevel%"
echo.
echo DISM exit code: %BLAZAR_EXIT%
echo Inspect the feature state below. No restart will be initiated.
dism.exe /Online /Get-FeatureInfo /FeatureName:Containers-DisposableClientVM

if "%BLAZAR_EXIT%"=="3010" (
  echo Windows reports a reboot is needed. DO NOT REBOOT for this test.
) else if not "%BLAZAR_EXIT%"=="0" (
  echo Feature enablement failed or needs separate attention.
) else (
  echo Feature enablement returned success. Check whether a reboot is pending.
)
echo.
echo Reply in chat with the final feature state; testing waits until enabled.
pause
exit /b %BLAZAR_EXIT%

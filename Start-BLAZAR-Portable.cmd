@echo off
setlocal
chcp 65001 >nul
set "PYTHONUTF8=1"
set "PYTHONDONTWRITEBYTECODE=1"
cd /d "%~dp0"
where py >nul 2>nul
if not errorlevel 1 (
  py -3 -m portable.bootstrap start %*
) else (
  where python >nul 2>nul
  if errorlevel 1 (
    echo Python 3.11 or newer is required. Install it from python.org, then retry.
    pause
    exit /b 2
  )
  python -m portable.bootstrap start %*
)
if errorlevel 1 (
  echo BLAZAR setup did not finish. See the message above; no system services were changed.
  pause
)
endlocal

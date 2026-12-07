@echo off
setlocal
chcp 65001 >nul
set "PYTHONUTF8=1"
set "PYTHONDONTWRITEBYTECODE=1"
cd /d "%~dp0"
where py >nul 2>nul
if not errorlevel 1 (
  py -3 -m portable.bootstrap repair
) else (
  where python >nul 2>nul
  if errorlevel 1 (
    echo Python 3.11 or newer is required.
    pause
    exit /b 2
  )
  python -m portable.bootstrap repair
)
if errorlevel 1 (
  echo Repair did not finish. Existing installation is preserved where possible.
)
pause
endlocal

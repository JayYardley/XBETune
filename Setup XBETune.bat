@echo off
setlocal
cd /d "%~dp0"
echo.
echo XBETune Suite - first-time setup (Python source edition)
echo.
where py >nul 2>nul
if not errorlevel 1 (
  set "PY=py -3"
) else (
  set "PY=python"
)
%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 (
  echo Python 3.11 or newer is required for this SOURCE edition.
  echo Download Python from https://www.python.org/downloads/
  echo Or use a Windows portable debug EXE from GitHub Actions when available.
  pause
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
  echo Creating local Python environment...
  %PY% -m venv .venv
  if errorlevel 1 (
    echo Could not create the Python environment.
    pause
    exit /b 1
  )
)
echo Installing dependencies into the local environment...
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 goto :failed
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto :failed
".venv\Scripts\python.exe" -m xbetune --help >nul
if errorlevel 1 goto :failed
echo.
echo Setup completed. Double-click Start XBETune.bat to launch the application.
pause
exit /b 0
:failed
echo Setup failed. Verify your internet connection and Python installation.
pause
exit /b 1

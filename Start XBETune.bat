@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo First launch: XBETune Suite needs to set up its Python dependencies.
  call "Setup XBETune.bat"
  if errorlevel 1 exit /b 1
)
".venv\Scripts\python.exe" -m xbetune
if errorlevel 1 (
  echo.
  echo XBETune Suite could not start. Scroll up to see the error.
  echo Try running Setup XBETune.bat again.
  pause
  exit /b 1
)

$ErrorActionPreference = 'Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    py -3.11 -m pip install -r requirements.txt pyinstaller
    py -3.11 -m pytest -q
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed; refusing to package debug build' }
    py -3.11 -m PyInstaller --noconfirm --clean --onedir --windowed --name XBETune-Debug --collect-data xbetune --collect-binaries xbetune --hidden-import capstone tools/launch_gui.py
    if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed' }
    Compress-Archive -Path dist/XBETune-Debug -DestinationPath dist/XBETune-Debug-windows-x64.zip -Force
    Write-Host 'Debug package: dist/XBETune-Debug-windows-x64.zip'
} finally { Pop-Location }

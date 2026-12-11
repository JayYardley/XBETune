$ErrorActionPreference = 'Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    # CI generates this artifact from the exact checked-out runtime source.
    # Local Windows packaging is explicit: supply the matching CI bundle
    # or build it in a Linux checkout with python -m xbetune.runtime_payload_bundle.
    py -3.11 -c "from xbetune.runtime_payload_bundle import BUNDLE, SOURCE, ENTRIES, load; [load(BUNDLE,e,0x20100,source=SOURCE) for e in ENTRIES]"
    if ($LASTEXITCODE -ne 0) { throw 'Missing or invalid runtime_payloads.json; generate or copy the matching CI payload bundle into xbetune before packaging' }
    py -3.11 -m pip install -r requirements.txt pyinstaller
    $helper = Join-Path (Get-Location).Path 'build/xploder'
    ./scripts/build-xploder.ps1 -OutputDirectory $helper
    $env:XBETUNE_TEST_XPLODER = Join-Path $helper 'XboxImageXploder.exe'
    $symbols = Join-Path (Get-Location).Path 'build/xbsym'
    ./scripts/build-xbsym.ps1 -OutputDirectory $symbols
    Copy-Item "$symbols/xbsym.exe" xbetune/bin/xbsym.exe -Force
    py -3.11 -m pytest -q
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed; refusing to package debug build' }
    py -3.11 -m PyInstaller --noconfirm --clean --onedir --windowed --name XBETune-Debug --version-file scripts/windows-version/XBETune-Debug.txt --collect-data xbetune --collect-binaries xbetune --hidden-import capstone tools/launch_gui.py
    if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed' }
    py -3.11 -m PyInstaller --noconfirm --onedir --windowed --name diag-overlay-patcher --version-file scripts/windows-version/diag-overlay-patcher.txt --collect-data xbetune --collect-binaries xbetune --hidden-import capstone tools/launch_diag_overlay.py
    if ($LASTEXITCODE -ne 0) { throw 'Standalone PyInstaller failed' }
    py -3.11 -m PyInstaller --noconfirm --onedir --windowed --name xbetune-ini-editor --version-file scripts/windows-version/xbetune-ini-editor.txt --collect-data xbetune tools/launch_ini_editor.py
    if ($LASTEXITCODE -ne 0) { throw 'INI editor build failed' }
    Copy-Item docs/README-INI-EDITOR.txt dist/xbetune-ini-editor/README.txt
    Copy-Item docs/THIRD-PARTY-NOTICES.md dist/xbetune-ini-editor/THIRD-PARTY-NOTICES.md
    foreach ($folder in @('dist/diag-overlay-patcher','dist/XBETune-Debug')) {
        New-Item -ItemType Directory -Force (Join-Path $folder 'tools') | Out-Null
        Copy-Item $helper (Join-Path $folder 'tools/XboxImageXploder') -Recurse -Force
        Copy-Item $symbols (Join-Path $folder 'tools/XbSymbolDatabase') -Recurse -Force
        Copy-Item docs/THIRD-PARTY-NOTICES.md (Join-Path $folder 'THIRD-PARTY-NOTICES.md')
    }
    Copy-Item docs/README-DIAG-OVERLAY.txt dist/diag-overlay-patcher/README.txt
    Copy-Item docs/README-DEBUG.txt dist/XBETune-Debug/README-DEBUG.txt -Force
    Copy-Item docs/TESTING.md dist/XBETune-Debug/TESTING.md -Force
    # Local packages can contain uncommitted edits. Never label them CI builds.
    $commit = (git rev-parse HEAD 2>$null)
    if ($LASTEXITCODE -ne 0 -or !$commit) { $commit = 'unknown' }
    py -3.11 -m xbetune.build_identity --output dist/XBETune-Debug/BUILD-IDENTITY.json --commit $commit --local
    if ($LASTEXITCODE -ne 0) { throw 'Build identity generation failed' }
    py -3.11 scripts/package_portable.py --split dist
    if ($LASTEXITCODE -ne 0) { throw 'Separate portable ZIPs failed validation' }
    Write-Host 'Debug package: dist/XBETune-Debug-windows-x64.zip'
} finally { Pop-Location }

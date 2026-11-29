# XBETune — Original Xbox Graphics Workbench

Native Python/PySide6 application for original Xbox XBE video analysis, evidence-based patching, and patch archaeology.

## Project status

Repository initialized for source-controlled development and GitHub Actions debug releases. The current application is based on the existing v0.5.0 archive and retains the v0.6.0 Halo 2 patch-archaeology features. The source tree is not yet committed to GitHub; the debug workflow will be usable once the application sources (`xbetune/`, `tests/`, `tools/` and `requirements.txt`) have been imported.

## Debug-build design

- Python 3.11; Capstone, NumPy, Pillow, PySide6 and pytest.
- Run tests on Linux and Windows with offscreen Qt.
- Build a portable Windows x64 `XBETune-Debug.exe` through PyInstaller (one directory; not one-file).
- Upload an Actions artifact on successful runs.
- Publish a GitHub prerelease **only** when manually dispatched with a valid tag such as `v0.6.1-debug.1`.
- Never include commercial game XBEs, patches, personal KB files, or user saves in release assets.

## Safety

Analysis is non-destructive. Patches must be backed by verified bytes, dependencies, rollback journals and explicit user selection. A patch being applied to a file is not evidence that it boots or renders correctly on original Xbox hardware.
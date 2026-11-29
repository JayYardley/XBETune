# XBETune — Original Xbox Graphics Workbench

Native Python/PySide6 workbench for analyzing video/rendering code in Original Xbox XBE files, inspecting reference patches, and preparing evidence-based test patches.

## Guided UX update: v0.6.2

The updated source package adds a simpler user flow:

1. **Home:** open an XBE; see progress and plain-language results, including the strongest findings.
2. **Patch setup:** choose 720×480, 1280×720, or experimental 1920×1080, and select stock 64 MB or upgraded 128 MB hardware.
3. **Review & save:** inspect proposed byte-level changes, evidence ratings, dependencies and a memory warning. The GUI refuses to overwrite the original or an existing destination.
4. **Test:** report Works/Broken only after running on original Xbox hardware or xemu.
5. **Advanced research:** opt in to the detailed patch planner, function explorer, hex, textures, graphs, knowledge history and scan timings.

Static analysis does not establish that an in-game patch works, and 720p is not guaranteed on 64 MB hardware.

## Current repository state

The repository includes the debug-build workflow and source-import helper, but **the application source tree has not yet been imported here**. The complete v0.6.2 source package is provided separately in ChatGPT. A standalone Windows debug executable has **not** been built or released.

To import an extracted v0.6.2 package from Windows with Git credentials configured:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\import-source.ps1
```

The helper clones the current branch, allowlists application files, and pushes a normal commit. It does not force-push or import XBE game dumps, private JMP patches, or user knowledge bases.

Once source is imported, pushing a code change triggers `.github/workflows/debug-build.yml` to run Linux and Windows tests before generating a portable Windows x64 debug artifact. Optional debug tags must match e.g. `v0.6.2-debug.1`. The build has not yet been verified.

## Running the source edition

Windows: double-click **Start XBETune.bat** (runs first-time **Setup XBETune.bat** when needed). Requires Python 3.11+ and internet for the first install.

Or install manually:

```powershell
python -m pip install -r requirements.txt
python -m xbetune
```

## Principles

- Never patch an original XBE in place in the guided GUI.
- Separate observed binary structure, heuristic inference and real in-game confirmation.
- Maintain original hashes, rollback journals, KB event history and patch dependencies.
- Use stock 64 MB RAM as the safe hardware default.
- Do not include commercial XBE or asset files in code or release artifacts.

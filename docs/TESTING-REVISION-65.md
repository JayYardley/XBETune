# XBETune development revision 65 — hardware test candidate

This is a Windows debug test build, not a claim of complete HD patching. Download the ZIP from a successful workflow or matching prerelease, extract the entire directory, launch XBETune-Debug.exe. Keep the original game unmodified. Confirm the workflow has passed Linux, i386 payload and Windows package/smoke tests. Use the specific commit/revision rather than the historical Beta 11.2 application version.

## First session

1. Choose a complete original extracted game folder (all executable and data files). Use a separate test destination. ISO/CCI tooling is optional.
2. Confirm actual console RAM, CPU, video cable, region, BIOS and test environment; select unknown where appropriate. Enable 720p on compatible hardware. Confirm the original runs.
3. Choose Patch this game. Test the generated copy without optional injected overlay first. Do not install it over the original. Record the result using the guided workflow.
4. For a working test, inspect title/menu, gameplay, camera/input/HUD, loading/level transition, FMV, and save/reload. Compare the same scene to original. A 720p output signal alone cannot establish internal raster size.
5. If it fails, record black screen/freeze/crash/slow/FMV/distorted/HUD/unchanged detail, signal, audio and failure stage. Let XBETune select a different candidate. Export the session report; keep local journals and manifests. Never publish commercial XBEs, firmware, raw pointers or private SDK files.
6. Optional reviewed overlay/heartbeat and diagnostics are separate test copies. Keep the working uninstrumented version. Use only supported debug monitor and scoped mailbox. The guarded ledger invalidates accounting at a reset; capture before transition or restart original. Do not infer free RAM from release returns.
7. xemu: supply your own BIOS/MCPX; tool-managed emulator and HDD image where supported. Emulator results are not physical verification.

## What this build can test

- Native-oriented linked display+viewport changes, including recognized automatic depth and narrow MSAA cases.
- Independent checked projection ratio sibling where one directly related unshared 4:3 ratio is recognized.
- Recognized SD compositor conversion: original scene texture, viewport, paired depth, output viewport and texel mapping.
- Native memory recovery; after a failed native compositor, fixed enhanced internal 1152x648, 1024x576, 960x540 with 720p output. These are higher-detail hypotheses, not dynamic resolution or native 720p. Explicit unchanged-SD scaling stays last and opt-in.
- Multi-XBE inventory and scoped test bundles, optional diagnostics, nominal memory and tile models.

## Not ready / do not claim

Universal native redirection for unknown engines, live adaptive resolution, independently verified hybrid scene/UI, complete effective GPU state restoration, physical tile assignment/compression changes, general resource recreation, automatic instrumentation on every patch, physical scanout or game coverage. No CI test demonstrates that a retail game boots. Known credits are retained. The engineering guide controls future work.

Start with a complete simpler progressive game, then a multi-XBE game, then Steel Battalion or other complicated rendering/FMVs. Compare actual screenshots and gameplay, not only an output-resolution label. If no defensible candidate is produced, submit the no-patch report instead of forcing arbitrary edits.

# XBETune Beta 10

Portable Windows x64 prerelease. Extract the entire ZIP and run XBETune-Debug.exe; no separate Python installation is required.

## Highlights
- Beginner-friendly Home patching workflow: exact supported revisions can be patched immediately; other revisions require analysis and preflighted candidates.
- Xbox HD Patcher integration: 13 executable-revision definitions across eight games, **by [Mulzoffh](https://github.com/mulzoffh/xbox-hd-patcher)**, integrated with permission. Original option descriptions, hashes and attribution retained.
- Structured failure and no-patch reporting, local report history, optional public GitHub submission and shared report dashboard.
- Exact-revision and hardware-specific recommendations using local and refreshed community reports.
- Baseline-first automatic xemu retesting, dependency-safe reduction and memory-saving alternatives.
- Runtime graphics stage counters and supported one-argument HRESULT probes with hash-bound diagnostic samples via compatible XBDM.
- Automatic system-language detection, manual override and 18 language selections; translation coverage varies, with English fallback.
- Disc-media dependency checks before packing and unattended testing; tools manager for xemu and disc tooling.

## How to test
Open an original XBE, select **Patch this game**, save a separate executable, then use Test Lab to test and report results. Keep the original game files. For a black screen, record whether the original works, when the problem occurs, whether audio is audible and the actual hardware configuration.

[Shared test report inbox](https://github.com/JayYardley/XBETune/issues?q=is%3Aissue+%22%5BTest+report%5D%22)

## Known limitations
This is an unsigned beta, not a guarantee of successful patching. Generated candidates and runtime instrumentation are experimental; CI checks tests and Windows application startup, not retail gameplay or physical Xbox compatibility. Emulator surface events do not prove native 720p. Unsupported executable revisions may have no usable patch. Live diagnostics require a compatible debug monitor and verified probe placement/ABI. Advanced UI translation and Arabic right-to-left layout are incomplete. No copyrighted game executable, BIOS or private correspondence is included. Public reporting is opt-in.

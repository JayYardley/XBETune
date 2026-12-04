# XBETune Beta 11 — Windows x64

**Portable Windows prerelease.** Extract the entire ZIP, then run XBETune-Debug.exe. No separate Python installation is needed. SHA256SUMS.txt verifies the downloaded ZIP. Keep the entire extracted directory together.

## Changes since Beta 10

- Baseline-first automatic game testing with resumable sessions, generated candidates when catalog patches are unavailable, isolated outputs, exact revision/hardware checks, bounded retests and structured failure reports.
- Complete-game preparation from supported media; optional verified FTP transfer to a separate Xbox directory. No automatic launch or overwrite of original files.
- Expanded memory analysis: allocation and lifetime recognition, arena sizing, physical-page observations, high-water and pressure diagnostics, guided recovery hypotheses and combined HD experiments.
- Structured failure diagnosis, matched diagnostic retests, cross-revision structural evidence, developer dashboard and prioritized investigation recommendations. Reports remain local unless explicitly shared.
- Experimental frame-pacing analysis, presentation and simulation call counters, short-window consistency, finite timestamp telemetry and allocation correlation; guarded combined HD/pacing tests.
- Internal-resolution feasibility, same-function and bounded helper resource tracking, viewport and surface dependencies, existing scale-call recognition and isolated scale-argument experiments.

## Suggested first test

1. Back up original game files and saves. Use a complete game directory if possible.
2. Open Automatic game testing, enter the actual Xbox hardware profile and test the original game.
3. Follow the generated test instructions; preserve working outputs.
4. Record the result even if the test produces a black screen, no improvement or no patch. Include the stage and symptoms. Use optional Share report if you are comfortable submitting the previewed diagnostic details.
5. Reopen the application and confirm your session resumes. Use advanced research tools only for supported diagnostics or explicitly reviewed experiments.

## Important limitations

This is an unsigned experimental beta, not a universally working HD patch generator. CI verifies software behavior and portable application startup; original Xbox gameplay, native resolution, displayed FPS and memory savings require independent hardware testing. Call counts and timestamp intervals are not displayed FPS. Scaling API factors are not proven internal resolution ratios. Dynamic runtime scaling and automatic game-speed compensation are incomplete. The optional XbSymbolDatabase helper is not included; symbol-dependent advanced features may be unavailable without it. Debug monitor diagnostics require compatible Xbox software, expert placement review and isolated copies. Some diagnostic steps still require manual game-copy preparation and hardware tests. No game binaries or BIOS files are included.

[Report inbox](https://github.com/JayYardley/XBETune/issues?q=is%3Aissue+%22%5BTest+report%5D%22) · [Developer status](DEV-STATUS.md) · [Beta 10 notes](BETA-10.md)

Xbox HD Patcher definitions by [Mulzoffh](https://github.com/mulzoffh/xbox-hd-patcher), integrated with permission.

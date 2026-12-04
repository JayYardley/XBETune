# Whole-game coverage and unattended xemu observations

## Purpose

Original Xbox games often have multiple `.xbe` executables: `default.xbe`, menu
executables, alternate players, bonus programs and executables launched from
subfolders. A standalone XBE is **not** necessarily a self-contained game.

**XBETune now records all XBEs in the game media** and attempts each parseable
one when the user explicitly starts the game-wide xemu sweep. Nothing is
silently skipped just because its name is not `default.xbe`.

## Inputs

| Source | Treatment | Prerequisites |
| --- | --- | --- |
| Extracted folder | Recursively enumerate all XBEs and assets | None for inventory; xdvdfs for emulator tests |
| `.iso` / `.xiso` | Extract once into temporary storage, enumerate all XBEs | User-selected `xdvdfs` |
| `.cci` (including split sets recognized by converter) | Convert to temp ISO, extract once, enumerate all XBEs | User-selected `xverter` CLI and `xdvdfs` |
| Individual `.xbe` | Keep existing single-XBE analysis | It may require other XBEs/maps/assets, so boot testing needs more context |

`xverter convert "Game.cci" -o game.iso` is the external converter interface.
XBETune does not try to treat compressed CCI as raw ISO. Neither converter nor
xemu is downloaded or bundled automatically.

## Recognizing executable-to-executable relationships

XBE filename/path literals are scanned in ASCII and UTF-16LE. If a filename is
present in the game, the inventory connects the **possible** relationship;
missing and ambiguous matches are flagged. If an executable references such a
string address with a `push`/`mov` and a nearby `call`, the report records a
**possible** code site. A literal or nearby call is not proof of a call to
`XLaunchNewImage` and dynamic path construction may elude static inspection.

Only a resolved launch API call with verified arguments, or a runtime guest
trace, establishes actual executable launching. These future evidence levels
must not be substituted by a filename string match.

## How an unattended sweep works

1. Read the full source and inventory all XBEs (including nested ones).
2. Copy the complete extracted game into **one** temporary working directory.
3. For each parseable XBE, build a separate temporary ISO. For secondary XBEs,
   temporarily substitute that executable for root `default.xbe` in the staged
   game only; preserve all other assets.
4. Read the XBE back out of the packed ISO and verify SHA-256 before testing it.
5. Start an independent `xemu` process with `-snapshot` and a bounded runtime.
6. Opt-in `-display none` plus QEMU/NV2A tracing; observe render-target clip
   rectangles and render-to-texture dimensions if this xemu build emits them.
7. Report each attempt, launch context, missing references, trace observations,
   errors, and cases without sufficient evidence.

An alternate XBE substituted into root `default.xbe` might **not** reproduce its
real launcher's arguments, initialization, save data or expected working path.
That is an exploratory boot **attempt**, not proof that the game is broken.
`xemu` running for N seconds doesn't prove the game reached gameplay.

## Interpreting NV2A trace events

Xemu's QEMU trace event list includes `nv2a_pgraph_surface_target` and
`nv2a_pgraph_surface_render_to_texture`. These report surface *clip rectangles*
and some texture sizes. Their presence does not establish that the **main 3D
scene** was rasterized at that resolution, or that it displays sharper detail.

A 1280×720 clip can be an offscreen pass, a scale target, or an upscaled 480p
scene. Even a 1280×720 render-to-texture operation is not proof of a native 720p
rendering path. Trace absence in a display-less run is **inconclusive**, not a
rendering or boot failure. Not all xemu builds expose the same tracing features.

Before promoting a candidate, corroborate main-scene render-target allocation,
actual D3D/NV2A draw activity, projection and image quality, game boot and a
repeatable gameplay scene, ideally on real hardware as well.

## Usage

The Home screen contains **Whole game / ISO / CCI…**, and the 720p Test Lab has
**Game coverage & unattended checks…**. First inventory; then review missing
executables before approving a separate sweep. Runs happen in a background
worker with a stop-after-current-test option and a JSON report.

CLI inventory:

```console
python -m xbetune game-coverage "C:\Games\Example"
python -m xbetune game-coverage "C:\Games\Example.cci" --xdvdfs "C:\Tools\xdvdfs.exe" --cci-converter "C:\Tools\xverter.exe" --out coverage.json
```

CLI unattended whole-game sweep (may require many GiB and several minutes):

```console
python -m xbetune game-coverage "C:\Games\Example.iso" --xdvdfs "C:\Tools\xdvdfs.exe" --xemu "C:\Emulators\xemu.exe" --run-all --seconds 25 --out observations.json
```

Use `--windowed` if the installed xemu/graphics driver fails to produce GPU
traces in `-display none` mode. Tests are capped at 300 seconds per XBE.

## Outstanding limitations and research

- Runtime XBE-to-XBE transition tracing and automatic game-menu navigation are
  not implemented; static filename edges are not enough to prove launch order.
- No ability to prove native-resolution quality from stock xemu trace alone;
  an instrumented draw-call/scene-target observer or debug GDB probes would be
  needed, together with a controlled baseline scene.
- Some executables need DLC installed on the emulated hard disk, a save game,
  precise launch parameters, a title update or another device/BIOS. These must
  remain marked incomplete/inconclusive rather than scored as failed 720p.
- Neither xemu, xdvdfs nor xverter is bundled. Their toolchain behavior needs
  Windows and real-game validation.
- This experimental runner launches a fresh xemu process per executable; it
  does not automatically identify when gameplay becomes interactive.

Sources: https://xemu.app/docs/cli/ ,
https://xemu.app/docs/dev/debug/guest/ ,
https://github.com/xemu-project/xemu/blob/master/hw/xbox/nv2a/trace-events ,
https://github.com/blank-query/xverter

## Headless host readiness (new)

`python -m xbetune xemu-preflight --xemu /path/to/xemu --xdvdfs /path/to/xdvdfs --mcpx /path/to/mcpx --bios /path/to/bios --hdd /path/to/hdd` reports executable availability, file presence/size, display and virtual display helpers, GPU render nodes and KVM accessibility without launching tools or exposing firmware paths. Omit flags to inspect PATH and report missing firmware inputs. Presence is not a verified boot. A dedicated persistent Linux runner with legitimate user-supplied dumps and complete game media is still required; do not store game/firmware in public GitHub, CI artifacts or logs. Prefer an isolated HDD snapshot and virtual display/software rendering when display-less mode is inconclusive. No emulator installation or remote runner is implied by preflight.

## Isolated Linux runner and binary smoke

The `Linux xemu binary smoke` workflow downloads the official pinned v0.8.139 debug AppImage, verifies SHA-256 and invokes its version command under Xvfb/software rendering. It needs no BIOS and cannot establish a boot. A real private-media run uses `python -m xbetune xemu-isolated --xemu /path/to/xemu --mcpx /private/mcpx.bin --bios /private/bios.bin --hdd /private/hdd.qcow2 --iso /private/game.iso --seconds 30 --out observation.json`. The caller provides a runnable installed/extracted xemu executable, valid private media and firmware, Xvfb and graphics dependencies. The runner uses a temporary config, EEPROM copy, snapshot, software graphics, bounded log, and process-group cleanup; no raw logs, firmware or game data are uploaded. The result is surface evidence only. A trusted persistent machine is still required for live tests; do not attach a private-media self-hosted runner to untrusted public PR jobs. See https://xemu.app/docs/cli/ and https://xemu.app/docs/getting-started/.

The pinned Linux xemu binary smoke workflow 47307282461 completed successfully. This proves official xemu executable invocation with Xvfb, not Xbox guest boot. A full isolated run still needs user-supplied valid MCPX boot ROM, BIOS flash image, HDD image and a complete ISO/XISO (plus optional EEPROM); these stay outside the repository. A lone XBE is not a complete game image.

The binary smoke now retains the already hash-verified official AppImage as a short-lived CI artifact for potential transfer to a restricted execution environment. No firmware, HDD, commercial game media or raw guest logs are part of that artifact.

## Public asset transfer

The GitHub artifact download connector successfully transferred the verified xemu debug AppImage into the restricted Linux working container. A local Xvfb invocation returned xemu 0.8.139, QEMU 10.2.0 and Mesa llvmpipe OpenGL 4.5; both selected NV2A trace event names appeared in `-trace help`. This is actual host invocation, not guest boot. The homebrew fixture workflow compiled the original runtime probe and packed a 704 KiB XISO; its artifact hashes matched on transfer. The additional public test-assets workflow retrieves the official preformatted open-source-dashboard HDD and pinned Linux xdvdfs archive. HDD upstream SHA-256 is verified; xdvdfs has no published release digest, so its pinned archive size and transfer hash are not independent authenticity checks. No BIOS/MCPX, private HDD, EEPROM or commercial game data is downloaded or uploaded. Guest boot requires the user's own compatible firmware dumps.

## Real guest verification — 2026-12-04

The original test XISO successfully booted and displayed `XBT_PROBE_RESULT: PASS` for all three configuration checks at 64 MB in xemu. The first attempt remained paused at the welcome screen despite valid machine files; explicitly setting `[general] show_welcome=false`, specifying `dvd_path` in `[sys.files]`, and isolating the configuration allowed unattended startup. `xemu-isolated` now writes these settings, disables update checks, copies firmware into temporary private storage, handles AppImage extraction, polls read-only QMP guest run state, and optionally saves an actual Xvfb screenshot (`--screenshot new.png`). `--ram 64|128` chooses the guest memory profile. A running QMP CPU or graphics trace does not by itself verify game boot. The controlled fixture was verified visually, and its backing HDD remained unchanged; see `fixtures/xemu/guest-observation-2026-12-04.json`. Automated interpretation of arbitrary game screenshots and runtime launch tracing remain outstanding. The corrected runner's regression build is separate from the manual successful guest invocation.

### Guest image sampling

A live root-disc probe verified that xemu HMP virtual-memory reads can resolve the Xbox kernel PE32 export directory at its normal mapped base and read the counted `XeImageFileName` (ordinal 326): `\\Device\\CdRom0\\default.xbe`. The new `guest_observer` validates PE/XBE signatures, export bounds, pointer/string limits and a second sample of the counted descriptor. The isolated runner polls this through a private Unix QMP socket and records changes in game-relative disc paths, with timestamps; non-disc names are redacted to hashes. This observes loaded image names, not instruction-level launch causality, gameplay or boot success. Brief transitions can be missed and reboots may yield inconclusive samples. Static coverage also resolves native CD-ROM LaunchDataPage semicolon paths without basename substitution.

### Whole-disc original/candidate comparison

`python -m xbetune xemu-compare --baseline original.iso --candidate patched.iso --xdvdfs /path/to/xdvdfs --xemu /path/to/xemu --mcpx /private/mcpx.bin --bios /private/bios.bin --hdd /private/hdd.qcow2 --ram 64 --seconds 45 --out comparison.json` inventories both complete discs and compares exact relative-path/XBE SHA-256 identities, observes both in separate isolated snapshots with matching hardware settings, compares observed loaded-image names and checks original disc/candidate/HDD hashes after each test. Optional `--screenshots` accepts a private existing directory for two separate captures. No root substitution, no automatic compatibility promotion, no inference of native scene quality. This is CLI infrastructure, not yet connected to automatic GUI session scoring. In the actual six-case controlled guest matrix, the prototype observer confirmed the three-XBE transition and independent guest dwords; exact results are in `fixtures/guest_matrix/observation-2026-12-04.json`. Cold boot startup animation can occupy much of a short software-rendered sample, even if the XBE header/name is already mapped. Treat incomplete windows as inconclusive, not failures.

Expanded NV2A traces collect target/create/match/transfer observations and bounded per-address shape groups. Linear transfer range union is across the sampled window, not live peak memory, and no savings/native resolution claim follows. Unknown/swizzled geometry is not assigned a byte footprint. Both isolated and legacy runners use bounded tail reads; the isolated report explicitly marks truncation. The pinned xemu source defines these event formats; future versions may require updated parsers.

Actual xemu 0.8.139 guest traces from the relocated fixture showed that target/create/match events use `ln`, transfer events use `lin`, and match events omit the comma after AA. Normalize these verified variants; invalidation counts describe host bindings, not guest frees. The controlled fixture had 17 sampled GPU addresses and a union of 23,445,504 bytes of linear transfer ranges across its baseline/relocated-enabled windows (private trace inspection). This includes boot and title display, not live game memory or recoverable RAM. Regression samples reproduce the observed event syntax.

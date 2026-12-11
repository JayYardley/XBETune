# XBETune Suite

**Formerly XBETune.** The Suite includes the automatic game patcher, diagnostic overlay patcher and INI editor. The native C++20 replacement is under development in `native/`; established updater and on-console file identifiers remain compatible.

## Special thanks and acknowledgements

XBETune Suite gratefully acknowledges two important contributions to original Xbox research and tooling:

- **[mulzoffh](https://github.com/mulzoffh)** — for their extensive research with [Xbox HD Patcher](https://github.com/mulzoffh/xbox-hd-patcher), which informs XBETune Suite's graphics analysis and patching.
- **[Grimdoomer](https://github.com/grimdoomer)** — for [XboxImageXploder](https://github.com/grimdoomer/XboxImageXploder), the external XBE section-expansion tool used by XBETune Suite's shared patch workspace.

These acknowledgements are permanent and must remain visible in the application and README in every future revision. Original authorship remains with the respective creators.

## Revision 217 — clearer guided testing

The default desktop window now follows **Choose game → Prepare → Test → Results**.
One main action leads each page, with consistent dark and light themes, readable
small-window layouts, and optional technical details. Start with **Choose game
folder…**, confirm your Xbox or emulator, then select **Check my game**.

Prepared tests separate copying files from playing the game and recording what
you observed. **Finish testing later** keeps the exact pending test without
creating a success or failure. Results count actual saved reports, and sharing
is an explicit optional action. Memory and performance preparation still precede
eligible HD experiments; this interface update does not change patch eligibility.

XBETune Companion remains part of the Suite workflow. This desktop screen does
not yet establish its live network session; manual Xbox testing and optional xemu
testing remain available. An FTP transfer is not a Companion connection or a
successful game test. See [the current interface and interaction rules](docs/BEGINNER-EXPERIENCE.md)
and [the testing checklist](docs/TESTING.md).

![Revision 217 home screen, rendered from the actual application](docs/previews/workflow-home-dark.png)

**Connected-console discovery (post-217 development):** **Find Xbox
automatically…** checks the PC's eligible private networks, including the
usual `192.168.137.x` Internet Connection Sharing link, without asking the
user to select a network adapter. Discovery is read-only and still requires
an Xbox dashboard FTP service; manual address entry remains supported.
It does not establish Companion telemetry or verify that a game ran.
See [the network selection and limits](docs/BEGINNER-EXPERIENCE.md#post-217-local-discovery-checkpoint--desktop-network-selection).

### Companion XBC1 development interoperability

Suite now includes an **advanced-only, explicitly approved local XBC1
telemetry receiver** and an XBD1 discovery codec with a separate,
opt-in **guest-announcement UDP research listener**
for [XBETune Companion](https://github.com/JayYardley/XBETune-Companion).
The test receiver has strict HMAC/ACK and bounded source-IP, session, title,
timeout and frame policies. Use **Settings → Advanced tools → Companion live
telemetry (research)…** with credentials from an already prepared authored
Companion network experiment. It is not automatic pairing, encrypted transport,
a retail-game hook or a verified running XBE. Research-only authored Xbox UDP discovery has been implemented independently
in Companion; ordinary retail games do not announce, and automatic pairing
is not available. No new FTP dependency or XBDM requirement was added.
Research users can also annotate scenes during a validated XBC1 receive run and
explicitly export a bounded, local, **unattributed** memory/frame-time timeline.
These annotations are not automatic gameplay detection and cannot authorize
an optimisation, source-to-candidate comparison or Xbox transfer.
See [protocol, tests, status and limits](docs/COMPANION-XBC1-INTEGRATION.md).

**Companion loader-entry safety qualification:** From a prepared test,
Suite can now automatically inspect every sibling/nested XBE and build
isolated 8 KiB RX/RW entry-only research copies when the original loader,
empty expansion and exact rollback all verify. This never touches the
active patch/game, sends network telemetry, or auto-transfers; blocked
members remain unchanged, with source-specific reasons and a safe manual
overlay/INI path. If the current selected test contains a complete
verified game folder, an additional isolated research copy preserves
every asset and original nested file path while substituting only
eligible entry-control XBEs. For xemu experiments, the optional managed
xdvdfs step packages that **entire** game tree into a research XISO
and independently unpacks/rechecks every file; a failed, incomplete
or unverified disc is deleted. No emulator/gameplay validation is
inferred from the disc. Incremental output never pretends to be
a complete game or creates an XBE-only disc. The same package emits native 100-byte per-XBE boot
identity expectations for later **separately qualified** XBI1 sender
tests. If entry-only copies were prepared, the Companion research
listener now checks the *entry candidate* SHA-256 and complete relative
path—not the previous unmodified XBE hash. It excludes blocked
executables and still cannot receive live telemetry from a dormant
entry marker without a separately qualified guest sender.
Static preparation does not prove boot, INI use, measured RAM
cost, retail attachment or 720p. See
[entry qualification and rollback](docs/COMPANION-ENTRY-QUALIFICATION.md).

**Boot-bound video research (XVD1):** After a successful XBI1
handshake, the same advanced Suite receiver now accepts HMAC-signed
XVD1 guest video snapshots alongside XBC1 telemetry. Game internal
render resolution, console scanout, verified-source AA states,
producer-reported game frames and Swap frequency are always separate;
external monitor state remains unknown. The new message cannot
auto-authorize 720p or memory optimisations and normal users never
need networking. See [authenticated video formats and expiry
rules](docs/COMPANION-XVD1-VIDEO-LINK.md).

**Boot-bound Companion research (XBI1):** A separate HMAC-protected
per-boot identity prelude now binds a producer declaration to the exact
prepared sibling/nested XBE path, file SHA-256 and optional INI digest.
Suite has an advanced, explicitly started research receiver that
refuses legacy telemetry without a fresh identity handshake. This is
not secure Xbox pairing, retail attachment, independent loaded-code
attestation or permission to automate patch choices. Ordinary
manual/FTP/overlay testing never requires Companion. See
[boot identity scope and test instructions](docs/COMPANION-XBI1-BOOT-IDENTITY.md).

**Multi-XBE running-file checks:** Optional read-only debug-capable Xbox
verification now distinguishes a matching launcher from the matching
patched sibling or nested gameplay XBE, using exact paths and bounded
file readback. No debugger is required for ordinary Xbox tests, and
evidence never promotes an XBC1 capture into verified gameplay or
configuration loading. See [multi-XBE runtime evidence and safety
limits](docs/MULTI-XBE-RUNTIME-EVIDENCE.md).

## Revision 216 — preceding FMV memory-first development preview

The preceding Windows debug prerelease introduced optional automatic movie texture
and lifecycle diagnostics, a narrowly gated original-resolution FMV format
experiment, matched native memory captures and compatibility-gated native
720p composition. These are experimental paths, not verified commercial-game
compatibility or measured physical RAM recovery. See
[Revision 216 testing instructions](docs/TESTING.md#revision-216--fmv-memory-first-testing).
The separate XBETune | Companion project is not required for the ordinary
workflow and is not bundled by this change.

## Automatic game testing

**Choose game → Prepare → Test → Results.** XBETune Suite selects the next eligible experiment, saves reports and remembers the session across restarts. **Check my game** starts preparation; it does not record a successful boot. Select a complete extracted game folder, or a supported disc image with the required tools installed; selecting only an XBE does not produce a complete game. Original files are never overwritten. If XBETune Suite cannot generate a defensible patch, it explains the next step and records the outcome. The research workbench is available through **Settings → Advanced tools → Expert mode**. Optional public report drafts open in the user's browser; actual posting requires confirmation.

---

## Portable Windows builds

**Windows users:** Download a portable ZIP from [GitHub Releases](https://github.com/JayYardley/XBETune/releases), or the matching successful [development workflow](https://github.com/JayYardley/XBETune/actions/workflows/debug-build.yml), extract all files and run `XBETune-Debug/XBETune-Debug.exe`. Check `BUILD-IDENTITY.json` for the exact development revision and commit; a development change is not necessarily in the latest release. The standalone overlay patcher and INI editor have separate ZIPs and independent in-app updates. **Settings → Update now** opens application updates. No separate Python installation is required for the portable build. See the [reporting inbox](https://github.com/JayYardley/XBETune/issues?q=is%3Aissue+%22%5BTest+report%5D%22) or historical [Beta 11.2 hotfix notes](docs/BETA-11.2.md).

---

## Visual usage guide

- [Interactive HTML guide](docs/XBETune-Usage-Guide.html) — download the raw HTML and open in a browser.
- [Printable PDF guide](docs/XBETune-Usage-Guide.pdf) — generated from the same HTML by the documentation workflow.

Both cover the revision 78 guided testing workflow, not verified hardware compatibility. For revision 80 changed-file deployment and simplified controls, see [current testing instructions](docs/TESTING.md#revision-80--incremental-physical-xbox-testing). The schematic screens describe revision 78; the PDF and HTML include the release download and current testing limits.

## Current development — hardware testing

Use the [current testing checklist](docs/TESTING.md) with a successful Windows debug artifact/prerelease. The package contains its exact CI commit and development revision in BUILD-IDENTITY.json. The historical Beta 11.2 version label is unchanged. Native, adaptive and hybrid experiments are not universal game compatibility; CI is not physical Xbox verification.

## Mandatory executable-scope check

Automatic preparation now inventories every XBE in complete media and records a local `executable-scope.json` with relative paths, hashes and potential launch relationships. Loose launchers recommend complete media without blocking. Missing XBE references are advisory. Multi-XBE titles consider every available executable and create a combined test copy with eligible patches at original paths. Individual refinement and normal launch-flow validation remain outstanding. Static references may be unused, debug-only or dynamically constructed; they do not prove a runtime launch.

## Whole-game xemu coverage (new experimental capability)

**Home → Whole game / ISO / CCI…** or **720p Lab → Game coverage & unattended checks…** now inventories **every** `.xbe` in complete game media, not just `default.xbe`. It maps embedded references to other XBEs (with confidence labels), reports missing targets, and optionally attempts each executable in an isolated temporary XISO and time-limited xemu instance. The source game is never modified. `xdvdfs` is required for ISO extraction and repacking; CCI additionally requires a user-provided `xverter` converter. `-display none` NV2A traces are experimental, and target-sized surfaces **do not prove** native 720p scene rendering. See [Game coverage and headless tracing](docs/GAME-COVERAGE-HEADLESS.md) for commands, safety, and limitations.

## Historical development notes

The sections below preserve earlier releases and research workflows. Use the
revision 217 instructions above and [current testing checklist](docs/TESTING.md)
for the default desktop experience. Old button labels, source-import directions
and build status statements describe their original revision.

# XBETune v0.6.2 — Guided usability preview

**For source-edition users only:** On Windows, extract the source archive, then double-click **Start XBETune Suite.bat** (legacy launcher names remain supported). On first launch it will run the setup script to create a local Python environment and install the requirements. This is a *source edition*, **not** a prebuilt Windows executable. The GitHub Actions workflow is prepared to build a portable Windows x64 debug EXE **once the source is pushed to the repository**. Python 3.11 and internet access are necessary for first-time source setup.

## Everyday workflow

1. **Home → Open game XBE.** The scan runs without changing the original. Use **Stop scan** at any time.
2. **Read the summary.** The short findings list shows graphics-related candidates in readable language. Double-click any finding for technical evidence.
3. **Patch setup → Choose a display target and RAM configuration.** Try 720×480, 1280×720 or experimental 1920×1080. The app explains memory risks; it cannot guarantee a patch is viable.
4. **Review & save a patched copy.** The preview lists source, destination, expected bytes and evidence ratings. The GUI refuses to overwrite the original XBE or an existing destination. A rollback journal is written beside the new file.
5. **Test on xemu or hardware.** Only mark Works/Broken after actually running the patched file. Report whether it ran on the Xbox or in xemu.

**Advanced tools:** The full patch planner, raw findings, hex viewer, texture browser, code caves, evidence graph, KB history and per-stage performance diagnostics remain available. Large research views load only when opened.

**Important limits:** Graphics values identified in code do not prove a patch boots or renders correctly. The stock Xbox has 64 MB shared RAM. A 720p patch often requires coordinated render-target, viewport, depth-buffer and heap changes. The Halo 2 reference demonstrates these dependencies; it is **not** a generic 720p solution.

## Tests and debug builds

- This source archive has passed the available knowledge-base, reference-patch, parsing and presentation tests; tests requiring Capstone/PySide6 could not be fully exercised in the current isolated environment.
- GitHub Actions: ".github/workflows/debug-build.yml" builds Windows x64 portable artifacts after the application source is pushed and Linux/Windows tests pass.
- First debug tag recommendation: `v0.6.2-debug.1` (workflow_dispatch; blank tag produces an artifact only).
- Local build for Windows developers: `powershell -ExecutionPolicy Bypass -File scripts/build-debug.ps1`.

## Import the source to the GitHub repository

The GitHub repository currently has a debug workflow and a source-import helper, but not the entire application tree. On Windows with Git authentication configured, run:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\import-source.ps1
```

The helper clones the current `main` history before importing the allowlisted application source; it does not force-push or upload game XBEs, patches or user knowledge bases.

---


### Import this source update into GitHub

The GitHub repository currently contains the debug workflow and documentation, not
the entire source tree. After extracting the archive on Windows with Git for Windows
installed and GitHub authentication configured, run:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\import-source.ps1
```

The script clones the existing `main` branch, stages only allowlisted application
source and tools, commits the changes, then pushes normally (never force-pushes).
Use `-CommitOnly` to review the prepared repository before pushing. **Never** add
commercial game XBEs, your personal knowledge base, or private patch collections
to version control. On a successful push, the debug workflow runs automatically.

# Previous update: XBETune v0.6.1 — responsive UI and indexed KB matching

**Open an XBE** in the Summary tab for safe, non-destructive analysis. Use the Patch archaeology tab to inspect an existing JMP/INI, or **Scan folder** to compare a library of XBEs. The advanced Functions view starts with only 250 rows; search by function name/address/fingerprint and raise the limit if needed. Select Evidence graph when you need the graph; it is built on demand.

For launchers and multi-XBE games, run `python -m xbetune game "C:\XboxGames\MyGame"` to see relationships and possible patch targets. This restores the CLI game-folder interpretation from v0.5.0; the native multi-XBE tabbed editor itself is not yet restored to the simplified GUI.

## Debug builds

GitHub Actions workflow: [Windows debug build](.github/workflows/debug-build.yml). On pushes/PRs, Linux and Windows test suites run before a portable Windows x64 build. Download the ZIP under the workflow run's **Artifacts** section. To publish an explicitly requested **prerelease**, run the workflow manually with `debug_tag=v0.6.1-debug.1`. Leaving it blank creates an artifact, not a release. These are debug builds, not verified hardware-compatible 720p patches.

To build locally on Windows, run `powershell -ExecutionPolicy Bypass -File scripts/build-debug.ps1` with Python 3.11 installed.

## Performance changes

- Function view is capped by default rather than building thousands of QTableWidgetItems; filtering and expanding the cap are available.
- Each completed batch item is appended in place; sorting resumes at the end.
- Evidence graph is generated only when opened; graph construction indexes relevant findings by function.
- A Stop scan control cooperatively cancels disassembly and batch work; completed batch results remain visible.
- SQLite LSH candidate matching uses a batched cross-game prefilter, so same-game-only knowledge doesn't trigger a similarity SQL query for each discovered function.
- Detailed per-analysis timings are included under `stats.timings_seconds` in JSON reports, making bottlenecks observable.
- Batch workers default to at most four processes, reducing memory contention; the limit is adjustable.

**Note:** Source version v0.5.0 is in the user-supplied archive; the v0.6.0 case-study modules are retained here. The included Halo 2 case-study describes structural evidence, not a general-purpose 720p patch nor a confirmed game test. This is a debug build and does not automatically patch unknown titles.

---

# xbetune v0.6.0

Find and safely change video behaviour (resolution, viewport, v-sync, buffers, aspect) in original Xbox XBEs.

## The short version
    pip install -r requirements.txt
    python -m xbetune                                  # opens the GUI (drag an XBE or a folder onto it)
    python -m xbetune scan  D:\xbox\games --csv r.csv  # bulk: folders searched recursively, parallel, one table
    python -m xbetune scan  game.xbe                   # one game: plain-English verdict, then details (-v for evidence)
    python -m xbetune fix   game.xbe                   # analyse + 720p patch in one step -> game.1280x720.xbe (+journal)
    python -m xbetune fix   D:\xbox\games --out-dir out --dry-run
    python -m xbetune rollback game.1280x720.xbe       # byte-exact undo
    python -m xbetune outcome  game.1280x720.xbe all works|broken   # teaches the KB (patched != working)

The knowledge base manifest (`$XBETUNE_KB`, else `./xbetune-kb.json` if present, else `~/.xbetune/xbetune-kb.json`) is loaded at every start. Since 0.5.0, it is paired with an indexed SQLite store in the same folder. The KB path is always printed.

## 0.6.0 — Halo 2 DLC 1.5 guided reverse-engineering, evidence graph and patch archaeology

This release studies the user-supplied Halo 2 DLC 1.5 XBE, Grimdoomer HD 1.1
JMP and external INI without applying a patch to disk. A **portable, static
case study** is included under `case-studies/` (no original or patched game
binary). The detailed research report is in
[`case-studies/Halo2-DLC1.5-RESEARCH.md`](case-studies/Halo2-DLC1.5-RESEARCH.md).

New commands (work without Capstone, unlike disassembly-based scanning):

```powershell
python -m xbetune case-study default.xbe patch.JMP --ini hd_config.ini --report report.json --graph evidence.dot
python -m xbetune case-study default.xbe patch.JMP --ini hd_config.ini --learn
python -m xbetune reference-import case-studies/Halo2-DLC1.5.study.json
python -m xbetune reference-cases another-game.xbe
```

The GUI adds a **Patch archaeology** tab. Open the original XBE, select a
reference JMP and optional INI, click **Study patch (read-only)**, then examine
three views: original/modified byte sites, INI key ↔ binary CRC table, and an
evidence/dependency relationship table. You can export a Graphviz `.dot` graph,
export a portable report or explicitly teach the KB. Learning retains unverified
structural evidence only — **never claims the game works or 720p is safe**.

Technical capabilities: guarded JMP parsing and in-memory reconstruction;
XBE header, image size, section and init flag diffs; `push imm32; ret` and
relative detour recognition; INI parser + four CRC32 variants plus typed
12-byte option table matching; embedded INI path detection; suspicious float
default detection; SHA-256/first-30 differences; provenance-labelled evidence
graph; KB history and same-title/shared-library lookups. The case includes a
12 KiB `.hacks` injection and 14 INI→CRC matches. The upstream Halo 2 HD design
requires 128 MB for 720p/1080i: **this patch is not a validated 64 MB 720p
solution.**

This release does **not** ship Halo 2 content, does not patch the game
without explicit use of other tools, and does not perform runtime xemu or
hardware verification. Directly transplanting known source addresses from
other Halo 2 builds is unsafe. New static analysis features are general-purpose
and do not hardcode a 720p mode or overwrite existing KB discoveries.

## 0.5.0 - Scalable, crash-recoverable knowledge base (continuing the interrupted v2 migration)

- The required `xbetune-kb.json` is now a **small schema-2 manifest**. An indexed
  SQLite file alongside it stores function signatures, cross-title observations,
  XBE identities, and the *entire append-only evidence history*. The Python
  standard library includes `sqlite3`; no new pip dependencies are needed.
- On opening an old schema-1 JSON, XBETune Suite **automatically migrates** it to a
  new sidecar. The original bytes are preserved as `xbetune-kb.json.legacy-v1`.
  Migration writes the database first, verifies SQLite integrity, then publishes
  the JSON manifest. A power failure between those steps is recoverable.
  Migration reads one record at a time to avoid loading the giant legacy JSON
  into memory at once. **Keep the original backup until you've verified your
  entire game library and historical records.**
- Fresh or migrated KBs use a manifest plus `.sqlite3` **as a pair**. Copy both
  files when moving your knowledge base; do not delete the sidecar or rename its
  filename without updating the manifest. The old single-file schema-1 format
  can still be read/migrated automatically.
- Function comparisons use indexed MinHash bands on disk rather than building
  a giant in-memory index on every launch. The GUI's analysis and batch threads
  open their *own* database connections, then the main window refreshes metadata
  when workers finish; SQLite connections are not passed across Qt threads.
- New integrity / backup utilities:

      python -m xbetune kb --verify
      python -m xbetune kb --backup D:\xbetune-backups\2026-11-17.json

  The backup command snapshots the live SQLite database consistently into a new
  manifest+sidecar pair, refusing to overwrite existing backups. A successful
  binary patch is **still not** evidence that a game boots or renders correctly;
  use `outcome` after real hardware/xemu testing.
- This version deliberately does **not** change the video heuristics, XBE patch
  recipes, texture codecs, or game compatibility. Existing 0.4.1 behaviour is
  preserved while the learning/storage architecture is upgraded.

## What changed in 0.2
- **Bulk scanning**: `scan` takes any mix of files/folders, runs a process pool, prints one table, writes CSV/JSON.
  Workers read a KB snapshot; the parent is the only KB writer. Bad XBEs are reported, not fatal. `--skip-known`.
- **XbSymbolDatabase** (via the bundled `xbsym` helper in Windows packages): names D3D/XAPI functions by signature. Call sites are then
  argument-labelled from `xbox.h` signatures (`xbetune/d3d_sigs.json`, 223 functions, regenerate with
  `tools/gen_sigs.py xbox.h`), and the `D3DPRESENT_PARAMETERS*` / `D3DVIEWPORT8*` passed to
  `Direct3D_CreateDevice*`, `D3DDevice_Reset`, `D3DDevice_SetViewport` is **traced back to the stores that filled it**
  (stack-pointer-aware). A linked present-parameters struct is "confirmed structure"; a linked viewport becomes its own
  finding, and all linked width/height sites are patched as ONE all-or-nothing `display-mode` group (patch dependency
  tracking). Without the helper everything still works, with weaker evidence.
- `xbox.h` also verified my recalled constants: `D3DFMT_*` values and the `D3DPRESENT_PARAMETERS` layout are correct;
  `AvSetDisplayMode`'s six argument names are now used to label traced kernel-call args.
- **Simpler GUI**: opening a file analyses it automatically; the Summary tab says in plain English what was found and
  offers one-click "Create patched XBE" plus "It works / It's broken". Batch tab with drag-and-drop, Export CSV and
  "Patch all patchable". The old Analysis/Edit toggle is gone: analysis is always non-destructive, and only the
  advanced Patch editor tab (and quick patch) ever write anything, always to a new file.




## 0.4.1 - first real XBE (Celebrity Deathmatch `4875552C.xbe`, a language launcher)
Running a real file immediately exposed gaps the synthetic tests could not:
- **Import stubs.** Real code reaches many kernel imports through `jmp dword ptr [slot]` stubs and calls the *stub*, and caches imports in
  registers (`mov esi,[slot]` ... `call esi`). Both are now recognised (kernel calls on this file: ~25 -> 141), with arguments traced.
- **`ExQueryNonVolatileSetting` is classified by its ValueIndex.** Previously every caller was assumed to read the *video* setting. In this
  file the three calls pass 7 (XC_LANGUAGE), 0x104 (XC_FACTORY_GAME_REGION) and 10 (XC_P_CONTROL_GAMES) - all matching the XDK values
  (observed, not just recalled). Only XC_VIDEO (8) and XC_FACTORY_AV_REGION (0x103) count as video-setting reads; 8 and 0x103 are inferred
  from the same XDK table, not observed. Pass-through wrappers are recognised and ignored.
- **Launcher / no-graphics detection.** No D3D library + names of other XBEs (+ XLaunchNewImage) => "this is a launcher, scan the XBEs it
  starts". Bulk results get a `kind` column (game / launcher / no_d3d).
- XbSymbolDatabase worked on real code: 25 symbols named (XAPILIB functions / data), validating the helper plumbing on a real XBE
  (no D3D symbols were available in this file to test D3D identification).

## What changed in 0.4
- **Mode dependence (cable / encoder / region / dashboard / anamorphic).** Resolution code on the Xbox is rarely unconditional: the size
  comes from the video mode the AV pack, region (EEPROM) and dashboard settings land on. The scanner no longer just lists every
  `640`/`480`/`1280`/`720` it finds:
  - **Branch guards:** each resolution finding records the `test`/`cmp` + conditional jump that decides whether it runs, and its polarity
    ("720p flag set", "720p flag clear", ...). Conditional code that writes the *same* fields in different branches is now detected
    (previously only the first branch was kept). A pair under a named video-flag test is promoted to *probable*.
  - **`mode_dependent_resolution`** findings list every branch of a function with its guard and the video setup it serves.
  - **Resolution tables in data** (e.g. `{640,480, 720,480, 1280,720, 1920,1080}`) are detected as `resolution_table`; each slot is a separate row.
  - **Video-setting awareness:** functions that call `ExQueryNonVolatileSetting`, `Av*` kernel calls, `XGetVideoFlags`/`XGetAVPack` (with
    symbols) - and their direct callers - are marked, with a warning that the size used at run time varies with cable/region.
  - **Widescreen/anamorphic:** `widescreen_path` finding when a game already switches 4:3/16:9 (both aspect constants, a widescreen-flag test,
    or WIDESCREEN in the present flags). Aspect rows then warn that rewriting constants forces 16:9 for every setting and can double-correct.
  - **Active setup** (Summary tab, `fix --scenario`): `SD 4:3`, `SD widescreen (anamorphic 720x480)`, `480p`, `720p`, `1080i`, `PAL`. Only the
    branch / table slot serving that setup is ticked by default; "Any" ticks every branch and warns that forcing one size everywhere
    ignores the console's cable/region logic.
- **Dark mode** (toolbar checkbox, remembered between runs).
- **Knowledge-base path** is shown in the window title / status tooltip, printed after a bulk scan, and by `xbetune kb`.

### Honest limits of the mode analysis
- `xbox.h` contains no AV-pack, video-flag or region constants, so those values are **not verified** (the flag bit values used are recalled from the XDK).
  The video-mode list you supplied is the only verified source; guards are matched structurally (nearest `test`/`cmp` + jcc), not by decoding
  the game's own tables, so deeply indirect selection (flags passed through several functions, computed table indices) will not be attributed to a branch.
- Which branch your console actually takes depends on hardware and EEPROM state that no static scan can see. The scenario selector is a *user assertion*.

## What changed in 0.3 (from your bug reports)
- **Batch freeze fixed.** Workers are now one *spawned* process per file (forking from a threaded Qt app can deadlock), each with a
  timeout (`--timeout`, default 900 s) and crash detection; a stuck/crashing XBE is killed and reported while the batch continues, and the
  status bar shows what is being worked on. The KB no longer degrades as it grows (compact JSON, O(1) corroboration lookups, learning
  capped per XBE, saved every 10 files instead of every file).
- **Sorting works everywhere.** Root cause: Qt's default item flags include "user checkable", which hijacked my comparison so no cell ever
  compared less-than. Columns now sort numerically/hex-aware (sizes, addresses, confidence rank, `WxH`).
- **Findings grouped by confidence again** (Confirmed > Probable > Speculative, then by category).
- **Textures rebuilt** (`textures.py` + new tab). XPR0 containers are found *inside XBEs* (title/save images etc.) and in standalone
  `.xpr/.xbx` (open files or scan a folder), plus embedded D3DTexture headers. All formats in the supplied header, Morton-swizzled
  (square and non-square), linear/pitched, DXT1/3/5, cubemaps, mip/face/channel/zoom controls, and a **manual decode** panel
  (offset, size, format, layout, pitch) for anything undetected. The old scanner only looked for headers with data pointers,
  so it could never find XPR containers - that is why 100 XBEs showed nothing.
- **Real projection/FOV/frustum search** (`analysis.find_projection`): perspective-matrix construction (m00/m11/m22/m23=1.0/m32 stores,
  `fptan`), the FOV/aspect/near/far constants read by that code (data constants *and* float immediates), calls that pass
  (fov, aspect, near, far) as float immediates, `D3DDevice_SetTransform(D3DTS_PROJECTION, m)` linked to the matrix via symbols
  (D3DTS_PROJECTION = 1, from xbox.h), and screen-space float constants (640.0, 1/480, 320, ...).
- **Per-site patch plan** (`plan.py`): back buffer, viewport, *internal/render-target* size, each render target (screen-sized and
  fractional ones scale; power-of-two shadow maps are left alone), buffers, v-sync, MSAA, present flags, FOV (scale or Hor+ 4:3->16:9),
  aspect, near/far, screen-space floats - each an editable row. Linked display-mode rows are all-or-nothing.
- **Video modes** from your AV_MODE list (`avmodes.py`): 640x480, 720x480, 640x576, 720x576, 1280x720, 1920x1080 and which outputs carry them.
- **RAM model** (64 MB stock and 128 MB, green/yellow/red) with MSAA, buffer count, depth, render targets, XBE image, reserved memory.
  It models the *configuration*; the game's own heap is unknowable from the XBE (assumptions are printed in the GUI).
- Padding heuristic fixed: floats such as 0.1f (0x3DCCCCCD) contain `CC CC` and were splitting functions.

### New CLI options for `fix`
`--backbuffer WxH --viewport WxH --internal WxH --fov-scale F --hor-plus --far-scale F --near-scale F --msaa none|2x|4x|9x --scale-floats`
`xbetune tex <xbe|xpr|folder> --extract out/` lists/extracts textures from anything.

### Limits specific to the new parts
- Projection detection recognises the **D3D left-handed x87 layout** (m23 = 1.0, m33 not 1.0). SSE-built matrices, matrices from
  libraries/D3DX, and other layouts are not found; calls with non-immediate float args are not traced. Frustum *culling* (plane extraction,
  distance culling) is not detected - only projection setup and its near/far constants.
- Render-target sizes need symbol detection (XbSymbolDatabase) and immediate size arguments.
- "Internal render size" maps to render targets and screen-space constants; the back buffer is what D3D actually creates, and the GPU scaler
  maps it to the AV mode. XC_VIDEO flag bit values and D3DPRESENTFLAG values are still not in the supplied header (unverified).
- All of this is validated on synthetic fixtures only (34 tests incl. headless GUI); retail behaviour is untested.

## Honest limits
- Still validated only on a synthetic XBE (18 tests), **not on retail games**. The symbol helper is verified to compile,
  run and parse; whether XbSymbolDatabase finds your titles' symbols and what exact names it reports is unverified here
  (names are normalised: build suffix / `__LTCG` stripped). LTCG register-convention functions are named but not arg-traced.
- Kernel ordinals table is a small recalled subset. D3DPRESENTFLAG_WIDESCREEN etc. are not in the supplied header: still unverified.
- Speculative-by-nature: aspect/FOV constants (shared constants affect every user), video-flag masks.
- 720p is usually more than resolution numbers (UI math, tiling, RAM). The RAM budget is a rough estimate.
- Ghidra export and xemu launch/capture remain untested; Ghidra import and screenshot diff are tested.
- Speed ~90k insn/s per file (~12 s per 3 MB of code); bulk scans parallelise across files.

## Xbox HD Patcher integration

Game-specific Xbox HD Patcher definitions by **[Mulzoffh](https://github.com/mulzoffh/xbox-hd-patcher)** are integrated with permission reported by the XBETune Suite maintainer. The dedicated workspace identifies exact supported revisions, retains upstream options and memory notes, and checks output MD5 against the author's expected result. Imported work remains distinct from XBETune-generated patches. See [credits and provenance](docs/INDEPENDENT-DEVELOPMENT.md).

## Languages

XBETune Suite detects your system UI language on launch. Supported languages: English, Spanish, Brazilian Portuguese, French, German, Italian, Dutch, Polish, Russian, Ukrainian, Turkish, Simplified and Traditional Chinese, Japanese, Korean, Arabic, Hindi and Indonesian. French and German cover the initial full UI catalog; other newly added languages cover core navigation and testing controls, with English fallback. Full right-to-left layout and native-speaker review are pending. Use Settings → Language to override it, or select Automatic; restart to apply changes. Initial translations cover main navigation, guided testing and upstream patch selection. Advanced research text falls back to English where untranslated. Xbox HD Patcher option descriptions use Mulzoffh’s supplied translations.

## Quick start: patch a game

1. Open your original game XBE from Home.
2. Select **Patch this game…**. Exact Xbox HD Patcher matches are ready immediately; other games require analysis.
3. Choose Mulzoffh's supported combination, or an evidence-backed XBETune Suite experimental variant. Save a new XBE.
4. XBETune Suite opens the saved test in the Test Lab. Build a disc from complete original media, or test on your Xbox. Record the result.

If no automatic patch is available, the dialog explains why and provides access to research tools. Analysis alone does not modify a game, and a generated patch is not automatically hardware-verified.

## Report a failed patch

In Test Lab choose Report test result / failure, identify what happened, confirm whether the original works, and select your actual hardware. Keep the report local or preview and submit it to the public GitHub report inbox. The Results page offers diagnostic alternatives. [Shared report inbox](https://github.com/JayYardley/XBETune/issues?q=is%3Aissue+%22%5BTest+report%5D%22). Do not include game files, BIOS, private paths or personal information. The maintainer can retrieve structured reports with `python -m tools.report_dashboard`.

### Adaptive refinement and runtime evidence

After refreshing the Test reports workspace, use community/local recommendations in the patch dialog and confirm actual test hardware. Graphics workbench > Experiment campaigns supports baseline-first adaptive retesting (up to 12 xemu runs), including exact credited upstream combinations and preflighted generated variants. Adaptive graphics > Runtime diagnostics exports a probe XBE and a matching descriptor; the runtime debugger can read counters from a compatible debug-enabled Xbox and the test report includes hash-matched numeric evidence. These are experimental diagnostics, not proof of working gameplay or native rendering.

Automatic test sessions now share all observations in one optional GitHub report. Incomplete full-game preparation is retried before results can be recorded; a loose XBE is not a complete game.

Unknown games: the automatic pipeline now develops new isolated, speculative resolution experiments from decoded code and referenced data, even without a known patch or Direct3D symbol match. Each test is a real reversible byte modification; observations determine which experiment is tried next.

### Independent executable records

Each automatic game session maintains local per-executable records under `executables/`, keyed by relative path and original SHA-256. Each retains its own library/section/import inventory, independently discovered findings, candidate plans and exact exported patch hashes. Multi-XBE outcomes are associated with the exact bundle and never promoted to individual compatibility evidence. The automatic workflow leaves unavailable references and unsupported executables advisory or unchanged. Original identity changes require a new session. The interface exposes concise per-file progress in optional details.

If an initial combined game test fails, up to 12 independently changed executables are tested one at a time in separate complete game copies, reusing the exact candidate bytes and leaving all other XBEs original. Each test is resumed from saved state. These are isolated-change game observations, not proof that the changed executable ran; additional independent refinement and runtime launch evidence remain necessary.

### Standalone INI editor

The debug workflow publishes `xbetune-ini-editor-windows-x64.zip` independently. Check for updates inside the editor or install it from XBETune Suite’s Application updates menu. Open a deployed game's XBETune Suite INI, select hardware presets or per-XBE settings, and save with an automatic backup. Existing runtime consumers determine which settings actually work; the INI format remains provisional.

Third-party acknowledgements and provenance

XBETune Suite builds upon the work of the following projects. Credits identify upstream work, not a claim that all components are bundled or that all patches originate with XBETune.

- **mulzoffh — Xbox HD Patcher**: extensive research and game-specific definitions integrated with permission as recorded by the maintainer. https://github.com/mulzoffh/xbox-hd-patcher
- **Grimdoomer — XboxImageXploder**: section allocation helper. https://github.com/grimdoomer/XboxImageXploder
- **XbSymbolDatabase authors / Cxbx-Reloaded contributors** (Aaron Robinson / Caustik, PatrickvL, Luke Usher, RadWolfie, jarupxx and other contributors): integrated native SDK symbol recognition. https://github.com/Cxbx-Reloaded/XbSymbolDatabase — pinned 20eced544726f5558c5a408458f38a086cc4e543, MIT; packaged scanner ships upstream license and revision notice.
- **xemu contributors**: emulator, NV2A observations and guest verification. https://github.com/xemu-project/xemu — managed official upstream releases, currently 0.8.139; not redistributed in the main Windows archive. Respect upstream licenses and notices in the official distribution.
- **xemu project / Matt Borgerson (mborgerson) and contributors — Copyright-Free Xbox HDD Image**: publicly available test disk with a dummy dashboard. [Source and build instructions](https://github.com/xemu-project/xemu-hdd-image) · [Official downloads](https://github.com/xemu-project/xemu-hdd-image/releases). Separate from proprietary MCPX/BIOS files; automatically provisioned by XBETune Suite from the official release.
- **antangelo and contributors — xdvdfs**: extraction and XISO packaging. https://github.com/antangelo/xdvdfs — managed optional upstream release.
- **blank-query and contributors — xverter**: CCI conversion. https://github.com/blank-query/xverter — managed optional upstream release.
- **XboxDev contributors — nxdk**: original homebrew fixtures and kernel ABI reference. https://github.com/XboxDev/nxdk
- **Ryan Miceli and Doom**: Halo 2 HD research and hardware assistance. https://icode4.coffee/?p=738
- **Capstone contributors** (https://github.com/capstone-engine/capstone), **NumPy** (https://numpy.org/), **Pillow** (https://python-pillow.org/), **Qt for Python / PySide6** (https://doc.qt.io/qtforpython-6/), **PyInstaller** (https://pyinstaller.org/), **Unicorn** (https://www.unicorn-engine.org/), **Ghidra** (https://github.com/NationalSecurityAgency/ghidra): analysis, GUI, packaging and testing tools. Their respective upstream licenses apply. This acknowledgement is not a substitute for distribution license compliance.

Commercial Xbox executables and private firmware are not redistributed. Keep upstream notices and licenses intact; managed downloads retain upstream distribution terms. XBETune Suite's own generated patches remain separately attributed.

For private reference research, `python -m xbetune pair-study original.xbe candidate.xbe --report comparison.json` compares same-layout binaries, identifies exact changed ranges and stale section digests, and never promotes unverified reference edits. A manually reviewed SDK 12-byte mode table can be described using `--mode-table-va` and `--mode-table-count` for a structured dimension/control-field comparison.

Automatic widescreen analysis follows recognized projection dataflow rather than requiring a reference patch from the user. Private `pair-study` / IPS commands are maintainer research tools only. See [widescreen development](docs/WIDESCREEN-DEVELOPMENT.md).

### xemu testing setup and real Xbox debugging

Settings → xemu testing setup (also in Test Lab and prompted at first emulator launch) lets users select their own MCPX boot ROM, BIOS, optional custom HDD and optional EEPROM. Paths are saved locally only; XBETune Suite does not distribute, download or upload firmware. Guided launch, Test Lab, whole-game and campaign GUI testing use disposable firmware/configuration and HDD snapshot mode. Use the [official xemu required-files guide](https://xemu.app/docs/getting-started/). The existing Graphics workbench → Runtime debugger remains independent: connect to your own debug-enabled physical Xbox to inspect XBDM, stage probes and memory/arena checkpoints. Neither emulator nor a successful connection substitutes for exact hardware validation.

The automatic home Settings and Test Lab also link directly to the real Xbox runtime debugger. Active session RAM, rather than the last saved profile, determines xemu launch RAM; unsupported RAM profiles are refused, not silently downgraded. The existing 256 MB physical research profile is retained. The temporary interactive launch is kept alive until xemu closes so its copied firmware is not removed while still in use.

XBETune Suite automatically provisions the [official xemu test HDD image](https://github.com/xemu-project/xemu-hdd-image/releases) on first setup and caches it for subsequent offline tests. A custom HDD is optional. The MCPX boot ROM and BIOS must still be supplied separately by the user.

### INI-aware runtime debugger

Select the local copy of the exact deployed INI in Graphics workbench → Runtime debugger. Captures record the matching XBE path, hashes, declared hardware and reference-reader fallback; changed INI revisions require a new memory run. Actual remote file contents and runtime effective values are not verified yet. Export scoped samples locally; public report v1 does not yet support configuration-scoped attachments. Standalone unscoped probes remain usable.

The runtime debugger can now optionally verify the selected INI against a compatible console's XBDM `getfile` response and `xbeinfo running` path before and after captures. This confirms matching deployed file bytes, not whether the title consumed them. Disable remote verification only for explicitly local-attested legacy monitor testing.

The physical debugger's **Read active INI runtime state…** opens a reviewed runtime-probe.json export and automatically retrieves the matching deployed INI. It reads the diagnostic flag, timing divisor or initialization RAM sample where the exported probe supports it. Actual CPU/GPU clocks, live FPS and the hash of the consumed INI remain unverified. Single-XBE test reports now bind sealed INI hashes and accept only matching scoped diagnostic attachments; differing revisions are not pooled.

Standard diagnostics development: reviewed `runtime-probe --standard-debug` builds a passive versioned INI/initialization-memory payload, readable by the physical debugger. Ordinary automatic candidates now record per-XBE diagnostic coverage and clearly indicate instrumentation not installed until a safe hook is established. This is not universal retail injection or live FPS monitoring yet.

Reviewed standard diagnostics v2 now stream INIs up to 256 KiB with only 4608 bytes of scratch, saving 11777 bytes compared with v1. Exported manifests include actual payload byte accounting and estimated overlay headroom; actual 32 KiB section composition and connection indicator remain pending.

### Managed emulator testing (experimental)
XBETune Suite can download OXOS 0.6.6, xemu, the clean HDD and image tools automatically. No MCPX or personal BIOS is required in automatic mode. Configure custom firmware only for compatibility fallback. See [managed xemu](docs/MANAGED-XEMU.md) for limitations and qualification; OXOS is not a retail kernel and its results do not validate physical Xbox patches.

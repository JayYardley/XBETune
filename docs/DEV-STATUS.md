# XBETune v0.6.1 — performance, usability and debug-build status

## Baseline / scope

The user-supplied `xbetune_v0.5.0.zip` was reviewed for regressions and used to restore the missing `xbetune/game.py` module. The local v0.6.0 Halo 2 Patch Archaeology work was retained as the basis for this update. The standalone `game` CLI was restored; the older v0.5 multi-XBE tabbed GUI is not yet reinstated. No commercial XBE or user-provided JMP is bundled in the application.

## Implemented

- Summary, Batch scan, Patch archaeology and Advanced research navigation; no overwhelming row of ten peer tabs.
- Prominent Open XBE / Scan folder actions, search-clearable function filter, a 250/1000/4000 row limit, and a visible match count.
- Function table builds only the selected number of rows at once instead of thousands. Batch table appends results without rebuilding the entire table after each file.
- Evidence graph rendering deferred until the graph tab is opened; findings grouped by function before layout.
- SQLite LSH similarity prefilter checks cross-game band overlap in indexed query batches, avoiding pointless per-function match calls for functions seen only in the same title.
- Disassembly/recognition/texture/KB stage timings available as `result.stats.timings_seconds` in reports.
- Stop scan button with cooperative interruption of function sweeps and batch subprocesses; finished batch results are kept.
- Multiple simultaneous long scan attempts blocked to avoid lost QThreads and KB writer collisions.
- Default batch concurrency capped at 4 spawned workers (configurable in GUI).
- GitHub Actions workflow and local `scripts/build-debug.ps1` recipe for Windows x64 portable debug builds.

## Verification

- `python -m compileall -q xbetune tools` succeeded in this environment.
- `pytest -q tests/test_scan_control.py tests/test_kb_v2.py tests/test_reference_patch.py`: **30 passed, 1 skipped**.
- CLI `info` on Halo 2 DLC XBE, `case-study` on its JMP + INI and `kb --verify` succeeded.
- Full `tests/test_core.py` fails locally because the Capstone dependency could not be installed (offline execution environment).
- PySide6 is unavailable in this container. No Windows GUI visual/interaction tests, PyInstaller build or GitHub Actions run were executed here.
- Performance gains are based on algorithmic reductions and an isolated SQLite microbenchmark; they are **not yet** measured as end-to-end scan latency against a real XBE.

## GitHub repository status

Repository `TroJanVirus/XBETune` was found empty. First commits initialized README, GitHub Actions debug workflow, and `.gitignore`. The entire application source archive is provided separately; it is **not yet committed** into the GitHub repository. `scripts/import-source.ps1` clones the existing remote `main`, stages an explicit source allowlist, commits and pushes without force, so GitHub Actions can start once imported. The workflow deliberately does not run on its own initial commit and cannot build until the application files are imported. Do not mistake the workflow file's presence for a completed debug release.

## Follow-on priorities

1. Import the full source tree into GitHub without losing the Halo 2 research modules.
2. Run the Windows workflow, capture failures from test/runtime/plugin discovery, and confirm portable EXE startup.
3. Profile one real XBE on a Windows dev machine with Capstone and compare wall time and RAM before/after.
4. Continue improving viewport/device dependency inference, especially the stock-64-MB constraints.
5. Test UX with real desktop interaction, then tighten layout, accessibility and keyboard navigation.


## Graphics workbench increment

Persistent sidebar preserves original pages. New workbench provides engine string/middleware leads, classified static pipeline findings, editable JSON hardware profiles (64/128/256 MiB), cumulative campaign creation and sequential xemu pack/sample worker, hardware-scoped outcome events, standard length-preserving IPS/BPS export with hash metadata, duplicate/cyclic patch validation. Existing test lab treats 256 MiB as conservative 128 MiB for readiness; actual profile is recorded. Engine strings are not confirmed engine identity; telemetry is not proof of boot. No retail XBE, physical debugger, automatic runtime dynamic-resolution implementation, or Magic Patch Desk import round-trip validated. Runtime debugger transport, advanced graphics-specific generators, automated scoring/refinement, and richer cross-game learning remain outstanding.


## Read-only runtime debugger and observations

The native debugger page implements a bounded, local-address-only XBDM RDCP connection to query monitor version, modules, threads and available performance counters, with strict read-only command allowlist, timeouts and snapshot export. Public protocol reference: https://xboxdevwiki.net/Xbox_Debug_Monitor. No authentication bypass, memory writes, execution control or arbitrary command entry. Actual monitor compatibility unverified. Workbench can also import existing Test Lab manual outcomes after source/target hash verification, preserving failures and hardware context without claiming runtime proof. Duplicate identical observations are skipped. Mock protocol and Qt navigation tests added. Memory inspection, breakpoints, trace capture, FTP deployment and hardware tests still outstanding.


## Guided lab redesign

Four-stage lab (setup, choose patch, play test, results), reusable prior test manifests with hash checks, memory estimate, tool management, direct links to profiles, advanced graphics, campaigns and history. Evidence graph uses labelled columns, bounded cards, panning, zoom, double-click focus and F to fit. Managed downloads pinned to official xemu 0.8.139 Windows x64 and xdvdfs 0.8.3 assets; SHA-256 verified for xemu, xdvdfs upstream checksum unavailable (explicit warning, size check, hash recorded). ZIP path/size validation, private installation directory, no automatic launch. No BIOS or game files downloaded. Mock archive tests and wizard navigation tests added; real downloads and physical testing not verified.

CI regression correction: mutually dependent members of a named atomic patch group are valid by design. Cycle detection now operates on collapsed groups and still rejects missing individual dependencies, duplicate IDs, and unrelated cycles. The failed prior Linux workflow is retained in history; its regression is not suppressed.


## External telemetry and media dependency gates

Shared persistent checkbox disables XBETune overlay export when external FPS/RAM monitoring is available. Existing patches are not modified. New independently generated XBT diagnostic strip uses dark backing, compact custom labels and amber/cyan numeric glyphs; not based on third-party overlay code. Mandatory static dependency preflight checks staged disc contents before packing and actual extracted ISO/XISO media before unattended xemu runs. Detects ASCII/UTF16 paths, disc versus system paths, code-referenced asset strings, directory requirements, linked XBE chains and kernel file calls. Missing detected assets stop packaging/testing; standalone XBEs with unresolved file-open imports are refused, while self-contained XBEs without detected dependencies can proceed. Dynamic paths, optional assets and archive-member strings remain heuristic; no guarantee of runtime completeness. CCI input goes through existing conversion/extraction path; CCI output not implemented. Public ordinal reference https://xboxdevwiki.net/Kernel. Hardware and live emulator testing pending.

Optional user-entered FPS and free RAM observations now carry a measurement-source label in Lab manifests. Packaging reports preserve static dependency evidence. Added mock tests for missing-media refusal before launching any packer and optional external telemetry recording. The raw immediate reference index is bounded, and string extraction avoids repeated matching of overlong printable spans.

CI fix: the analysis timing/progress tests deliberately mock every analysis stage and use a sectionless stub. External dependency discovery is now its own analyzer method, included in those mocks, with a separate regression test that exercises real XBE path extraction and decoded file-call findings. Extensionless disc paths can resolve to actual directories as well as files.

Overlay revision: full XBETUNE branding, horizontal foreground-only diagnostic glyphs, no background clear, reduced static draw calls (one labels call plus six numeric calls), horizontally merged label runs, shared geometry preview in GUI. At scale 2 the bounding area is 192x44 pixels; only glyph rectangles overwrite scene pixels. This is a transparent background, not alpha-blended glyphs: the Clear path does not implement alpha compositing. A verified final backbuffer hook should be captured by post-overlay framebuffer screenshots and output capture; no hardware capture tests yet. Corrected the missing va field in the synthetic file-call regression fixture (previous run 186 passed, one failed, two skipped).

## Credited upstream integration

13 original Xbox HD Patcher definitions by Mulzoffh at 8d13f55bebbe1f8546c33e4795a5caa0589b012d; exact MD5 matching, original-span validation, growth and output verification, reversible combinations, known older builds identified without applying unsupported changes, attributed lab manifests. Separate workspace and Test Lab link. External telemetry suppresses upstream overlay. The independent generator remains separate. Actual retail output and downstream portable-format attribution remain unverified/outstanding.

## Interface localization

Automatic Qt system UI language detection uses the ordered system language preferences, falling back to English. English, Spanish and Brazilian Portuguese; Portuguese locales use pt-BR. Settings > Language persists an explicit override or automatic mode and applies it on restart to avoid losing the current session. Initial native translations cover navigation, guided Lab controls, workbench controls, tool manager and Xbox HD Patcher interface. The original author’s translated option labels, descriptions and memory notes are used unchanged where available. Advanced findings, disassembly, dynamically generated diagnostics, some dialogs and other research controls remain English. No translation of hashes, paths, identifiers or file data.

### Expanded localization

18 selectable UI languages: English, Spanish, Brazilian Portuguese, French, German, Italian, Dutch, Polish, Russian, Ukrainian, Turkish, Simplified Chinese, Traditional Chinese, Japanese, Korean, Arabic, Hindi and Indonesian. French/German cover all 121 initial catalog keys; the 13 additional catalogs cover 80 keys each (navigation, guided testing and core tools). English fallback for other strings; upstream game-specific notes retain author-provided Spanish/Portuguese or original English. Chinese script tags override region, otherwise TW/HK/MO resolve to Traditional and other Chinese locales to Simplified. Arabic uses translated text with the existing layout; full RTL layout and multilingual visual review are outstanding. Automated tests check catalog keys, resolution and fallback.

Localization CI correction: run 47012140655 failed one obsolete test expectation (French and Japanese previously unsupported; now supported). Updated both expectations and retained fallback checks using unsupported Icelandic, ordered preferences and an empty preference list. Frozen Windows smoke test now verifies that every advertised non-English catalog and the credited HD patch catalog are included before launching the GUI. No language support or test gates removed.

## Beginner patching workflow correction

User feedback indicated the application was exposing research rather than a clear patch action. Home now has Patch this game, recognises exact Xbox HD Patcher revisions, and opens a single patch-selection/save dialog. Known combinations use original authorship and expected MD5; generated experiments are individually preflighted before being offered. Missing evidence is explained rather than presented as a working patch. Successful saves automatically select the new manifest in Test Lab's Play test stage. Added GUI end-to-end regression using a synthetic XBE with actual changed bytes and original-file preservation. Existing research and manual tools remain. Known matches still wait for the automatic scan to finish or be stopped; unsupported titles do not automatically gain a working patch.

Exact known revision now skips the initial deep scan (Scan again remains available). Home's primary patch action is moved above the technical findings. Existing patched option combinations are preserved by default rather than silently resetting them. Added actual generated-output and rollback GUI regression using controlled synthetic findings, plus a known-match load test that refuses unnecessary scanning. New interface strings fall back to English until translated.

## Report and refinement loop

Structured local reports and opt-in public GitHub issue submission, privacy-filtered JSON preview, report IDs, original/patched hashes, actual hardware fields and failure symptoms. Maintainer inbox: https://github.com/JayYardley/XBETune/issues?q=is%3Aissue+%22%5BTest+report%5D%22 . Read shared reports via `python -m tools.report_dashboard` or GitHub issue API. Self-reported evidence, not verified outcomes. Diagnostic alternatives generate exact upstream single-option combinations and dependency-safe removal variants from original executable; existing test lab validates and exports them. Generated lab patches now update changed section digests with rollback journal. No automatic submission; no credentials bundled. Hardware-specific ranking helper implemented; live instrumentation, automatic retest loop and ranking integration require further work. No retail runtime validation.

Follow-up: shared issue refresh and detail view inside desktop dashboard; developer script still available. No-patch report action captures exact revision without claiming a patch exists. Structured observations also enter local KB; generated experiments include a deterministic hash of actual planned byte changes and technique categories (no byte payload uploaded). Recovery variants are ordered by local reports only when exact plan and complete hardware profile match, and baseline is confirmed. Report dialog scrollable; advanced diagnostic workspace linked. Shared community evidence is not used automatically to alter patch bytes. Automated headless campaigns remain explicitly initiated; hardware probes and end-to-end public submission not physically tested.

Black-screen refinement: linked, preflighted present-parameter memory variants (one backbuffer and/or recognised MSAA disabled); bounded dependency-safe reduction variants; original baseline-first xemu campaigns with optional recovery variants, recording privacy-filtered trace summaries as inconclusive until actual user observation. Guided graphics-stage counter suggestion uses existing symbol discovery and size-aware placement, validates direct calls, excludes known branch/import/entry targets, requires explicit runtime storage confirmation. No automatic claim that a zero counter means boot failure. External debugger still needed to read counters; no device HRESULT or allocator failure capture verified. See docs/REPORT-TRIAGE.md.

### Completion of evidence-driven refinement

Explicit hardware-confirmed recommendations in beginner patch selection for both generated exact plans and credited upstream exact option combinations, using local and manually refreshed cached shared reports; local reports override duplicate public IDs. Recovery uses the same shared cache and only exact matching complete hardware profiles. Bounded adaptive xemu retest action runs baseline then preflighted candidates, dynamically queues dependency-safe reductions after target-size trace observations, deduplicates actual byte changes, persists all runs and stops on inconclusive baseline, exhaustion, cancellation or budget (12 runs). It does not claim gameplay success. Requires configured xemu, complete extracted media and packer; real game execution not validated.

### Runtime probe capture

Guided runtime diagnostics now include an explicit one-DWORD stdcall HRESULT return probe (named device creation/reset or surface allocation, verified return cleanup and user-confirmed ABI/storage); entry count, return count and last HRESULT. Existing tail-jump counters remain available for general named calls. Export writes local XBE-hash-bound descriptors and lab manifests. Runtime debugger reads only generated probe spans, requires recognised readable memory mappings and exact remote hook/stub bytes, and refuses unsupported responses. A privacy-filtered numeric sample is included in a report only when its instrumented XBE hash matches. RDCP protocol reference: https://xboxdevwiki.net/Xbox_Debug_Monitor . No remote writes, execution control, automatic title deployment or retail-hardware validation. Unknown monitor variants may reject walkmem/getmem; real-console compatibility remains to be established.

Adaptive retesting also works without a deep scan for exact original Xbox HD Patcher matches, checks all selected combinations against the pinned catalog hashes, retains attribution and excludes the upstream overlay when external telemetry is enabled. Regression fixtures cover known combinations, bounded retest termination, and remote hook mismatch refusal during runtime sample capture. Actual retail-game results and physical debugger compatibility are validation gates, not claimed successes.

## Beta 10 release candidate

Version 0.6.2-beta.10. Prior combined development commit ba64431 passed Linux and Windows tests and frozen GUI smoke test in run 47016603894. Release-specific workflow publishes only after both test/build jobs succeed, on the explicit Beta 10 release commit; main remains unchanged. Physical hardware and retail-game validation remain outstanding. See docs/BETA-10.md.

Beta 10 publication recovery: run 47018792183 passed both test/build jobs but checkout cleaned the downloaded artifact from the workspace before publication. Checkout now precedes artifact download, which uses runner temporary storage and a nonempty-file check. A one-time publish-only job reuses the verified original run after checking the source SHA, successful jobs and nonexpired artifact. The release tag identifies the original verified application commit, not the publication-only fix. Main remains untouched.

Beta 10 publish-only recovery run 47020426453 verified the source SHA, Linux/Windows jobs, artifact digest and inner ZIP integrity, then GitHub denied release creation with HTTP 403. The verified commit changes workflow files relative to main. GitHub's release API requires workflow-write authorization for this target, which Actions GITHUB_TOKEN cannot receive (https://docs.github.com/en/rest/releases/releases#create-a-release). Do not retry unchanged or retag to main. The release/beta-10 branch pins f4723f415e9a90624a275c4ef99d3245b3d73a69. An authorized repository owner can create prerelease v0.6.2-beta.10 targeting that branch, attach the inner XBETune-Debug-windows-x64.zip from run 47018792183 artifact 15676529577, and use docs/BETA-10.md. No tag/release was created by the failed runs. Future automated non-default-branch releases require an appropriately authorized release credential or a reviewed merge of workflow changes into the default branch. No credential requested or stored here.

Beta 10 authorization recovery: release/beta-10 now points to d0ace11d5d2336e330a4ef80b27101550c8d57e5. Its complete file tree differs from the original successful build commit f4723f4 only in .github/workflows/debug-build.yml, restored to the stable main version. All workflow files exactly match main. The application files, tests, version, documentation and release notes are byte-identical to the tested commit. The publish-only workflow independently verifies these invariants and reuses the verified ZIP. No permissions expanded; main unchanged. The release tag will point to the release snapshot, not the development-only workflow commit.

## Automatic-first application overhaul

The default executable and CLI GUI now open AutomaticWindow, not MainWindow. Original game selection, confirmed unmodified baseline, one generated output, one-click observation, automatic next variant, stop/complete/blocked are enforced session transitions. Known exact HD definitions prioritized with attribution and overlays excluded. Unknown games use conservative linked plans, evidence-checked memory/reduction experiments, original-hash checks, and no fake patch on insufficient evidence. Each session has atomic local state, a process lock, original/output hashes, unique test directories, restart/resume, deterministic report IDs, and last working output. Full folder/image input prepares a dependency-checked copied game or XISO (if tools configured); loose XBE input exports only XBE with explicit complete-media requirement. Missing assets or packer failures cannot create a falsely runnable disc. Advanced research is retained behind Settings. Reports saved locally with optional public draft opt-in; the browser submission is still the tester's action. Hardware unknown by default, stock 64 MB/HD assumptions for generation only, explicit actual profile optional. Generated stages progress on no visible improvement, prefer smaller alternatives on failures, bounded 12 attempts. No hardware/gameplay verification claims. New UI strings English fallback pending full translations. Tests cover known and generated binary outputs, baseline gates, resume, failure refinement, no-patch report, source/output tampering, full-media gate and single-path UI. Development build, not automatic Beta 11 release.

Automatic-first follow-up: baseline can identify Xbox vs xemu in one click, full folder media preparation must finish before results, failed packaging is retryable for the same exact patch, Xbox prefers copied game folders and xemu requires readback-verified disc. Last working generated recipe subset is preserved when recovering subsequent failures. Session-wide public report draft bundles baseline plus all attempts, old single-report format remains readable. No posting without tester confirmation. Loose XBE still requires user's complete game media and manual deployment. Test-ready disc checks size/mtime (not a fresh full-disc hash), copied folder checks executable hash. No physical Xbox test yet.

Automatic workflow now scans known revisions after eligible catalog combinations are exhausted. No-patch reports include bounded category counts when scan evidence exists. Public community feed refresh is enabled by default in automatic mode, can be disabled in Settings, is cached daily on successful retrieval and bounded to two issue pages; network errors do not block local testing. Complete media pending state is persisted before copying. Added regression tests for catalog-to-generated fallback and offline-safe report refresh. Actual retail Xbox testing remains outstanding.

The generated recovery path remains active after catalog fallback, including successful display-to-surface progression. Candidate writer rejections and duplicate output hashes are skipped without inventing a gameplay report; original-source identity changes still stop testing. Unpublished partial test directories from those rejected candidates are removed. Added regression coverage for fallback progression.

### Required tools and target hardware

Automatic pipeline workers now install missing official Windows x64 xdvdfs/xemu/xverter dependencies directly without dialogs, installers or elevation, only when needed. Portable builds store downloaded archives in tools/downloads beside the executable and extracted executables in versioned tools subdirectories. Persistent executable metadata enables reuse even without QSettings. Download retry uses pinned release URL and official asset API fallback, strict size and published SHA-256 when available, bounded timeout, safe extraction and cancellation. xdvdfs upstream does not publish a SHA-256; its exact asset size is pinned and archive/executable digests recorded locally. xverter pinned to official v1.5.0 executable; xemu and xdvdfs existing pinned release metadata verified. New automatic sessions must confirm all target hardware fields, with explicit unknown accepted, before creating any patch. Existing sessions without confirmation cannot proceed until confirmed or restarted. Actual network downloads will be tested on Windows CI; local environment has no external DNS. Firmware remains user supplied.

### Unknown-engine experimental patch development

The automatic pipeline no longer requires recognised Direct3D linkage or prior successful reports to develop a patch. New research_patch discovery constructs isolated experiments from decoded immediate width/height stores, PP-like structures, argument pairs, linked surfaces/viewport, referenced mode-table entries and directly referenced non-executable dimension pairs. Capstone validates actual immediate fields, exact original mapped bytes are checked, width/height changes are atomic, no-op members are removed, every candidate runs existing preflight and section-digest/rollback export. Ranking favours presentation structures and graphics context; community reports influence ranking but are not required. Independent alternatives remain eligible after black screens/no visible improvement, including smaller buffer/MSAA hypotheses. This is speculative patch development, not native 720p validation. No Phantom Crash executable was supplied, so actual retail results are unverified. Existing advanced conservative lab retained.

Extended static recognition to adjacent structure stores fed by immediately preceding register loads. Original immediate addresses remain patch locations. Older blocked/exhausted sessions with a confirmed working baseline and available test budget reopen automatically after the development engine revision increases; prior attempts remain recorded and are not repeated. No reanalysis loop when methods are unchanged.

CI recovery: run 47087998731 compiled successfully; 225 passed, 2 skipped, 2 failed because the new research test fixtures placed their session roots inside the original XBE directory. Both fixtures now use separate original and session directories, preserving the production isolation guard and full end-to-end assertions. Windows packaging was skipped in the failed run; rerun required.

### Unknown-engine development revision 3

A bounded straight-line register-provenance pass now recognises interleaved immediate loads, register copies and delayed dimension stores without requiring symbols. State is discarded at incoming branch targets, calls, unsupported instructions, stack/base changes and after 12 instructions; actual immediate bytes still undergo Capstone validation. Research discovery can also combine distinct matching-mode presentation and viewport/surface/size-structure leads in the same or directly related decoded functions, up to 12 combinations, retaining isolated alternatives. Automatic selection only escalates a coordinated plan after a strict component subset was reported runnable but no improvement, not after black-screen/crash. Blocked eligible sessions reopen on the new revision. Synthetic tests cover delayed register provenance and escalation gating. No retail-game compatibility claim; actual test reports remain necessary.

### Unknown-engine development revision 4

Calculated-dimension discovery runs during the existing decoded function sweep, with a cap of 512 leads. It recognizes adjacent 32-bit stores fed by immediate register seeds and short, contiguous arithmetic chains (left shifts, bounded immediate multiplication and addition/subtraction). Only exact inverse solutions with overflow-free forward replay are exported; branch-entry targets and unsupported operations invalidate hypotheses. Capstone validates the original immediate fields; preflight, atomic width/height grouping, digests and rollback remain mandatory. Computed leads may participate in the existing directly related coordinated research variants. New fixtures exercise actual analyzer discovery, export, decoded recomputation and rejection of nonintegral targets, branches and unsupported operations. Revision 4 allows previously blocked eligible sessions to retry without repeating old hashes. Dynamic values originating in runtime-only inputs, general allocation/pitch analysis, and retail-hardware validation are not covered by this method.

### Unknown-engine development revision 5

Experimental linear surface layout recognition finds adjacent width, height, pitch and byte-count stores, including bounded register-derived values. Requires a unique 16- or 32-bit pixel-width interpretation, exact original pitch × height byte count, stable destination base, no known interior branch targets, identical implied target pitch across all plausible alignments, and a bounded per-surface memory estimate (at most one eighth of assumed RAM, capped at 16 MiB). All four fields are modified atomically with original immediate validation. Isolated research width/height variants are suppressed on detected layout sites; linked advanced planner is unchanged. This does not identify a real allocator call or establish tiling/compression, texture lifetimes or actual free RAM. Tests exercise decoded binary export and refusal of ambiguous/wrong layouts. Retail validation pending.

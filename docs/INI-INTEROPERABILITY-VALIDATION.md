# INI interoperability acceptance gates (provisional)

## Actual guest result

On 2026-12-04 the original fixture from workflow 47319097489 ran under xemu 0.8.139 at 64 MiB and displayed PASS for all six legacy and hardware-loader checks (ISO SHA-256 5c29c21f92dd767eb4d46a4edbc053a40d2e4255a059489bfbb42283d0bd0af1). Invalid input reset previously upgraded declarations to stock.

The later build 47320605879 generated editor variants from one identical XBE using the same lossless editing backend as the standalone UI. Each variant was packed with xdvdfs 0.8.3 and its INI and XBE were independently copied back and byte-compared. All four ran in private xemu and displayed the expected CPU, RAM, GPU and timing policy with PASS for the six underlying checks. Stock 733333333/64/233000000/0; upgraded 1400000000/128/233000000/1; firmware 1400000000/128/233000000/2; missing section returned 0 and stock. These are guest-observed declarations, not measured clock rates or physical RAM. The same 64 MiB emulator was used for all four. The public backing HDD remained unchanged. Initial loaded-XBE observations were available; final QMP reads timed out under parallel software rendering, so screenshot observation is the result source. The detailed record is INI-EDITOR-GUEST-OBSERVATION-2026-12-04.json. No proprietary firmware or game media was uploaded.

## Required gates before enabling a field in production

| Area | Requirement / remaining validation |
| --- | --- |
| Actual consumer | Baked descriptor presence is not execution proof. Confirm initialization order, actual hook consumer, field semantics and original path/hash. Existing static patches do not become adaptive from metadata. |
| Units and defaults | Canonical integer Hz and MiB, independent clock declarations and correction policy. Missing/invalid profile preserves original timing and nominal stock assumptions; never physically downclock. |
| Hardware detection | Keep detected, declared and fallback values distinct. Actual memory size and safe available budget must be independently verified; never allocate extra memory solely from INI claims. Clock corrections require proven timer dataflow; avoid firmware double correction. |
| Per-XBE scope | Retain exact normalized relative path, original checksum, and patch identity; no basename fallback, no cross-XBE settings. Validate real launch chains, whole-folder relocation, HDD path and media mount behavior. |
| Transport | Preserve baked filename including numbered variants, ASCII, LF/CRLF, bounded decimal values, exact case and sections; reject malformed/duplicate settings. Explicitly track current 16 KiB reader limit vs theoretical 256 KiB parser ceiling. Large static manifests need a compact or streaming runtime format before production. |
| Editing | Preserve unfamiliar fields, comments, metadata and unrelated upgrades. Save with unique backup and detect external changes. Do not silently reseal a recorded test or overwrite original game content. |
| Dashboard | No final schema yet. Reuse grammar, units, exact identity, field capabilities and stock fallback; verify FATX filename constraints, backup/rename behavior and recovery on real Xbox. Do not assume desktop atomic replacement semantics transfer unchanged. |
| Runtime controls | Validate safe initialization and dependencies per field, including resolution/pitch/format/depth/buffer counts, memory allocation lifetimes, FMV/HUD/render transitions, simulation and audio timing. Unvalidated settings stay nonoperative. |
| Hardware boosts and online | Explicit opt-in only, hardware-specific measured bounds, thermal and restoration validation, no unsafe public multiplayer tests. |
| Evidence | Test original and edited INIs against identical patched executable bytes, on stock and genuinely upgraded hardware. Repeat cold boot, full launch chain, level/streaming and FMV checkpoints; report fallback distinctly. |

## Status

Desktop model -> disc -> guest declaration transport is demonstrated. Nested launch/INI lookup and injected diagnostic behavior have separate earlier controlled guest evidence. Automatic retail hardware consumers, reliable detection, adaptive graphics and memory, final large-game schema, dashboard implementation, physical hardware and multiplayer verification are still outstanding. Windows standalone packaging verification is separate from these tests.

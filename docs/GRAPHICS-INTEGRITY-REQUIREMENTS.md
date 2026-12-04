# Graphics integrity: a resolution patch is not a successful game patch

## Reference evidence

The maintainer identified the supplied Raze's Hell modified XBE as an ogxhd-generated attempt. A third-party comment relayed by the maintainer says the patch worked well on 128 MB, with a separate 1 GHz CPU patch; on 64 MB the tester reported missing walking animation, unreliable controls and a freeze loading level 3 from a save. Memory exhaustion was suggested by the commenter, not measured. Hardware, timing patch, exact binary and configuration identity of these observations are not independently established. Do not import this as a verified success or a measured memory failure. The private pair analysis separately found broad SDK mode-table edits, one-axis dimension changes, stale digests and an XMV arithmetic-coefficient change. These observations do not prove which edit caused each symptom. Other ogxhd attempts reportedly break FMV and render shader effects only in a 640x480 region at the top-left of a 1280x720 image.

## Mandatory patch-development rules

- Separate video output mode, scene-render dimensions, backbuffer, depth, intermediate render targets, viewport/scissor, full-screen composite, screen-space HUD and projection. A 720p signal alone does not establish native 720p rendering.
- Establish typed use and decoded dataflow for every edit, including SDK mode record fields. Review actual caller, control flow, supported branch and consumer. Do not globally substitute dimensions or float values. Preserve interlaced, PAL, alternate modes and intentional smaller effect textures unless a verified dependency requires change.
- Follow resource ownership through creation, binding, copy, resolve, sampling and release. Check pitch, layout, format, MSAA, tiling, allocation size, texture coordinates and shader texel-size constants. Some smaller shader targets should remain smaller; change their composite mapping only where necessary. Address reuse alone does not establish safe aliasing.
- FMV source/codec dimensions and coefficients are independent from output destination. Check decoding, stride, chroma/colour conversion, upload, aspect-correct presentation, timing/audio synchronization and return to gameplay. Never patch a video arithmetic coefficient merely because it equals a common display dimension.
- Separate graphics and CPU timing experiments. Check controller input, animations, physics, game speed, audio, texture streaming, save loading and transitions. Use identical scene/save and hardware/configuration per comparison. Do not infer memory exhaustion from a freeze or missing animation.
- Prefer measured free/total pages, allocation requests and actual lifetime/ownership to nominal resolution estimates. 128 MB success cannot establish 64 MB compatibility, and an upgraded CPU introduces a separate timing variable.
- Keep reference patches and their user comments unverified. No blanket promotion. Each candidate must pass independent checks on the exact original revision, actual hardware and configuration. Missing media is static-only research, not a failed game test.
- Use stock fallback on unsupported or missing runtime configuration. Never assume that all surfaces should be resized; preserve original behavior for unresolved consumers.

## Current implementation

The automatic test guidance explicitly asks about partial-screen effects, animation, controls, cinematics and transitions. A simple specific-problem dialog records bounded symptom identifiers in reports, with distinct investigation advice and triage visibility. Existing outcomes and legacy reports remain compatible. The read-only pair study now distinguishes one-axis changes, two-axis changes and control-only edits. The coverage model describes separate acceptance dimensions; it is not a new mandatory UI gate or automatic shader/FMV repair implementation. Full automatic resource dependency resolution, native scene-resolution proof and retail game testing remain outstanding.

### IPS references

The maintainer's Metal Arms stock/IPS pair is a promising reported-good reference, with a separate report that it runs better on 128 MB. Static comparison finds the same mode-table transition pattern as the Raze's Hell reference, plus a framebuffer initialization argument rewrite and two aspect-like float changes. That does not establish authorship, common tool origin, exact field semantics or in-game correctness. No raw retail offsets or binary deltas are retained in public documentation. The read-only `pair-study original.xbe reference.ips` accepts bounded standard IPS literal/RLE records, rejects overlapping writes or size changes for this same-layout study, and separately records bytes addressed versus bytes actually changed. IPS has no embedded source checksum; the supplied source is user-declared, not authenticated. No automatic promotion.

See [built-in widescreen development](WIDESCREEN-DEVELOPMENT.md): independent camera ratio dataflow, computed ratios, framing and opt-in cinematic-bar research. User-supplied IPS patches are maintainer references, not a required end-user input.

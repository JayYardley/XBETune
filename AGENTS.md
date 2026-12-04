# XBETune repository instructions

## Mandatory permanent attribution

The maintainer requires these acknowledgements to persist across **all future revisions**, including UI redesigns, release updates and packaging changes:

- **mulzoffh** — for their extensive research with **Xbox HD Patcher** (https://github.com/mulzoffh/xbox-hd-patcher).
- **Grimdoomer** — for their tool **XboxImageXploder** (https://github.com/grimdoomer/XboxImageXploder).

Both names, tool names and contributions must be visible on the main application's front page, its About section, and the repository README. Preserve them on the standalone diagnostic overlay patcher's front page and About section and in both portable-package README files as well. Use the shared `xbetune/credits.py` component. Do not hide these acknowledgements behind an optional preference or remove upstream attribution files. Retain the attribution regression tests and run them before release. Original authorship remains with the respective creators; attribution is not a substitute for any applicable licence requirements.

If a UI is replaced or moved, migrate the credits to the replacement front page and About section and update the tests to verify the actual new surfaces.

## Mandatory whole-game executable scope

Do not assume default.xbe contains gameplay or that a D3D library identifies the main game. All complete game folders and ISO/XISO/CCI sources must inventory every XBE (including nested files) before automatic patching. Treat explicit XBE paths and code references as launch leads, not proven runtime edges. Track each executable by relative path and exact hash; preserve launcher arguments, paths and original files. A loose launcher with references to other XBEs should recommend complete media without blocking patching. Never promote a launcher-only patch or a successful boot to whole-game compatibility. Missing debug/optional alternatives are evidence, not automatically required files. The multi-executable orchestration must independently plan, apply, test and roll back each participating executable, preserve menu/demo routing and validate the normal launch flow as well as alternate boots. Never stop merely because XBE references are missing or multiple XBEs are present. Warn concisely, consider all available XBEs, apply eligible patches only, leave unsupported files unchanged, and report partial coverage accurately. The standalone diagnostic patcher remains a deliberate per-XBE utility.

## Persistent independent executable treatment (mandatory)

Every found XBE has its own durable identity keyed by relative path and original SHA-256, scoped to the confirmed game session and hardware profile. Store independent analysis, candidate discovery, exact patch identities, unchanged/unsupported status, and contextual test observations per member. Never borrow another member's analysis, resolution, engine assumptions, RAM budget, patch bytes or test outcome. Identical bytes at distinct paths retain distinct records. A combined game observation is not proof that any particular executable was reached or passed. Isolate failed combinations and retain exact provenance for future individual refinement; never label an individual result verified without evidence that the relevant executable was exercised. Missing referenced XBEs remain advisory. Changing available original executable identities requires a new session rather than silently reusing prior evidence. Keep the novice-facing workflow concise, with details available on demand.

## Mandatory per-XBE patch configuration

Every new patch path must use the shared `patch_config` identity contract: normalized game-relative filename plus original SHA-256, with distinct candidate/output SHA-256 and patch ID sections. Never use filename-only, checksum-only, title ID or global fallback. Preserve original game INIs and independently verify generated configurations for copies, isolated variants and disc readback. Static patches are explicitly static; do not claim runtime INI settings until an independently validated Xbox-side reader and safe hook actually consume the exact scoped section. Any future runtime-capable patch must embed/bind its own original identity and section, use bounded parsing, and retain safe defaults on missing or invalid configuration. Do not silently substitute another executable's settings.

Recognize indexed executable path tables, not only immediate string arguments. Preserve their evidence as advisory until actual execution proves the launch. D: and CD-ROM paths resolve from the game root; never silently substitute a same-named nested executable. A renamed loose XBE may legitimately reference default.xbe, so do not discard this reference based on filename convention alone.

Runtime configuration contract: derive the root INI filename before candidate generation, use the original game-relative path and original SHA-256 plus stable patch ID for the embedded section. Never embed a final output checksum into its own binary. Compute a nested executable's relative INI path from its full depth, validate the actual loaded-image path rather than process CWD, and preserve original INI collisions. The freestanding parser must have explicit size/line/range limits and retain defaults on invalid/missing/duplicate settings. A compiled parser object is not evidence of Xbox-side injection or a verified runtime hook.

Headless emulator testing: never commit or upload private firmware/game media. Pin and hash-check official Linux emulator binaries, isolate configuration and HDD snapshot, bound run and log sizes, and distinguish process invocation/observed surfaces from verified boot. Native INI I/O must use validated existing kernel imports, passive-level execution, read-only synchronous access, bounded scratch and exact loaded-image identity; missing imports or unverified hook timing must not cause automatic injection.

The research runtime injector may only build an explicitly reviewed diagnostic candidate from a decoded direct CALL and verified preloaded unused cave, link to its actual address, preserve original call/CPU context, and allocate bounded writable storage. Synthetic Unicorn execution is not Xbox boot validation. Automatic sessions should persist runtime eligibility independently per XBE and continue static patching if unsupported.

Original guest fixtures may reserve explicitly reviewed code and writable regions to verify a real injected diagnostic, but fixture-specific markers must never be treated as general retail hook evidence. Keep guest matrix artifacts free of firmware and commercial media.

Preserve complete baseline/candidate disc trees and exact member hashes when comparing in xemu; sampled guest loaded-image names do not establish gameplay. Do not classify short cold-boot windows as failures. Record controlled positive/negative guest evidence separately from automatic game compatibility; keep firmware and private media out of repository.

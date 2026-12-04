# XBETune repository instructions

## Mandatory permanent attribution

The maintainer requires these acknowledgements to persist across **all future revisions**, including UI redesigns, release updates and packaging changes:

- **mulzoffh** — for their extensive research with **Xbox HD Patcher** (https://github.com/mulzoffh/xbox-hd-patcher).
- **Grimdoomer** — for their tool **XboxImageXploder** (https://github.com/grimdoomer/XboxImageXploder).

Both names, tool names and contributions must be visible on the main application's front page, its About section, and the repository README. Preserve them on the standalone diagnostic overlay patcher's front page and About section and in both portable-package README files as well. Use the shared `xbetune/credits.py` component. Do not hide these acknowledgements behind an optional preference or remove upstream attribution files. Retain the attribution regression tests and run them before release. Original authorship remains with the respective creators; attribution is not a substitute for any applicable licence requirements.

If a UI is replaced or moved, migrate the credits to the replacement front page and About section and update the tests to verify the actual new surfaces.

## Mandatory whole-game executable scope

Do not assume default.xbe contains gameplay or that a D3D library identifies the main game. All complete game folders and ISO/XISO/CCI sources must inventory every XBE (including nested files) before automatic patching. Treat explicit XBE paths and code references as launch leads, not proven runtime edges. Track each executable by relative path and exact hash; preserve launcher arguments, paths and original files. A loose launcher with references to other XBEs must request complete media. Never promote a launcher-only patch or a successful boot to whole-game compatibility. Missing debug/optional alternatives are evidence, not automatically required files. The multi-executable orchestration must independently plan, apply, test and roll back each participating executable, preserve menu/demo routing and validate the normal launch flow as well as alternate boots. Until that orchestration is implemented, the single-XBE automatic planner must explicitly stop on multi-executable media rather than claim full coverage. The standalone diagnostic patcher remains a deliberate per-XBE utility.

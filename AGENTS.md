# XBETune repository instructions

## Mandatory permanent attribution

The maintainer requires these acknowledgements to persist across **all future revisions**, including UI redesigns, release updates and packaging changes:

- **mulzoffh** — for their extensive research with **Xbox HD Patcher** (https://github.com/mulzoffh/xbox-hd-patcher).
- **Grimdoomer** — for their tool **XboxImageXploder** (https://github.com/grimdoomer/XboxImageXploder).

Both names, tool names and contributions must be visible on the main application's front page, its About section, and the repository README. Preserve them on the standalone diagnostic overlay patcher's front page and About section and in both portable-package README files as well. Use the shared `xbetune/credits.py` component. Do not hide these acknowledgements behind an optional preference or remove upstream attribution files. Retain the attribution regression tests and run them before release. Original authorship remains with the respective creators; attribution is not a substitute for any applicable licence requirements.

If a UI is replaced or moved, migrate the credits to the replacement front page and About section and update the tests to verify the actual new surfaces.

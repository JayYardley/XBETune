# Community JMP Intelligence — XBETune

XBETune can build a **read-only catalogue** from [Jay's Xbox Magic Patches](https://github.com/JayYardley/Xbox-Magic-Patches-by-Jay). The collection contains hundreds of human-readable `.JMP` patches, but they are not all tested or equivalent in rendering quality. The catalogue is **not** an auto-patcher or a source of confirmed game compatibility.

## Use in the application

Open **Community patches** and click **Update from Magic Patches GitHub**. This explicitly downloads the current public collection once, indexes its metadata on a worker thread, and stores a small JSON snapshot under `~/.xbetune/community-patches.json`. The executable will not download anything on startup. You may also import an existing definitions JSON offline.

Once an XBE is loaded, **Matches for this game** filters by the Title ID in the JMP version field, and displays whether the full XBE CRC32 also matches. A Title ID match alone is *not* enough to apply a patch automatically. The user can inspect the source JMP and import it into **Reference patches** with the original XBE to obtain actual evidence about file offsets, detours and code sections.

### Command line

```powershell
python -m xbetune catalog --sync --out patch-definitions.json
python -m xbetune catalog --source XBoxMagicPatches.zip --out patch-definitions.json
python -m xbetune catalog --catalog patch-definitions.json --match default.xbe
```

### Definition fields

`schema`, `source`, `source_commit`, `definitions` are the document-level provenance. Individual entries include source path, SHA-256 of the JMP source, game title, claimed patch type, credited author, region, version, Title ID, optional CRC32, counts of active and disabled offset/search/append records, structural clues, parse issues, a **non-verified** assessment, and a source URL.

No patch payload bytes are stored. The JSON is suitable for redistribution without game dumps, but it is *not* game runtime evidence. Default behavior does not promote findings into the `xbetune-kb.json` confidence system.

### Quality ladder (future automated test lab)

1. **Claim only** — patch filename or notes say 720p.
2. **Display selection** — code or mode data suggests 720p output; render resolution unknown.
3. **Backbuffer configured** — instrumentation establishes an actual 1280×720 swapchain/backbuffer; internal scene may still be 480p.
4. **Render target confirmed** — scene rendered at 1280×720, not merely scaled at presentation.
5. **Correct projection and UI** — wide field of view, HUD and cutscenes are aligned.
6. **Verified on target hardware** — stable boots, frame timings, video modes and RAM measured on original Xbox or repeatable xemu scenario.

Only direct instrumentation and controlled game tests should move an entry to levels 3–6. Screenshot comparisons alone provide clues, not conclusive evidence of internal resolution.

### Important limitations

- JMPs can patch an alternate executable, not always `default.xbe` (Half-Life 2 is a known example).
- Some contain APPEND and executable-section alterations that cannot be transplanted by shifting offsets.
- XBE header RAM flags do not mean 720p is viable on 64 MB hardware.
- Relative branches and equivalent logic can move between versions; CRC checks and original-byte validation are mandatory.
- A JMP comment containing `[-]` disables the *next complete record*. This is preserved in both the catalogue and the reference archaeologist.
- No catalogue result is applied automatically, even with matching Title ID and CRC32.

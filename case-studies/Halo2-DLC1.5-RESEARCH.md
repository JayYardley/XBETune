# XBETune reference study: Halo 2 DLC 1.5 / Grimdoomer HD v1.1

## Evidence boundaries

This study uses the original XBE, an independently provided `.JMP` recipe, and its
`hd_config.ini`. The reconstruction and all addresses in the machine-readable
`Halo2-DLC1.5.study.json` were obtained by inspecting those uploaded files.
The XBE was **not run**, the patch was **not applied to a file**, and this study
**does not verify** 720p operation on any machine. Reconstructed bytes alone
cannot establish successful GPU initialization, memory budget or runtime hooks.

External source for human cross-checking:
- <https://github.com/grimdoomer/Halo-2-HD> (README, requirements and limitations)
- <https://github.com/grimdoomer/Halo-2-HD/blob/main/src/halo2_hd_patches.asm> (runtime hook and cache implementation)
- <https://github.com/grimdoomer/Halo-2-HD/blob/main/src/Config.asm> (config parser and CRC32 option table)

**Source-version caveat:** the repository's main assembly contains a `.hacks`
segment constant at `0x586000`; this DLC 1.5 JMP reconstructs `.hacks` at
`0x596000`. The source remains useful for architecture and behavior, but absolute
addresses from that public source **must not be imported as confirmed DLC 1.5
labels** without direct binary validation. The modified XBE is not included.

## Verified structure from this particular XBE + JMP

| Property | Original | Reconstructed in memory |
| --- | --- | --- |
| XBE bytes | 4,919,296 | 4,931,584 |
| SHA-256 | `21b207e7efdacaf6124a0822837f8be570766a42505057f7fd2d2ba8f409c4fd` | `543165e312e85fe43ab6cfb891c291ff98af1a2a5766196d0a0080b5408c5cc9` |
| Section count | 33 | 34 |
| SizeOfImage | `0x5851C0` | `0x5881C0` |
| Init flags | `0x80000005` | `0x80000001` |
| First 30 bytes | Same | Same |

XBE certificate title ID `0x4D530064`. D3D8LTCG library 1.0.5849. The JMP
contains **38 file-offset writes**, **one search/replace pair that is a no-op
sentinel**, **one 12,288-byte APPEND**, and one disabled record. Most writes
edit XBE section descriptors, not resolution constants.

The new `.hacks` section has virtual address `0x00596000`, raw file offset
`0x004B1000`, length `0x3000` (12 KiB), permissions RWX (`0x7`).
A six-byte detour at **file offset `0x002CA9C0`**, original VA **`0x002DA9C0`**,
becomes `68 00 60 59 00 C3` (`push 0x596000; ret`). This demonstrates a
static control-flow route to the injected section. It does *not* show all the
runtime-installed hooks. Do not transplant this detour to another build.

The header's `XINIT_LIMIT_DEVKIT_MEMORY` bit (`0x4`) is cleared, but that only
removes a limit; it cannot create physical memory on a 64 MB Xbox. The
reconstructed SizeOfImage is `0xE40` bytes shorter than the end of the final
new section: record the discrepancy, investigate the loader, **do not automatically
declare the XBE invalid**. The original first-30-byte fingerprint survives
unchanged, illustrating why XBETune also needs SHA-256.

## Hashed configuration keys: 14 found

The injected image contains `D:\\hd_config.ini` but no literal strings for the
14 option names. Instead, the binary has packed **12-byte** entries:
`uint32 crc32(name)`, `uint32 type`, `uint32 default_bits`.
The demonstrated CRC variant is:

```python
(zlib.crc32(name.encode('ascii'), 0xffffffff) ^ 0xffffffff) & 0xffffffff
```

Types `0=int32`, `1=float32`, `2=string pointer`, `3=bool`. This detection is
reusable across other engines, but each detected table entry must be corroborated
by alignment, a valid type and a unique hash match—not a lone 4-byte integer.

| Config key | Name CRC32 | Supplied INI | Binary default |
| --- | --- | --- | --- |
| Enable1080iSupport | `4B51A48C` | false | false |
| Enable720pSupport | `3F060FF9` | true | true |
| DisableAnamorphicScaling | `C6F838A8` | true | true |
| DisableAtmosphericFog | `F02AD616` | false | false |
| FieldOfView | `6AB10407` | 70 | `0x00000046` (float-typed; suspicious) |
| SplitScreenFavor | `C156D0A4` | 1 | 2 |
| DisableHud | `1B9786A1` | false | false |
| DebugMode | `611DA1BE` | false | false |
| SetHddSpeed | `65FC3CC5` | false | false |
| HddSpeed | `1E21DA0D` | 3 | 3 |
| OverclockGPU | `B0F1B6E5` | false | false |
| GPUClockStep | `DC90CDDB` | 32 | 28 |
| EnableFanSpeedOverride | `40F0721B` | true | false |
| FanSpeedValue | `C6C92D4D` | 75 | 100 |

**Notable edge case:** the `FieldOfView` record has type float32, but default bits
`0x00000046` decode to ~`9.809e-44` as IEEE-754. The public Config.asm lists
70 as its intended default. The supplied INI sets 70 explicitly. This might
matter when `hd_config.ini` is missing, but runtime behavior is untested.
Other important mismatches are split-screen favor, GPU step and fan override.
The latter two only matter when overclocking is enabled; it is **false** in the
supplied INI.

## Runtime design learned from public source (not proved by binary reconstruction)

These are source-informed architectural conclusions and are **not promoted to
verified run results**. The upstream source (above) describes:

- HD mode eligibility via Xbox video flags **and** physical memory-capacity
  detection. 128 MB enables 720p and 1080i; the stock 64 MB path supports
  480p wide (720×480) and uses alternate render-target hooks.
- *Separate* hooks for mode selection, `IDirect3D8_CreateDevice`, viewport/screen
  bounds, primary render targets, surface allocation, D3D swap, split-screen
  bars, HUD, camera field-of-view, fog, and graphics cache lifecycles.
- On 128 MB systems, enabling triple buffering and using separate geometry and
  texture cache regions. The code defines 25/30 MiB texture cache options and
  15/20 MiB geometry cache options. These are definitions and conditional paths,
  **not proof all caches are simultaneously allocated**.
- Separate memory-region adjustments: 25 MiB for the 128 MB branch versus 1
  MiB for 64 MB, and patching the max physical page frame on upgraded systems.
- Hooking kernel/firmware return to trigger a **cold reboot**, because kernel
  runtime changes on the 128 MB path can make a normal return to dashboard
  unsafe. This is a separate deployment consideration, not just a video setting.
- 1080i uses an internal full-resolution 1920×1080 path, despite interlaced
  output. More output modes implies more than changing 640 and 480 literals.
- Potential tradeoffs involving atmospheric fog (performance vs. image
  quality), anamorphic scaling, split-screen preferences, HUD, FOV and Bink FMV.

### Compatibility and negative test cases (from upstream project documentation)

- **DLC 1.5 is a distinct executable**: the upstream v1.1 release added a
  separate 1.5 patch. A valid title ID or common D3D library is not a substitute
  for matching the original SHA-256 and code-layout evidence.
- v1.1 also notes fixing **Bink FMV playback at the selected resolution**.
  A video playback fix must be treated independently from the CreateDevice,
  viewport and normal gameplay render paths.
- The upstream developer reports **XQEMU and other PC emulator support is
  untested**, and Xbox 360 back-compat is unsupported. xemu testing cannot be
  assumed equivalent to actual Xbox compatibility.
- Reported runtime limitations include small HUD elements in HD, 640×480
  menu/lobby/loading UI paths, scrolling/bleeding fog at higher resolutions,
  possible save-checkpoint incompatibility, and 128MB capture incompatibility
  with legacy XBDM-based screenshot tools. These make good human-labelled
  regression scenarios, not automated binary signatures.
- On 128MB systems the patch implements kernel-related changes and a cold
  reboot on exit. Testing must account for startup, in-game rendering,
  cinematic playback and **safe exit**, not merely successful first frame.

### Dependency insights for XBETune's future detector

A valid 720p patch should be treated as a *set of correlated changes*, not one
resolution number. At minimum, investigate:

1. Input eligibility: EEPROM/AV flags, active cable, 720p bit, memory capacity.
2. Output: screen bounds, swap chain, CreateDevice, video encoder mode and
   fullscreen presentation parameters.
3. Memory: color front/back buffers, depth, tiling, off-screen targets, shared
   RAM regions, texture/geometry caches and physical allocator PFN limit.
4. Geometry/camera: viewport, projection, frustum, aspect, FOV, culling.
5. Independent rendering: HUD, split screen, fog, post-effects, FMV decoding.
6. Runtime hygiene: kernel hooks, device cleanup, cold reboot, behavior when
   `D:\\hd_config.ini` does not exist.

Rough reference memory: an A8R8G8B8 1280×720 color surface consumes ~3.516 MiB.
Two color buffers plus one 32-bit depth surface are already ~10.55 MiB;
three color buffers plus depth ~14.06 MiB, before tile/alignment constraints,
extra render targets, cache and code/data. This isn't sufficient by itself to
classify a game as 64 MB-safe.

## What is implemented in XBETune v0.6.0

- Generic `.JMP` parser, guarded in-memory application and strict overlap,
  bounds and search-match checks. **Never saves a patched XBE**.
- XBE section/header/flag diffs, detour decoding, VA↔file offsets, checksums.
- INI names matched via typed CRC32 table and literal strings, plus embedded
  external config paths; default-vs-INI discrepancies and suspicious float encodings.
- Evidence graph JSON and `.dot` export, distinguishing direct observations,
  inferred links, and unverified runtime behavior.
- Portable JSON case-study import into the append-only KB, storing site previews,
  configuration evidence, warnings and provenance. Idempotent by input SHA,
  reference patch and INI so different INI experiments remain independent.
- GUI `Patch archaeology` tab with three comparison views and explicit Teach KB.
- KB reanalysis considers newly imported reference patches as relevant evidence.
- Regression tests use synthetic Xbox-like fixtures; an optional real-case
  test checks the user-provided original, patch and INI without shipping them.

## How to reuse

```powershell
python -m xbetune case-study default.xbe "Halo 2 - DLC {720p} (GLOBAL) [grimdoomer 1.1].JMP" --ini hd_config.ini --report halo2-study.json --graph halo2-evidence.dot
python -m xbetune reference-import case-studies/Halo2-DLC1.5.study.json
python -m xbetune reference-cases default.xbe
python -m xbetune kb --verify
```

`reference-import` accepts the **static report** without needing the copyrighted
XBE/JMP files. The imported case can alert XBETune to title/library precedents;
it never authorizes automatic patch transplantation or upgrades confidence to
confirmed. If you have different patch/config versions, generate separate
studies to preserve their differences.

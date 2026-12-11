# Batch 66 — integrated native coordinate and quad development

## Outcome and source continuity

This checkpoint integrates the accumulated host models and reviewed
transaction adapters from Batches 61–65 into the actual native Suite.
It builds on the saved Batch 60 commit
`7a20c33d5fc3776fad992af733cff79a3ddfe580`, whose parent is the verified
Batch 59 branch revision `9f0afd62b2095620814f76c41cd496fef0c90044`.
The recovered Batch 65 archive has SHA-256
`535adfd58764141e3d6fdd53a7af762ed5007fa389e1abacaee52744d7c26777`
and is 37,170 bytes. Its source files were incorporated with canonical
native include paths; the old unbuilt-adapter limitation no longer
applies to the local Linux build of this checkpoint.

Four C++20 model modules now live under `native/include/xbt/model` and
`native/src/model`: geometry, conditional tile allocation, typed
coordinate planning and quad construction discovery. The coordinate
and quad experiment adapters are public native APIs linked into
`xbt_core`. Eight test targets were added to the existing 33-target
native CTest matrix, so the existing native CI configuration will pick
them up automatically on both Windows and Linux.

This checkpoint contains independently authored source and synthetic
fixtures. No retail executable, game media, private firmware or
proprietary Xbox SDK material is included. No new Python application
runtime dependency or Xbox payload is introduced by these models.

## What the integrated paths do

The coordinate planner operates on explicitly typed, complete groups
of float operands: viewport points, anchored HUD points, linear texel
coordinates, reciprocal texel steps, normalized UVs and horizontal or
vertical FOV. Raster dimensions, physical display aspect, viewport
origin/extent, texture extent and coordinate convention are separate
inputs. An identity transform preserves original bits, including
signed zero. Unchanged members stay in the reviewed group and must
still pass exact-byte and incoming-reference checks.

Quad discovery recognizes three narrow conventional D3D8 construction
forms: a mapped writable absolute vertex record, a 96-byte ESP-local
record, or a bounded conventional EBP frame containing that record.
Each form requires four XYZRHW/TEX1 vertices, 24 immediate field stores,
explicit shader setup and the exact four-vertex strip draw arguments.
The frame recognizer requires the complete supported prologue and
epilogue; it does not infer stack commitment from a few stores.

The experiment adapter independently reparses the original XBE,
checks the exact source-bound symbols and construction inventory,
validates Capstone's displacement/immediate offsets, and changes
only the approved scalar operands. It retains all address, opcode,
depth and RHW bytes that are outside the approved transformation.
Candidate analysis must retain the original instruction, reference,
function and issue topology; the complete quad inventory is rediscovered.
Every transaction must reverse to byte-identical original bytes.

Plan identities bind the original relative XBE path and SHA-256,
hardware declaration, base INI, typed geometry context, candidate and
rollback journal. Distinct paths retain distinct plans even when the
input executable bytes are identical. These INIs are static provenance;
this work does not install a runtime coordinate configuration reader.

## Automatic read-only inventory

The new `discover_quad_research` API selects the conventional shader
and draw targets from the completed exact-source symbol scan. The
caller does not supply raw addresses. Missing or multiple target
identities, conflicting aliases, unsupported variants, exhausted
analysis budgets, cancellation and unrecognized selected draws are
reported conservatively. An unsupported variant does not discard an
independently recognized conventional lead, but marks coverage incomplete.

The CLI entry point is:

```text
XBETune-Suite-native quads original.xbe trusted-xbsym.exe
```

It reuses the existing Windows symbol-helper launcher. Exit code zero
means this selected recognizer completed without a reported blocker;
it never means that the game is compatible or that all rendering was
discovered. Exit code 3 reports incomplete/cancelled research, and
identity or input failures use the existing error path. The JSON
reports source and helper hashes, selected targets, storage kind,
instruction/store counts and blockers. It explicitly retains false
values for automatic patch eligibility, complete rendering coverage,
effective GPU state, texture binding, storage lifetime and gameplay
verification. The command performs no executable writes or deployment.

## Defects corrected during integration

### Final float precision is part of correctness

A valid double result is insufficient when an XBE stores a float.
Two distinct quad coordinates can become identical after rounding,
especially with a narrow destination at a large viewport origin.
Linear UV scaling can also collapse a small interval. The planner
now revalidates both rectangles after encoding all 24 final float
values and refuses a collapsed result before creating a transaction.

The same issue applies to FOV. A horizontal angle just below pi can
widen to a valid double but round to a float at or above pi. The
coordinate planner now validates the final encoded angle. The Hor+
helper additionally refuses double results that round to pi or
underflow to zero. The new FOV regression fails against the recovered
Batch 65 model and passes against the corrected implementation.

### Source and construction bounds

Both experiment adapters bound their inputs before hashing: an XBE
of at most 32 MiB, a nonempty base INI of at most 256 KiB, and a nonempty
hardware declaration of at most 64 KiB. A matching hash alone no longer
makes an empty or oversized declaration acceptable.

The coordinate path requires complete decoded coverage for every
selected instruction. Quad planning rejects reordered construction
addresses. Quad discovery requires preloaded executable shader/draw
targets and rejects an alleged API target inside the candidate
construction itself. These checks supplement the existing exact
operand, entry, private-buffer reference and import-overlap checks.

### Matched memory trials retain unrelated resources

The Batch 60 matched secondary resize comparator requires identical
nonselected live-site inventories within each phase. Its regression
fixture now contains a separate 256x256 color surface. A matching
inventory qualifies; a missing object, increased count or changed
nominal extent prevents qualification. Restoring the inventory
qualifies again without adding that surface to the selected savings.
This closes the previous test gap around unrelated resource changes
that could otherwise confound an apparent sampled memory gain.

## Verification recorded for this checkpoint

Local toolchain: GCC/G++ 14.2.0, CMake 4.5.1 and OpenSSL 3.5.10.
Capstone is the repository's exact pinned 5.0.3 commit
`5cca00533dadfe53181f1de3525f859769f69b65`, built as static x86-only C.
No stub parser, mock disassembler or replacement transaction engine
was used for the adapter integration tests.

The first native Windows CI run found a missing direct `<string>`
include in the coordinate test's `std::to_string` failure reporter.
Linux's transitive includes had hidden that portability defect. The
coordinate and geometry tests now both declare that dependency
directly; production transformation behavior is unchanged. The
existing legacy Linux/Windows tests and portable application packaging
passed for the integration commit. Native Windows must be rerun on
the include correction before its gate can be marked passed.

| Gate | Observed result |
| --- | --- |
| Complete Linux Release build | Passed |
| Complete Release CTest matrix | 41/41 passed |
| Complete ASan/UBSan build | Passed |
| ASan/UBSan CTest matrix, leak detection off | 41/41 passed |
| LeakSanitizer with leak detection on | Unavailable: fatal ptrace/tracing incompatibility in this host |
| i386 payload verifier | All 31 records compared against two independent additional links each |
| Native executable version check | Passed |
| Existing synthetic analysis/cache benchmark | Executed successfully; not a performance improvement claim |
| Windows/MSVC | Source portability reviewed; actual run still required |
| xemu, retail boot, gameplay and physical Xbox | Not run |

The sanitizer pass used `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1`
and `UBSAN_OPTIONS=halt_on_error=1`. The unsuccessful leak-enabled
run is retained separately in the handoff evidence; it is not reported
as a leak-free result. Production code and CI sanitizer policy were
not weakened to accommodate this host.

Model tests report 1,805 geometry/tile checks, 435 typed coordinate
checks, 121 absolute quad checks, 1,346 ESP checks and 13,286 EBP checks.
The actual quad adapter reports 2,056 checks over 24 fixture runs;
there are 20 distinct encoding/order/UV combinations because the
absolute fixture does not use the wide-displacement flag. The new
research wrapper reports 24 assertions. Coordinate adapter tests
also verify exact rollback, independent topology, all review gates,
per-path/configuration/hardware identity, unchanged operand entry
rejection, unknown indirect calls and permitted kernel imports.
These are assertions on synthetic fixtures, not counts of tested games.

To reproduce from the repository root:

```sh
cmake -S native -B build/native-release -DCMAKE_BUILD_TYPE=Release
cmake --build build/native-release --parallel
ctest --test-dir build/native-release --output-on-failure

cmake -S native -B build/native-sanitize -DCMAKE_BUILD_TYPE=Debug -DXBT_SANITIZE=ON
cmake --build build/native-sanitize --parallel
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ctest --test-dir build/native-sanitize --output-on-failure

bash native/scripts/build-payloads.sh build/native-release/xbt_payload_tool runtime/ini_reader.c build/native-payload-check
```

Use the normal leak-enabled sanitizer default on an untraced host.
Only if the host reports the same tracing incompatibility, repeat the
test with `detect_leaks=0` and record the missing leak-check coverage.

## Remaining engineering boundaries

Independent evidence of semantic roles, active mode, every relevant
consumer, effective GPU state, stack/private storage lifetime and
texture binding is still required before applying an experiment to
a real game. The static recognizers do not prove the absence of
computed aliases, indirect consumers or unobserved rendering paths.
They do not identify general vertex buffers, arbitrary interleaved
stack stores, LTCG variants or shader-generated geometry.

Tile-region, tag and allocation arithmetic remains conditional
planning. It does not measure actual physical layout, available
contiguous memory, GPU retirement or reclaimed storage. Native 720p,
memory savings, FMV correctness, input mapping and complete gameplay
coverage require separate matched runtime evidence. The next useful
work is evidence for texture/viewport/state ownership and continuous
rendering consumers, followed by qualification through the existing
per-XBE pipeline. These checks belong in the implementation; novice
users should not be asked to find offsets or reverse engineer calls.

This source checkpoint is not a packaged application release.
`DEVELOPMENT_REVISION` remains unchanged; a future distributable build
must satisfy the repository's revision and publication requirements.

## Attribution and public references

Preserve all existing project notices and credits, including mulzoffh
for Xbox HD Patcher research, Grimdoomer for XboxImageXploder, the xemu
project / Matt Borgerson and contributors for the Copyright-Free Xbox
HDD Image, and the Cxbx-Reloaded/XbSymbolDatabase contributors.

The conventional draw ABI and strip/FVF references used by the carried
forward model are public Cxbx-Reloaded source:

- [Direct3D9.cpp](https://github.com/Cxbx-Reloaded/Cxbx-Reloaded/blob/master/src/core/hle/D3D8/Direct3D9/Direct3D9.cpp)
- [XbD3D8Types.h](https://github.com/Cxbx-Reloaded/Cxbx-Reloaded/blob/master/src/core/hle/D3D8/XbD3D8Types.h)
- [nxdk pbkit](https://github.com/XboxDev/nxdk/blob/master/lib/pbkit/pbkit.c) for the conditional tile model's public reference
- [Capstone](https://github.com/capstone-engine/capstone/tree/5cca00533dadfe53181f1de3525f859769f69b65); its existing BSD and LLVM notices remain packaged by the native build

These references do not establish runtime behavior of any particular
retail title or replace the required independent consumer review.

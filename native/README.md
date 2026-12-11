# XBETune Suite native migration — foundation 0.1

> **Retail-first diagnostic policy:** Existing XBDM client code is optional legacy interoperability research only. XBETune Suite must not require, acquire, download, bundle or distribute Microsoft's proprietary debug monitor, debug kernel or official XDK. The supported retail direction is independently authored Companion telemetry, local overlay and offline reports with XBE + INI deployment. Current XBDM capture APIs are not yet migrated to that transport. See AGENTS.md for mandatory provenance and release rules.

C++20, CMake, Windows BCrypt / Linux OpenSSL. No Python interpreter,
Qt or web runtime needed for this core and read-only CLI. Introduce
Qt 6 Widgets after native engine contracts stabilize.

## Latest integration checkpoint — Batch 66

The geometry/tile and typed coordinate models from Batches 61–65 now
build inside `xbt_core`, together with the coordinate and absolute,
ESP-relative and EBP-relative quad transaction adapters. Their tests
use the real XBE parser, pinned Capstone analysis, section digests,
transaction journal and rollback implementation. The saved Batch 60
matched secondary resize work is included in this checkpoint.

`XBETune-Suite-native quads <original.xbe> <xbsym.exe>` automatically
resolves one conventional shader/draw target pair from the completed
source-bound symbol scan and emits a read-only construction inventory.
The existing trusted native symbol helper is used; the command does not
ask users for addresses or modify an executable. Missing, ambiguous,
unsupported and unrecognized paths remain explicit. A complete scan of
the selected recognized calls is not complete rendering coverage or
automatic patch permission. The helper launcher currently uses the
existing Windows implementation; the research API and tests run on
both native build platforms.

Local Linux Release and ASan/UBSan runs pass all 41 CTest targets. Leak
checking is unavailable in the traced execution environment and was
disabled for the sanitizer pass; address and undefined-behavior checks
remain enabled. The repository's 31 i386 payload records also passed
independent relocation comparisons at two additional link addresses.
Windows CI and guest/hardware qualification are separate gates. This
is a native source development checkpoint, not a new application release.
See [the Batch 66 integration record](../docs/NATIVE-BATCH66-INTEGRATION.md)
for scope, safeguards, reproduction and remaining work.

## Build and foundation scope

Build: cmake -S native -B build/native
Then cmake --build build/native --config Release --parallel
and ctest --test-dir build/native -C Release --output-on-failure.
Linux requires OpenSSL development headers. Windows MSVC uses BCrypt.
CLI: XBETune-Suite-native inspect default.xbe emits identity JSON without
modifying or exporting any executable.

Scope: bounded XBE parsing, indexed bidirectional mapping, retail/debug/
Chihiro keys, Unicode certificates, SDK library pointers, kernel thunks,
SHA256, length-prefixed SHA1 section digests, source-bound in-memory
data-only transactions, group dependencies/conflicts, deterministic
ordering and hash-checked rollback. Reject overlapping sections, zero
fill and cross-boundary reads. No executable-code or caller-supplied
header writes, no patch output CLI, no assertion of game compatibility.
Header RSA signature is not repaired by section digests.

Next: native Capstone C API instruction and reference index, benchmark
and shared parallel analysis cache, legacy/native parity fixtures,
validated code patching and journal interchange, workspace allocation,
memory/FMV/render and performance analysis, runtime diagnostics, xemu
and FTP, automation scheduler, Qt Widgets UI, standalone tools and
updaters. No Python runtime in the finished applications. Keep revision
216 available until parity gates pass. Verified batches 26–29 retained
as migration references; stop adding Python features. Existing tests
remain useful until replaced by native parity tests. No game binaries.

Credits: mulzoffh (Xbox HD Patcher research), Grimdoomer
(XboxImageXploder), XbSymbolDatabase/Cxbx-Reloaded and xemu contributors
including xemu HDD image. See existing third-party notices. The native
foundation does not bundle those upstream tools yet.

## Native analysis 0.2 development

Pinned Capstone 5.0.3 source (exact commit), x86-only static C library;
CMake fetches it at configure time. No Python binding. Recursive entry and
call-root decoding, optional explicit seeds, sorted instruction/reference
indexes, conditional branch edges, absolute memory/address literal leads,
kernel import slot references, bounded per-root reachable instruction counts.
Overlapping instructions, unresolved transfers, cancellation and exhausted
budgets are explicit. No full CFG ownership, indirect branch resolution or
code patch authorization. CLI `analyze` emits counts and status; `benchmark`
runs three fresh analyses on the same local XBE, excluding load/hash time.
CI also runs a 256 KiB synthetic reachable-code benchmark. No Python speedup
is asserted without matched measurements. Persistent cache and parallel
analysis are subsequent work. Capstone BSD license must ship with artifacts.

## Native shared analysis and research

In-process cache shares immutable analysis snapshots by full XBE SHA256,
all analysis limits and canonical explicit seeds. Same-key concurrent work
coalesces; cancelled/exhausted/ambiguous builds are not retained. A cancelled
leader does not poison other callers. Default retention is eight entries or
128 MiB of estimated snapshot/vector storage; external shared owners may
retain evicted snapshots, and active decoding is not included in this budget.
No persistent cache yet. The native `research` CLI reports section mapping,
zero-fill, raw padding, digest comparisons, reference counts and control-flow
issues; independent reference/control passes can run in two worker threads
while the caller inventories sections. Results are deterministic and source
bound, not patch authorization or actual Xbox RAM measurement. Benchmark
includes 10,000 cache lookups and serial/parallel result parity. Capstone
licence and LLVM notice are now included with the Windows artifact.

## Native immediate experiments and rollback journals

Explicit reviewed code experiments can now change entire indexed, unprefixed
32-bit MOV/PUSH/CMP immediate instructions in preloaded executable sections.
The whitelist excludes stack/frame register writes, opcode/operand-shape
changes, pointer literals, branch edits, entry into instruction interiors,
address-taken instruction starts and unresolved control flow (except exact
kernel-slot calls). The source and actual candidate are independently
analyzed; their instruction, reference and function topology must match.
Ordinary data transactions cannot edit code. No mixed code/data edits,
new executable output command, injection, automatic game recipes or hardware
qualification. This is intentionally narrow and will reject most complex
retail control-flow graphs pending better provenance analysis.

Native binary XBTJ v1 rollback journals carry source/candidate SHA256,
canonical file-offset spans and an envelope SHA256. Size, overlap, exact
bytes and restored source identity are checked. The checksum is not a
signature. Legacy Python JSON journal interchange is still outstanding.
No source game files or journal payloads are uploaded automatically.

## Native shared workspace qualification

Compatible 32/64 KiB workspace planning: unique named components, 16-byte
alignment, page-aligned code/data split, extra pages assigned to data.
Native normalization validates one externally produced RWX append before
restricting it to RX or RW and refreshing the section digest/image extent.
Final qualification independently verifies both appended empty sections,
original file body, mappings, imports, full certificate and known relocated
header metadata; exact source rollback from original header and body.
No native process launcher yet: callers must provide the actual helper
output from a disposable copy. Some valid header layouts may be refused;
unknown metadata and hidden loader dependencies are not proven safe.
No injection, automatic game patches or guest boot qualification. Native
workspace receipt is currently in-memory, separate from XBTJ same-size
journal and legacy schema-4 JSON. Persistent analysis database is still
outstanding. XboxImageXploder is credited to Grimdoomer; no upstream code
copied or redistributed in this batch.

## Native allocator execution and durable workspace receipts

Windows-only CreateProcessW runner, no shell or console, exact local trusted
helper identity checked before/after invocation. Each call uses a separate
temporary copy and a Windows job with kill-on-close, 60-second maximum
and cooperative cancellation. Relative ASCII input name supports Unicode
parent directories. Preflight checks the known header/append assumptions;
each output is independently normalized and the complete workspace verified.
The Windows CI builds and tests the pinned real XboxImageXploder helper and
includes its upstream README and attribution notice in the native artifact.
The process runner is not a sandbox for untrusted executables.

`XBETune-Suite-native workspace original.xbe new-directory [trusted-helper.exe]`
exports an empty 32 KiB workspace (8 KiB RX/24 KiB RW) and `workspace.xbtw`.
The default helper is relative to the executable path; use explicit path if
launching via PATH. The destination must not exist. `verify-workspace`
accepts the candidate and receipt and reconstructs the source for independent
qualification. XBTW v1 stores source/candidate hashes, original header,
capacity and canonical component definitions plus an envelope checksum.
No trusted placement addresses are serialized; decode recalculates them.
Checksums detect corruption, not authenticity. No executable payload or
hardware qualification yet. Linux exercises mock runner and receipt tests;
real process integration is Windows only. Persistent analysis database deferred.

## Native diagnostic payload build and staging

Repository-owned freestanding i386 runtime is compiled with GCC/ld/objcopy
in Linux CI, with no Python or runtime compiler. Native ELF32 importer checks
allocated read-only sections, exact flat bytes, executable named entry,
internal R_386_32/R_386_PC32 relocations, symbol definitions and nonoverlap.
All 15 entry records are linked at 0x40000 and independently compared with
links at 0x123400 and 0x20a00000. XBTP v1
records bind canonical source hash, code hash, entry and relocation offsets
with envelope checksum. CI publishes separate payload artifact and manifest;
Windows packaging integration is deferred. A caller must supply an exact
trusted record hash (checksums alone do not establish authenticity).
Native staging requalifies empty workspace receipt, restricts placement to
named RX components with 256-byte aligned bases, preserves original game
sections and entry point, updates digests and verifies rollback. Existing
16-byte workspace plan may need explicit alignment padding. Staging does
not activate the code, allocate runtime state, install a hook or qualify
hardware. No automatic imports, trampoline or persistent analysis database
in this batch.

## Native direct-call diagnostic experiments

Explicitly reviewed original direct E8 sites (1–16, same target) in
preloaded executable sections can now be redirected to a qualified
workspace wrapper. Minimal counter mode only preserves EFLAGS and atomically
increments a private aligned word. Metrics mode uses the existing 200-byte
headless runtime ABI, serializes sampling with LOCK CMPXCHG, saves/restores
GPRs, EFLAGS and x87/MMX/SSE via an aligned FXSAVE area, and tail-jumps to
the original target. It requires existing exact clock/query/IRQL imports
(125/181/103), trusted payload record identity and explicit FXSAVE context
review. No automatic import extension or startup/display draw. The caller's
original return address and arguments remain untouched. Actual stack and
FPU context compatibility still require guest/hardware verification.

Reconstruct original via workspace receipt, require reachable exact
instruction sites, reject alternate entries and original raw literal
references to hook bytes or workspace, independently decode generated
wrapper skeleton, reparse and analyze candidate, check original instruction
coverage and tail target, and verify rollback. Computed aliases, complete
control flow and presentation semantics are not established. Conservative
64 MiB raw scan and analysis budgets may reject real games. No automatic
hook selection or public export command yet. Coherent 200-byte metrics
reader requires two identical unlocked records; reports call rate rather
than verified FPS. No Xbox memory savings or boot claims. Persistent SQLite
analysis cache and Windows payload packaging remain outstanding.

## Native presentation research and diagnostic exports

Fixed false address match at raw offset 0x10f: byte windows crossing aligned
fixed-header DWORDs are not pointer fields. Aligned fixed header words and
all remaining original bytes are still checked. Raw literal scanning is
conservative; numeric coincidences can still cause refusal, and computed
aliases remain unknown.

Native Windows runner shares bounded job/timeout management for both
XboxImageXploder and the pinned XbSymbolDatabase helper. New helper output
mode has exact revision/completion markers; existing stdout JSON is unchanged.
Research binds source and helper SHA, parses bounded output and recognizes
conventional named D3D8/D3DX8 Present/Swap direct-call groups, rejects
LTCG/conflicting/ambiguous targets, alternate entries and excessive groups.
No symbol match constitutes patch or presentation proof. CI packages the
pinned helper and MIT licence. The helper is trusted local code, not sandboxed.

`presentation original.xbe xbsym.exe` reports leads only.
`counter-test original.xbe new-directory XboxImageXploder.exe xbsym.exe --reviewed-experiment`
requires one unblocked lead and explicit experiment flag. It exports default.xbe,
workspace.xbtw, diagnostic.xbtj and informational diagnostic.json. No original
file overwrite or automatic deployment. The library also supports metrics
export with separately trusted payload and context review. `verify-diagnostic`
reconstructs storage and source using receipts; this proves exact rollback,
not authorization, live state identity or runtime compatibility. Metadata
JSON is not trusted for verification. Real-title discovery and hardware
verification remain outstanding. Missing import extension, XBDM, persistent
SQLite storage and Windows payload artifact bundling remain outstanding.

## Native read-only XBDM capture

Native Winsock/POSIX TCP uses nonblocking I/O, absolute deadlines and
cancellation; explicit RFC1918/loopback IPv4 only. No discovery, authentication
bypass, writes, execution controls or arbitrary command interface. RDCP
running path, walkmem, bounded 64-byte getmem and exact backing XBE getfile
(up to 32 MiB) are supported. Malformed/truncated streams are not reused.
The capture library reconstructs the reviewed diagnostic experiment from
local artifacts, compares exact journal and candidate identity, checks
reported running path and backing SHA256 at both boundaries and verifies
live code bytes around two state reads. No addresses are trusted from
informational JSON. Reports call entries, not verified FPS; no proof of
uninterrupted execution, physical hardware type or successful gameplay.
Explicit reviewed request still required by library; standalone capture CLI,
continuous stage recording, native debugger UI and missing imports remain
outstanding. Protocol tests use a fragmented mock transport; real console
network tests are not yet available. Fixed Windows helper build by removing
obsolete hard-coded VS2022 generator selection (CMake selects installed VS).

The capture integration regression drives a simulated RDCP guest from the
actual exported candidate, checks both backing-file boundaries, rejects
live code/title/disk mutations and treats torn counter reads as incoherent.
Wire line parsing avoids per-byte vector allocations; capture uses an outer
120-second cooperative budget in addition to command deadlines (an in-flight
command may finish after the outer deadline). Uses the actual reported path
for file retrieval, comparing the expected path case-insensitively.

## Native memory experiment policy and capture commands

Experimental commands, Windows symbol/allocator helper required:

- `metrics-test original.xbe new-directory allocator.exe symbols.exe payload.xbtp sha256 --reviewed-experiment --reviewed-fx-context`
- `capture-counter original.xbe directory symbols.exe local-ip console-path --reviewed-experiment`
- `capture-metrics original.xbe directory symbols.exe local-ip console-path payload.xbtp sha256 --reviewed-experiment --reviewed-fx-context`

The metrics payload must be the exact trusted XBTP record for
`xbt_native_metrics_tick`. Review flags are explicit local acknowledgements,
not a substitute for real context review. Capture reconstructs the request
from the original and local symbol helper, requalifies receipts and live
code, and never accepts arbitrary addresses or writes. The CLI uses the
existing read-only XBDM transport; retail Companion is not yet supported.
A coherent capture is not verified gameplay or FPS.

The native memory policy exposes a bounded original-relative capacity ladder
for explicitly observed writers and consumers with phase coverage and a
nonzero reserve. Known working cuts are retained below failed bounds;
pending and inconclusive trials prevent blind escalation. Scope is exact
source, normalized relative member, hardware and configuration, plus the
capacity writer and original value. Eight attempts per family are allowed.
No patch bytes or new RAM claims are generated.

Native memory comparison consumes local coherent CaptureProof objects,
requires two distinct fresh runs per candidate per requested phase, matches
scope and reported total pages and uses the lowest trial minimum minus
the highest baseline minimum in each phase, then takes the worst phase.
Negative results are retained. Run IDs and phase/freshness flags are supplied
by the local caller and are not attestation. Lifetime minima cannot be
relabelled as phase minima without fresh counters. The comparison library
is not yet wired to automated session collection or retail Companion;
it never authorizes physical reclamation, patching or HD qualification.

## Resumable native memory experiment session

MemorySession selects the smallest next policy cut and binds it to a unique
plan/candidate digest. One pending experiment at a time; eight maximum per
writer family. Prior working cuts remain below a known failed bound. Retain
only positive conservative memory comparisons with explicit local
compatibility; missing, negative or incompatible evidence is inconclusive.
Menu, gameplay and transition phases are mandatory, with movie phase added
when applicable. Do not reuse run IDs across experiments in a session.

XBTM v1 is a bounded checksummed immutable checkpoint, including original
scope, evidence, phase contract, baseline, candidate identities and run
observations. Reopening requires independently supplied identical evidence
and replays each transition, including comparison of stored metrics.
Checksum is not attestation: this remains local experimental evidence.
Caller must save checkpoint bytes in fresh files; filesystem persistence,
automatic capture collection and machine-code candidate generation are not
wired to this library yet. No automatic deployment or HD qualification.

Windows helper now uses checked wide CRT file functions rather than disabling
deprecation warnings.

## Reviewed pool-capacity candidate generation and storage

Native generation now consumes the session's next bounded cut, an exact
source-bound reviewed PUSH imm32 size immediately preceding an imported
ExAllocatePool/ExAllocatePoolWithTag call (ordinals 14/15), and explicit
ownership/consumer review. It refuses alternate entries, unknown imports,
unreviewed semantics and mismatched identities. The existing immediate
transaction engine independently verifies the original/candidate topology,
section digest updates and byte-exact rollback. Other writer forms,
including absolute global root-pool stores, remain unsupported.

The exporter creates a new directory with candidate.xbe, rollback.xbtj,
experiment.xbtc and a completion digest. It reopens/reconstructs the
candidate against the same session and review. The original is untouched.
Raw candidate identity is deliberately not registered as an instrumented
metrics candidate. Matched diagnostic composition and capture are still
required to connect this generator to automated qualification.

Checkpoint storage uses a new directory per snapshot, session.xbtm and a
completion digest, with bounded readback and deterministic replay.
Incomplete snapshots are refused; no automatic deletion or overwrite.
These are local private-workspace artifacts, not public repository inputs.
Completion hashes are corruption checks, not authentication, and stream
flush is not a guarantee of power-loss durability. No runtime INI consumer,
hardware validation, automatic deployment or physical memory savings claim.

## Matched native pool diagnostics

Given an existing reviewed metrics baseline and a pre-experiment session,
the pair generator restores the original XBE, independently reconstructs
baseline instrumentation and generates the next reviewed pool cut. It
reuses the exact qualified workspace layout rather than calling the
allocator again. The trial workspace is requalified against the raw pool
candidate, receives the identical diagnostic request with its own source
identity, and is independently reconstructed. The final pair must differ
only in the reviewed size instruction and its active section digest;
the complete instrumentation, state layout and file size must match.

The trial directory includes diagnostic and workspace rollback receipts,
raw-pool.xbtj, pair.xbtp and a completion digest. The session records the
instrumented trial identity, not the uninstrumented capacity patch. Keep
the immutable pre-experiment session checkpoint alongside each pair:
verification and capture reconstruct the next cut from that snapshot.
Both candidates and the actual loaded capacity instruction are checked
during read-only XBDM capture. PairedCapture retains the raw source proof
and separately maps the observation to the original family after verified
lineage; callers should preserve the raw proof and pair identity alongside
the session. Freshness and phase completion remain caller-reported.
No automatic collection, physical-memory claim, retail Companion transport,
guest execution or release qualification is established by these tests.

## Native heap discovery

`XBETune-Suite-native heaps original.xbe` emits a source-bound bounded
read-only allocation inventory. It recognizes exact imported CALL sites
and decoded direct CALL-to-JMP import thunks for pool, tagged pool and
contiguous memory (ordinals 14, 15, 165, 166); free sites (17, 171) are
inventoried separately, never paired by proximity. For the nearest size
argument it recognizes local immediate pushes, MOV register immediate
followed by PUSH of the same register, and PUSH of a writable preloaded
absolute global. Alternate entries and references into the producer/call
window block attribution. Global research lists decoded absolute constant
stores, distinct initial values, other references and conflicting writers.
No inferred nominal value is a physical allocation, ownership or high-water
claim. No automatic edit or lifetime pairing is authorized. Discovery
is limited to the decoded graph, bounded to 4096 reported sites of each
class and 256 globals, with truncation/cancellation status. Root-pool
consumer closure, computed aliases, wrappers and runtime probes remain
outstanding. The existing reviewed pool generator is still separate.

## Native completed-call lifetime accounting

The native lifetime analyzer consumes bounded, ordered completed allocation
and release events with explicit phase boundaries. It reconstructs the
original source's discovered allocation sites, requires declared coverage
of all discovered sites, matched allocator/free families, a locally
reported empty starting ledger and closed capture without dropped events.
It tracks live pointers, requested bytes, peak requested bytes, failed
allocations and releases, separately for pool and contiguous families.
Active allocations carry across phase boundaries. Unknown releases,
duplicate live pointers, wrong families, gaps, incomplete discovery,
missing phases and overflow reject the report. JSON contains aggregate
counts only and suppresses numeric partial results on failure.

This is host-side replay of a local trace, not an implemented guest
collector. The original-source identity restriction is deliberate until
the instrumentation lineage adapter exists. Local phase and start/end
claims are not independently authenticated. Discovery cannot prove
hidden allocator closure. Requested-byte peaks are not physical pages,
nor the occupancy of a root arena; never feed them directly into the
capacity reduction policy. No automatic heap edit or HD authorization.

## Native guest lifetime recorder (experimental)

The freestanding xbt_lifetime_record payload uses a private 4096-byte
zeroed buffer, containing a 16-byte header and 255 completion records.
It uses no allocations, file access or kernel calls. Nonblocking lock
contention, overflow or invalid arguments set a sticky fault and stop
useful collection. It never overwrites older observations. Native CI
packs the integer-only i386 payload and compares two independent links.
Host CTest executes the same C recorder and tests stable decoding,
overflow, contention, malformed rows and phase labeling.

A reviewed direct import wrapper builder preserves post-kernel integer
registers, flags and the stdcall stack, logs the original size and
returned pointer (or released pointer) through the cdecl recorder, and
returns the original result. It supports the six discovered allocation
and release ordinals. Exact source decoding and reviewed ABI are required.
The builder is not an installer: workspace placement, trusted payload
binding, conservative literal/alias closure, transactional hook activation
and live readback are still separate work. No guest execution is claimed.
Completion logging order can differ from actual allocator linearization
under concurrency. The fixed buffer is deliberately short and cannot
provide long gameplay coverage until a bounded streaming or aggregate
collector exists. Two stable snapshots are not proof of a fresh run,
complete scope or phase boundary. Phase labels are caller supplied.
Do not report physical savings or internal arena occupancy from this log.

## Native allocation recorder installation and capture

`lifetime-test original.xbe new-directory allocator.exe payload.xbtp sha256 --reviewed-abi`
exports a standalone reviewed allocation diagnostic. The payload is the
locally trusted xbt_lifetime_record XBTP record. It allocates the existing
32 KiB qualified Xploder workspace, then installs all discovered direct
allocation/free sites (maximum 24), refusing missing families, unsupported
thunks and incomplete discovery. It preserves exact import identity,
requires literal exclusion for hook/workspace ranges, verifies original
instruction coverage and rolls back exactly. Computed aliases and actual
guest ABI safety remain unproven. No runtime allocation parameters change.

`capture-lifetime original.xbe directory local-ip console-path payload.xbtp sha256 --reviewed-abi`
reconstructs the experiment from receipts and independently supplied
trusted payload identity, then checks disk hash and changed live code
at capture boundaries, decodes two stable 4 KiB snapshots and validates
recorded sites. CLI emits aggregate status only, without pointer values.
The library retains local records for future phase/lineage integration.
No automatic deployment, full lifetime/phase collection or physical
memory claim. The short recorder still overflows after 255 events and
requires a future aggregate/streaming design. No hardware boot claim.

## Reusable native allocation ledger

`ledger-test original.xbe new-directory allocator.exe payload.xbtp sha256 --reviewed-abi`
and `capture-ledger original.xbe directory local-ip console-path payload.xbtp sha256 --reviewed-abi`
select the distinct xbt_lifetime_ledger payload. The installer reuses the
existing 32 KiB workspace and all-site verification; the ledger's private
4 KiB state has 336 reusable live slots. Its wrapper passes the exact
import ordinal instead of the call address. Old recorder mode remains
available and cannot be decoded or installed as ledger mode. Cumulative
allocation, release, null-return and peak requested-byte counts are
maintained separately for pool and contiguous allocations. The ledger
does not retain historical events or per-site attribution. Contention,
capacity/byte/counter overflow, unknown releases and duplicate pointers
invalidate the run. Host decoding validates both full snapshots,
all slots, sequence and aggregate arithmetic, then strips pointers from
the returned report. Monotonic progress checking is available but cannot
prove run freshness or exclude reboot. Guest concurrency ordering and
coverage limitations remain; no physical free-page or internal arena
occupancy claim. No automatic phase tracking or capacity edit.

## Internal arena research

`XBETune-Suite-native arenas original.xbe` reports source-bound
root-pointer anchors (exact EAX return stored to a writable global,
and matching direct global PUSH before a free), family ambiguity,
other decoded references, and exact unsigned cursor-update patterns
(MOV EAX,[cursor]; ADD EAX,r32; CMP EAX,[limit]; JA failure;
MOV [cursor],EAX). The root and cursor are independent research leads:
no automatic association, closure of writers, wrap-safety or semantic
ownership is assumed. This conservative first pass excludes alternate
entries and unsupported patterns, and never edits the executable.

The host sample reducer requires an explicitly reviewed association,
matching nominal root capacity, source identity and stable pointer-valued
base/cursor/limit observations. It requires two locally identified
runs per core phase, with repeated samples in each, and rejects
out-of-range spans or changed base within a run. The returned peak is
only a lower bound on occupancy between samples. It is not a safe cut,
does not construct CapacityEvidence, and cannot authorize a resize.
Run identities and sample stability are caller reports. Native runtime
sampling and event-based persistent high-water instrumentation remain
outstanding. No physical memory or hardware qualification claim.

## Persistent arena high-water instrumentation

The integer-only freestanding xbt_arena_highwater payload uses 32 bytes
of private zeroed state. Each selected successful cursor-store hook
replays the original MOV and records the new cursor relative to the
reviewed root base, validating the exact limit/capacity span. Peak
survives later lower cursor values. Contention, invalid spans, changed
base or counter saturation invalidate the observation. No kernel calls,
allocations, or modifications of the original allocation decision.
The host decoder checks stable snapshots and emits aggregate peaks only.

The reviewed in-memory installer reserves the existing qualified
Xploder workspace components, binds an exact trusted XBTP, selects
up to 16 matching decoded cursor stores, and redirects each to an
integer-context-reviewed wrapper. It rejects conflicting limits and
literal aliases to hook/workspace ranges; validates candidate
instruction coverage, original store replay, return target and rollback.
It reports other decoded cursor references, does not establish complete
writer closure or safe concurrency/ownership, and never emits capacity
reduction evidence. This is not yet a persistent export or live capture
workflow. Actual guest execution and timing overhead remain untested.

## Persistent arena diagnostics and research qualification

Native library export_arena_highwater uses the existing 32 KiB workspace
and writes a new directory with default.xbe, arena.xbtj, workspace.xbtw,
arena.xbta and complete.sha256. The manifest binds original, storage and
candidate hashes, canonical relative XBE, hardware/configuration,
root/cursor/limit, capacity, payload, receipt and journal identities.
Verification restores storage, independently requalifies the workspace,
rebuilds instrumentation and compares exact bytes. No overwrite, retail
media upload, or power-loss durability guarantee.

capture_arena_highwater reconstructs from independent review, checks
running path and full backing image hash at boundaries and every changed
live executable range, then decodes stable 32-byte snapshots. XBDM only;
no real guest boot or freshness attestation. The library does not expose
a CLI or automatic GUI workflow for this reviewed experiment yet.

qualify_arena_runs requires no unclassified decoded cursor references,
two independently locally identified completed runs per required phase,
matching source, experiment, candidate, hardware and configuration,
monotonic valid peaks and increasing update counts. Core menu, gameplay
and transition phases are mandatory; movie is required when requested.
A positive result is only readiness for further review, never automatic
CapacityEvidence or permission to modify an arena. The caller still must
establish semantic writer closure, root/cursor ownership, capacity
consumer consistency and guest reliability. Local phase/freshness
claims are not authenticated. No physical memory gain claim.

## Linked arena capacity dependencies

`arena-dependencies original.xbe` discovers a deliberately narrow
root allocation initialisation: exact direct pool size PUSH and CALL,
base store, TEST EAX/EAX and forward JZ failure target, cursor initial
store, MOV ECX,capacity / ADD EAX,ECX / limit store, then a discovered
bounded cursor update. It inventories unexplained references to the
three globals and other decoded equal capacity immediates. Equal
constants are never automatically classified as related. This is not
semantic closure, wrap safety, or proof that the failure target works.

Reviewed generate_arena_capacity_experiment binds an existing bounded
MemorySession to this exact group and changes both scalar instructions
in one reversible native transaction. It refuses unclassified references,
extra matching immediates, ambiguous groups or missing review, then
re-discovers the candidate dependency group. No automatic promotion of
sampled peaks into CapacityEvidence, no matched diagnostic pair export
for grouped edits yet, no deployment or physical qualification.
The older single-PUSH pool experiment now refuses discovered stored
root pointers to avoid an isolated change leaving stale arena bounds.
High-water instrumentation recognises this exact zero-offset cursor
initialisation as classified; it still only records selected later
cursor updates. Computed aliases and unobserved writers remain unknown.

## Matched grouped arena capacity trials

The native pool-pair engine now shares its reconstruction, exact byte
differential, export, begin and live-capture paths with grouped arena
experiments (export_arena_pair / verify_arena_pair / begin_arena_pair /
capture_arena_pair). The existing single-writer package format remains
unchanged; grouped trials use pair manifest version 2 and raw-arena.xbtj.
Both capacity scalar instructions and only affected section digests may
differ between baseline and trial. All diagnostic bytes and addresses
must match. Both live capacity instructions are rechecked alongside the
diagnostic code, and raw source lineage is returned separately from the
normalised MemoryRun. The session must still be the exact pre-experiment
checkpoint. These APIs require independently reviewed CapacityEvidence
and ArenaDependencyReview; they do not turn observed high-water values
into automatic permission to shrink an arena. Real guest execution,
physical reclamation, automated deployment and GUI integration remain
outstanding.

## Native graphics memory research

`graphics original.xbe xbsym.exe` uses the pinned source-bound Xbox
symbol helper, exact conventional D3D8 CreateImageSurface,
SetRenderTarget, CopyRects and Resource_Release direct calls, and
bounded contiguous PUSH argument sequences. It reports candidate
surface dimensions, format, output slot and conditional color/depth,
copy and release references. Conflicting names and LTCG/unsupported
variants are not treated as conventional ABI. Slot association does
not imply successful creation, temporal provenance, resource lifetime,
ownership, complete reference closure or an existing scaling path.
The tool never assumes CopyRects upscales or that a release frees RAM.

The native linear model ports Xbox format/sample encodings from
xbetune/display_compatibility.py (Cxbx-Reloaded XbD3D8Types.h; preserve
upstream credits). It supports pitch, sample dimensions, row/height/
allocation alignment, conditional backbuffer/depth accounting,
and half-open allocation intervals with identity deduplication and
explicit unknown-byte allocations. Frontbuffer, tiling/compression,
allocator overhead and texture/driver memory are not inferred.
Known bytes are scenario arithmetic, not measured free pages.
No patch, automatic resolution change or hardware fit claim.

## Native device presentation requests

`device-requests original.xbe xbsym.exe` discovers conventional named
CreateDevice and Reset calls, including explicitly named stack argument
variants from the existing d3d_sigs.json. It follows exact local PUSH
arguments and optional LEA of an absolute, EBP or ESP address, then
contiguous C7 immediate stores into the Xbox 52-byte presentation
prefix. ESP-relative offsets are normalized for already-pushed
arguments. Alternate entry points, duplicate writers, unknown
arguments and conflicting/LTCG symbols block recovery. Missing fields
remain unknown; neither disk defaults nor arbitrary earlier writes
are assumed. Named ABI and local field attribution remain static leads,
not complete callee semantics or effective GPU state.

The report calculates conditional backbuffer/depth bytes using the
native graphics model, and enumerates individual arithmetic scenarios
for reduced buffer count, disabled multisampling, 16-bit color/depth
and a 720p request. Alpha/stencil loss, copy/resolve dependencies,
dithering and absent HD compositing paths are explicit research
blockers. No automatic patch or device creation/physical RAM claim.
No inference of existing HD raster, frontbuffer or tiled layout.

## Native device call recorder

The freestanding xbt_device_record payload retains the most recent
52-byte input presentation prefix and raw EAX return bits in a private
80-byte slot per reviewed conventional CreateDevice/Reset call site.
An entry marker is written before the original call and a completion
marker afterward. No lock is held across the original call. Same-site
overlap, counter saturation, malformed state or contention invalidates
the record. Stable double reads distinguish pending, returned and
unobserved calls; pending does not prove a freeze. Return bits are not
automatically classified as HRESULT or proof of successful creation.
The payload has no heap, I/O or kernel calls. The prefix pointer must
be independently reviewed for readability; this is not fault-safe
pointer probing.

The in-memory installer independently reconstructs source-bound
device call discovery, requalifies the existing workspace, relocates
the exact trusted payload and installs up to 16 wrappers. The wrapper
preserves integer context around recorder calls, copies the reviewed
stdcall frame, calls the original function, preserves returned EAX
and flags and consumes the original arguments. Review is required for
calling convention, readable prefix and integer-only payload context.
Original topology, installed bytes and rollback are checked. No
persistent export/live capture workflow or guest execution claim.
No effective raster or physical memory measurement, automatic
fallback, title patch or graphics setting modification.

## Persistent native device diagnostics

`device-test original.xbe directory allocator.exe symbols.exe payload.xbtp sha256 --reviewed-device-abi-prefix-context`
and `capture-device original.xbe directory symbols.exe local-ip console-path payload.xbtp sha256 --reviewed-device-abi-prefix-context`
provide reviewed local CLI entry points. The export binds source,
candidate, workspace, exact symbol scan (including helper identity and
ordered rows), payload and rollback journal. Reconstruction succeeds
before the completion checksum is published. Live read-only XBDM
capture verifies path, backing image and changed executable bytes
at boundaries, then decodes two complete sweeps of all selected
80-byte records. Individual stable slots are not an atomic global
snapshot. Unobserved, invalid, pending and raw-return are distinct.
Optional library-level reviewed HRESULT classification recognizes
reported memory failures and invalid arguments/calls; CLI retains raw
return bits by default. Error codes do not prove the root cause,
physical RAM pressure, creation success or effective raster. No
automatic fallback, real guest execution, authenticated run identity
or retail Companion integration yet.

Batch 27 regression: a synthetic E8 rel32 byte window accidentally
encoded an address in the reserved workspace. The fixture target is
relocated; the original collision remains a negative test. The
conservative production alias guard is unchanged in scope and now
reports file offset and offending word.

## Retail-first Companion wire integration

Native Suite now imports Companion XBH1 launcher snapshots and raw XBC1
captures without Python or proprietary debug software:

    XBETune-Suite-native companion-snapshot xbtlog0.xbh
    XBETune-Suite-native companion-capture session.xbc

Wire contracts verified against the Companion main tree
cfae619dfaaf25d9909c310805589bbc1baafc52, especially
docs/telemetry-v1.md, docs/transport-framing-v1.md,
docs/authenticated-frames.md and docs/offline-launcher-snapshots.md.
The importer verifies bounded lengths, full snapshot checksum, record
validity, serial wrap, session consistency and single-title scope.
Raw imports are not authenticated. Launcher snapshots cannot contain
nonzero title IDs. Unavailable measurements render as null; memory
categories are not summed. Authenticated telemetry packet verification
and exact ACK encoding are also available as C++ library APIs; the
caller must supply the existing fresh session key and expected session
and title. Tests include Companion's published ACK MAC vector and an
independently generated telemetry MAC vector. No keys are logged or
generated by these APIs. HMAC is not encryption, replay protection
across sessions, proof of fresh execution, or exact XBE identity.
Imported reports cannot authorize patches or enter MemorySession
qualification. No sockets, game-side attachment, new protocol,
proprietary XBDM dependency or automatic heartbeat added. Next integrate
the established Companion authenticated receiver and per-XBE/configuration
binding before migrating existing probe captures.

## Native retail Companion receiver and local experiment archive

The Suite now has an independent native loopback-only XBC1 authenticated
receiver. It uses the existing Companion v1 framing/HMAC, accepts one
client, at most 4096 telemetry packets or 20 minutes, with 3-second
whole-frame/ACK deadlines and bounded accept. Valid packets are retained
before ACK; bad MAC, wrong title/session, duplicate/backwards sequence,
decreased overwrite count, truncation or failed ACK stops the session.
Authenticated prefixes survive ordinary connection errors in the returned
report. There is no remote command, arbitrary memory access, proprietary
debug dependency, automatic reconnect, external LAN binding or pairing.

Advanced local CLI (fresh report directory, private 32-byte Companion
session key file generated by existing Companion provisioning):
    
    XBETune-Suite-native companion-receive original.xbe candidate.xbe xbetune.ini hardware-profile.json nested/default.xbe SESSION_HEX RUN_ID_HEX key.bin new-report-directory 18742
    XBETune-Suite-native companion-verify-session original.xbe candidate.xbe xbetune.ini hardware-profile.json nested/default.xbe SESSION_HEX RUN_ID_HEX key.bin report-directory

SESSION_HEX is the independently provisioned nonzero session ID; RUN_ID_HEX
is the independent 64-hex run ID. Never reuse credentials. The local
contract records exact original/candidate hashes, INI and hardware profile
hashes, canonical relative XBE and certificate title. Capture.xbtr contains
the deterministic contract, terminal status, host ACK count, raw
authenticated packets and a SHA-256 damage checksum, not the key. Reports
are independently rechecked with the same local artifacts and key.
The archive binds the intended host experiment, not the runtime identity:
XBC1 v1 does not transmit executable/configuration hashes. No verified
freshness, phase completion, configuration consumption, physical memory
reclamation or permission to patch. The ACK count is local send
completion, not proof of guest receipt. Archive is local trusted-directory
storage, not authenticated host metadata or crash-proof durable logging.
No socket or hardware test claim; native fake-channel tests exercise
fragmented frames, replay, bad authentication, wrap, ACK failure and
archive scope mismatch. Loopback is for local emulator/research integration;
physical LAN use needs reviewed pairing and restricted listener policy.

## Unified offline probe report foundation

The XBR1 bounded offline container is separate from XBC1 v1 transport,
which remains unchanged. It carries two caller-supplied stable copies
of each selected recorder: metrics (200 bytes), allocation ledger
(4096), up to four arenas (32 each), and up to sixteen device calls
(80 each). At maximum coverage the report is 11852 bytes. Header:
magic, LE32 version=1, total size, row count, nonzero sequence, reserved
zero, 32-byte experiment ID and 32-byte run ID. Each canonical row
contains LE32 kind, site, extent, capacity (arena only), then both
copies. CRC32/ISO-HDLC trailer detects accidental damage, not forgery.
Experiment ID is a preassigned plan identity, not the executable's
self-hash. Host contract labels intended local source/candidate/INI/
hardware/path scope; XBR1 does not verify those artifacts ran or were
consumed. Never use this report to authorize capacity reduction.

The freestanding C packer only copies already acquired caller-owned
immutable snapshots; it cannot safely acquire live states itself.
No locking, heap, kernel/file/network calls or remote read commands.
Compile as i386 and reject undefined symbols, but do not publish a
new injectable payload until reviewed runtime integration exists.
The native C++ reader requires an independently supplied exact ordered
probe contract, verifies extent/CRC/IDs and reuses the same existing
double-snapshot decoders. Individual unstable rows remain invalid
without erasing unrelated observations. No global atomic snapshot.
JSON omits raw pointers and raw snapshots; the binary report itself
contains private runtime pointers and must remain local, not shared
or uploaded. No XBDM, XDK, new socket service, actual game-side logging,
live capture or automatic GUI integration introduced in this batch.

## Request-driven recorder publication

Reader lock acquisition on the original recorder would cause false
sticky contention faults if a game allocation arrived concurrently.
Instead, three new experimental writer variants
(xbt_lifetime_ledger_publish, xbt_arena_highwater_publish,
xbt_device_record_publish) publish while already owning their original
recorder lock into a separate caller-owned mailbox. The single reader
requests a nonzero generation, and copies only an immutable matching
publication under the mailbox gate. There is one pending request,
one try-acquire per operation, no spinning, no allocation or I/O.
The producer's no-request path is two atomic generation reads;
a busy mailbox defers publication without setting recorder faults.
The captured lock word is normalized to zero and the sticky fault word
is sampled atomically. This is a writer-owned snapshot at a point in
time, not proof of later fault-free execution or independent double
sampling. A fault that occurs later may not be present in the report.
Reader latency depends on subsequent recorder activity; no activity
means no publication, not a freeze. No generation wrap or reset
while live. All pointers, nonoverlap, extent, lifetime and ABI require
review. Metrics has a different writer/lock protocol and is excluded.

Mailbox storage (including 20-byte header): ledger 4116 bytes,
arena 52 bytes each, device 100 bytes each. Maximum of one ledger,
four arenas and sixteen device slots costs 5924 bytes, in addition to
the original state and report buffers. Do not combine blindly into
the 32 KiB workspace. Original recorder entry points remain available;
new variants are compiled and tested as source, not installed by
existing wrappers or registered in payload packaging yet. Host
regressions cover no-request path, busy mailbox, immutable generation,
fault reporting, saturation, correct device entry/return and a
single-producer/single-reader threaded stress test. No Xbox timing,
guest execution, atomic cross-recorder capture, XBR1 acquisition
integration or file delivery claim.

## Mailbox-enabled recorder injection (experimental)

Explicit library request flag mailbox selects the corresponding trusted
publish payload for arena, device and lifetime ledger experiments. It
reserves separate qualified zero-initialized writable components
(52 bytes per arena, 4116 per ledger, 1600 for sixteen device slots).
The same bounded 32 KiB workspace planner and original source checks
apply; no implicit enlargement or combined allocation. Wrappers pass
mailbox pointer and extent as final C arguments, adjust original-stack
offsets for the additional pushes, preserve integer context and clean up
the enlarged cdecl recorder argument frame. Original stdcall argument
cleanup remains unchanged. Export manifests distinguish mailbox mode
(arena/device v2, lifetime v3); reconstruction verifies candidate,
journal and mailbox placement. Original legacy package schemas remain
unchanged. Mailbox-enabled packages refuse legacy live XBDM capture.

The payload build now registers all three publish variants plus the
request/read helper entry points (24 records total). Each is linked
at three bases and checked with the existing relocation tool. This
does not yet install a reader, request snapshots at runtime, combine
separate recorder packages, support metrics publication, write files,
or qualify real guest execution. Regression tests construct synthetic
exports with fake RET payloads, confirm zeroed mailbox storage and
exact reconstruction and refuse wrong payload modes. Full guest ABI
execution remains a required qualification before retail use.

## Runtime mailbox report controller (XBR2)

A single-owner freestanding controller coordinates up to 21 mailbox
recorders (one ledger, four arenas, sixteen devices). Default-disabled
caller gate, explicit begin, one request/read operation per tick,
bounded 1..4096 polling calls per cycle, optional early finish. The
caller must schedule at a reviewed low-frequency safe boundary; ticks
are not time and no INI parsing or automatic hook exists yet. A stalled
or inactive producer yields an explicitly unavailable row, never zero
RAM or a reused snapshot. Abandoned generation numbers remain tracked
until drained and discarded before a new request is issued. No resets
or reuse during a run. Caller must maintain exclusively owned output
and controller state, prequalified disjoint mailbox extents and immutable
descriptors. No direct reads of game memory, no waits or I/O.

XBR2 retains the 88-byte XBR1 header (magic XBR2, version 2) and CRC32
trailer. Each row has six LE32 words (kind/site/state bytes/capacity/
published flag/generation), then one state-sized body. Unpublished flag
requires zero generation and zero body. A publication requires nonzero
generation. Max report = 6100 bytes (1525 words). The existing importer
accepts both formats and explicitly distinguishes writer publication
from double-sampling and unavailable values. It uses the existing
state validators for internal consistency, not evidence of a second
independent observation. No runtime identity, freshness, phase or
automatic patch authority. Raw reports contain pointers, keep local.
The new controller is built and linked as freestanding i386 with no
undefined symbols; it is not yet an injectable payload, no combined
workspace, metrics adapter, runtime scheduling, file delivery or
physical console testing. Regression exercises partial completion,
late publication, fresh next generation, early finish and corruption.

## Combined mailbox recorder packages

The native combined installer accepts a reviewed mailbox ledger, one
arena and up to sixteen device sites in the same source-bound request.
All selected components must fit one canonical 32 KiB workspace, with
no automatic enlargement or silent partial installation. Existing
installers run independently against the same qualified empty image.
Their internally generated executable journal rows are combined into
one atomic transaction, with overlapping spans rejected and fresh
section digests. The final analysis must match the union of individual
instruction and reference changes; original entry, thunk, imports and
rollback are rechecked. This is not a generic external journal merger.

A persistent combined package contains default.xbe, combined.xbtj,
workspace.xbtw, combined.xbtg and complete.sha256. Reconstruct before
publishing the seal. The manifest binds intended scope, exact payload
hashes, ordered symbol scan identity, candidate, journal, receipt and
canonical probe locations (kind/site/capacity/state/mailbox/extent).
The experiment hash identifies this host package, not a runtime
attestation. Controller hook, report scheduling, INI reading, file
delivery, multiple arena installations and metrics are not included.
Host regression combines all three recorder families with synthetic
RET payloads, verifies one expansion, redirects, rollback, wrong mode,
wrong scope and incomplete packages. Guest ABI and runtime overhead
remain unverified. No XBDM required for these package APIs.

## Combined alignment correction and offline report history

Combined plans insert explicit zero code padding components before each
payload to meet the relocation ABI's 256-byte alignment. The legacy
16-byte component planner and existing workspace receipt format remain
unchanged; padding is part of the canonical component list and counts
against the 32 KiB budget. Device discovery distinguishes exact mapped
FF 15 kernel imports from other unresolved transfers; unknown dispatch,
decode errors and unsupported symbols remain blockers.

Combined report contracts reconstruct the package against an independent
review and exact local original XBE, INI and hardware profile. The
candidate is re-read and checked, probe specs derive from the verified
package, and the run ID must be independently supplied. The expected
experiment ID is the host package manifest hash, to be provided to a
future runtime controller without embedding a circular self-hash.
Ordered XBR2 histories accept up to 128 local reports with strictly
increasing report sequences and per-site publication generations.
Unavailable rows do not erase prior generation tracking. Report gaps
remain possible. This is offline import only, not proof of execution,
configuration consumption or completed phases. No automatic patch
authority, controller injection, file writer or guest execution yet.

## One-shot runtime driver and combined hook (experimental)

An optional independently reviewed ProbeDriverRequest selects an exact
original direct CALL and its target, trusted xbt_probe_drive payload,
nonzero preassigned experiment/run IDs, stride (1..120 call entries)
and collection limit (1..4096 polls). Default disabled. Explicit local
experimental opt-in embeds an enable flag in the immutable descriptor;
it is NOT runtime INI consumption. The native i386 driver tries a
private gate once, initializes one controller, polls at the requested
stride, and retains one immutable XBR2 report until title exit.
No I/O, dynamic allocation or automatic restart; no guarantee of
wall-clock rate or a final report if the title stops calling the hook.
The wrapper saves integer registers/flags, clears DF and tail-jumps
to the original call target preserving its argument/return frame.
Context and safe hook review are mandatory.

Additional shared workspace: aligned driver payload, 512-byte RX
descriptor, 128-byte wrapper, 1024-byte RW controller state and
6100-byte report output. Code and data must still fit the 32 KiB
combined plan; failure is explicit. The immutable descriptor carries
only prequalified mailbox locations and experiment/run IDs; no
arbitrary game memory reads. The combined installer checks the driver
transaction against the same empty workspace, rejects overlapping
hooks and verifies instruction/reference union and rollback.
Combined manifest v2 binds the driver request and resulting addresses.
The wire uses the independently preassigned experiment ID rather than
the final manifest hash, avoiding circular hashing; local reconstruction
still verifies the candidate and exact configuration artifacts.
No existing package format change when driver absent.

The freestanding i386 build links the driver and transitive recorder
helpers, verifies no undefined imports, and packages/relocates the
25th payload against two independent links. Host tests exercise
disabled/busy gate, stride, publication, one-shot immutability,
inactive producer, invalid settings; synthetic combined package tests
cover descriptors, reconstruction, overlapping hooks and default off.
No hardware execution, timing proof, real INI loader, delivery,
heartbeat, or release claim. Output remains private runtime memory.

## Create-new retail offline report delivery (experimental)

ProbeDriverRequest.file_delivery selects the trusted
xbt_probe_drive_file payload and requires separate passive_io_reviewed
approval for the original hook's passive level, synchronous I/O safety,
FXSAVE/FXRSTOR context and stack budget. Do not auto-select a present
loop or assume IRQL alone proves I/O safety. The original XBE must have
unique preloaded existing imports 190 NtCreateFile, 236 NtWriteFile,
198 NtFlushBuffersFile, 187 NtClose and 103 KeGetCurrentIrql (same public
XboxDev/OpenXDK ordinal mapping as the existing offline tracer). No
new imports, hardcoded kernel function VAs, SDK or proprietary monitor.
The wrapper passes loader-resolved values and preserves FX plus integer
context. Existing no-delivery driver mode and manifest v2 unchanged;
file delivery uses manifest v3 and 16 extra writable state bytes.

The one-shot driver publishes an immutable XBR2 report. At a reviewed
passive call the writer checks the header, extent, CRC and experiment/run
IDs, creates a dedicated native Partition1 (E:) root file using
FILE_CREATE (fail if exists), writes exactly the complete report at
offset zero, flushes and closes. Filename XBT-<first 16 run ID bytes in
uppercase hex>.XBR (40 characters). No arbitrary path, overwrite,
append, automatic retry or delete. A short write or I/O failure can
leave an incomplete file; importer rejects invalid length/CRC. Successful
flush/close is not a power-loss guarantee. A name collision requires a
new run ID, never deletion of an existing file by the payload. No
synchronous I/O duration bound; only one attempt, maximum 6100 bytes.
The diagnostic file contains private pointers and must stay local.
Host-side import uses the existing verified combined report contract.

Enabled remains an explicit build-time experimental flag, not INI
consumption. Default off; no file operation if disabled. Payload
build links all transitive helpers and records source hash, verifies
three bases, now 26 entries. Mock kernel tests exercise nonpassive
deferral, create-new semantics, exact report import, short write,
flush/close failure and no retry; synthetic XBE tests cover missing
imports, reviewed mode and reconstructed workspace. Physical Xbox and
xemu execution, actual I/O latency, INI loading and automatic report
retrieval remain outstanding. No release.

## Per-XBE INI-controlled offline collection (experimental)

ProbeDriverRequest.ini_controlled selects xbt_probe_drive_ini and
requires file_delivery, passive_io_reviewed, context_reviewed and
enabled=false. The immutable internal config permission word is one
in this mode, but the adapter never calls the driver unless a separate
runtime INI gate publishes explicit opt-in. Uses existing XBTC loaded
image path resolver and strict ASCII xbt_ini_u32 parser, with section
runtime:<percent-encoded canonical relative XBE>:<original SHA256>:probe-logging
and key diagnostic_logging=0 or 1. Same game-root xbetune.ini or
explicit xbetune-N.ini naming as existing runtime config.
No global fallback; nested XBE resolves the common root. Requires
unique existing loader-resolved XeImageFileName (326), NtOpenFile
(202), NtReadFile (219) in addition to file-delivery imports.
No new imports or fixed kernel function addresses.

Default is off on missing, invalid, ambiguous, oversized, incomplete
or failed reads. One attempt at reviewed passive site; no retry,
configuration reread or automatic hook discovery. Reuses 6100-byte
report buffer before collection: 2049-byte path, 4051-byte scratch
(maximum 4050-byte file with explicit EOF and at most 64 reads).
Larger INIs are safely refused; a streaming parser is future work.
Additional gate state is 16 bytes beyond file delivery, storing
gate outcome, observed byte count and CRC32. CRC is not a runtime
cryptographic identity and not yet exported in XBR2. Host contract
requires caller's intended INI bytes; editing INI does not independently
verify runtime consumption or authorize automatic refinement.
The immutable descriptor is included in combined manifest v4; legacy
modes unchanged. Wrapper saves FX context and passes resolved imports
and descriptor, with explicit stack cleanup. Shared 32 KiB budget
remains enforced. 27th payload packages all transitive sources.
Host mock tests check nested path, explicit off/on, malformed duplicate
and oversized config, read/open/close failures, IRQL and single read.
Synthetic installer tests check descriptor and missing imports.
Actual guest execution, read/write latency, per-title automatic
selection, full GUI integration and report retrieval remain unverified.

## Streaming diagnostic INI gate and exact local report intake

The previous 4050-byte probe INI limit is superseded. The loader uses
the existing report output as a 2049-byte path buffer until the
synchronous open returns, then as a 4096-byte line buffer and 512-byte
read chunk. Maximum complete INI is 256 KiB, with explicit EOF and
at most 4096 read calls. Excessive fragmentation, read/close failure,
invalid syntax, duplicate keys/sections, invalid CR placement and
oversized input remain fail-closed. No extra workspace or allocation.
Buffered and streaming single-value readers now share the exact line
parser in runtime/ini_reader.c. CRC32 covers the complete file only
when EOF and close succeed; it is not an attestation and is still not
included in the wire report. Synchronous I/O can still stall and
requires reviewed safe call context.

retrieve_combined_report reconstructs the verified combined file-mode
package and local artifacts, derives the exact run-specific filename
from the baked run ID, and reads a single XBR2 sequence-1 report from a
caller-provided accessible E partition root or copied report folder.
No globbing, stale fallback, deletion, copy, FTP or arbitrary remote
filesystem access. Caller can pass the resulting ProbeReport to the
existing pointer-free JSON formatter. Missing/invalid reports fail;
no absence or identity inference. Binary data stays local.
The current one-shot run IDs cannot be reused for a second report;
a fresh package/run is needed. Real hardware execution, automated
network retrieval and runtime configuration attestation remain open.

## Reusable run identities (experimental)

New optional reusable_run driver mode requires ini_controlled and a zero
baked run ID. Separate xbt_probe_drive_run payload, combined manifest
v5, same hook argument ABI. A 532-byte private i386 delivery state
(previously 32 bytes) includes a 500-byte effective driver config.
The template remains immutable. Strict streaming INI requires
diagnostic_run_id= followed by exactly 64 hex digits when logging is on;
first 16 bytes must not all be zero. Missing, invalid or duplicate run
ID refuses the run; explicit off needs no run ID. No randomness is
generated on Xbox and no existing file is overwritten. Use a fresh
independently generated run ID per launch; reuse is not supported.

prepare_combined_run verifies the unchanged package and base INI/hardware,
preserves base bytes, appends a new exact logging section with the
requested run ID, and returns a deployment INI, expected report filename
and run-specific intended config hash. It refuses an existing logging
section: always start from the retained base template, never edit another
run's generated INI in place. The base package manifest and candidate
hash stay fixed. retrieve_prepared_run derives the same contract and
reads only that run's report. Local file presence and IDs do not attest
execution or actual configuration consumption. No automatic patch
authority, FTP, random ID generation, deployment, or GUI wiring yet.
Existing baked-run and offline formats remain compatible. Tests cover
two run IDs with the same candidate, strict runtime parsing, immutable
template, wire ID, missing report and wrong base. New payload number 28.

## Persistent reusable session preparation and collection

The native probe_session API obtains a 32-byte run ID from BCryptGenRandom
(Windows) or OpenSSL RAND_bytes (Linux). No fallback PRNG. It reserves a
fresh local session directory named after the report filename's 128-bit
prefix, preventing silent local namespace collisions. The generated INI,
canonical run.xbts manifest and prepared.sha256 seal bind the unchanged
package manifest and candidate, exact base and generated INI hashes,
hardware, original, experiment, run ID and recorder inventory. Reopening
requires independent original review and base inputs, reconstructing
the package and INI. No inferred deployment or launch success.

Collection reads only the derived one-shot file from an already
accessible E root, checks XBR2 format, extent, checksum and contract,
then stores private.xbr, pointer-free report.json, capture.xbtc and
complete.sha256 in a fresh collected subdirectory. Exact repeat
collection is idempotent, conflicting report bytes are refused.
Reverification works without the original remote/copied report file.
Partial/unsealed directories are not reused or silently repaired.
The caller owns the trusted local directory (no concurrent external
writers or hostile symlink ancestors); the checksum seals detect
accidental damage, not forgery, and are not crash-durable transactions.
Raw binary reports and session INIs stay private; no external upload.
No automatic deployment, FTP, runtime attestation, phase qualification,
hardware execution, GUI integration or patch authority. Native regression
uses two generated IDs, unchanged candidate, sealed preparation,
missing report, offline reconstruction, repeated import, conflicting
data and incomplete seals. No new guest payload or runtime RAM cost.

## Read-only native FTP diagnostic retrieval

Explicit trusted-LAN plaintext FTP opt-in, numeric private/loopback IPv4,
user-supplied credentials, one absolute deadline (default 15 s, max 60 s)
and cancellation throughout connection/read/write. No DNS, discovery,
default credentials, active mode or server-provided remote destinations.
The TCP channel is shared with the independently authored legacy monitor
transport but FTP does not use XBDM. The command sequence is limited to
USER/PASS, TYPE I, CWD /E, PASV and RETR of the exact session-derived name.
Passive reply port must be 1024..65535; ignore its advertised IP and
connect only to the original endpoint. Bounded control lines, multiline
replies, response volume and 6100-byte data cap; require data EOF and
successful final FTP reply. No upload, delete, rename or retries.
The server must expose /E and support standard passive FTP. Plain FTP
does not encrypt credentials or authenticate the server; use only a
trusted local network, never public internet. No credential persistence
or logging in this module; caller owns credential storage.

collect_probe_session_ftp reconstructs the sealed local session before
network access, then shares the existing exact report decoder and
archive path with local intake. Idempotency and conflicting evidence
refusal preserved. A successful FTP transfer is not execution or
configuration attestation. Mock regression covers fragmented control
and data, passive IP pinning, size, truncation, missing file, final
failure, cancellation, injection and endpoint checks, plus full session
archive via fake FTP. Real server compatibility, actual socket tests,
FTP deployment, CLI/GUI wiring and hardware qualification outstanding.
No added Xbox code or memory.

## Verified FTP deployment staging (not activation)

Native passive FTP now supports a separate explicit staging API.
It accepts a private-LAN endpoint, exact E/F/G game directory,
canonical relative XBE, and prepared session INI. The current remote
XBE must match the independently supplied original or exact candidate.
The session wrapper reconstructs the sealed local package, persists
the remote bytes and intent manifest before any remote write, and
uses the single XBETune Library directory with a fresh run-named child.
Standard FTP MKD must refuse an existing child; the server and game
directory must be trusted and exclusively used during staging.

Uploads only candidate.xbe and the prepared INI to the new child,
reads both back byte-for-byte, and rereads the live XBE unchanged.
No live XBE/INI replacement, deletion, rename, execution or remote
rollback. A failed transfer may leave a partial isolated stage; no
automatic deletion or reuse. Local staging/previous.xbe, intent.xbtd,
stage.json and staged.sha256 preserve the exact attempted artifacts
and evidence of successful staging. Seals are local damage checks,
not power-loss durability or runtime identity. No credentials saved.
An interrupted staging attempt is retained for inspection.
The entire FTP transaction uses the same absolute deadline (up to
60 seconds), including download/upload, and bounded files (32 MiB
XBE, 256 KiB INI), cancellation and pinned passive endpoint.
The protocol tests exercise original/candidate identity, backup
failure, directory collision, readback mismatch and changed live XBE.
Actual Xbox FTP server behavior, activation with verified backup and
rollback, INI-only deployment and GUI integration remain outstanding.
No added guest memory or proprietary software.

## Reviewed FTP activation and explicit recovery (experimental)

A separate activation API reconstructs the sealed staging intent and
requires explicit confirmation of stopped game, exclusive server use,
no-overwrite cross-directory rename and reliable missing-file 550
semantics on the selected server. These are review inputs, not automatic
server qualification. Prior INI must be independently supplied exact
bytes or explicit absence; unknown INI or XBE bytes refuse activation.
Both staged artifacts and both live inputs are read before mutation.
Local activation intent and prior INI backup are saved and read back
before any remote rename, alongside the existing local XBE backup.
A fresh activation child retains old live files. RNFR/RNTO moves staged
INI first, then candidate XBE if needed. Identical XBE is not renamed,
enabling INI-only activation (staging still uploads the candidate).
Readback verifies both live files and applicable remote backups.
No DELE, overwrite upload, automatic launch or unsafe server fallback.

FTP cannot atomically replace two files. A disconnected/failed rename
leaves an uncertain state; do not launch until verified. Explicit
restore reconstructs the exact independent intent, inspects both live
and backup slots before mutation, refuses unexpected bytes and moves
known new files into unused quarantine paths before restoring exact old
files. Already restored state is idempotent. Missing original INI
restores absence only under the reviewed missing-file/no-overwrite
server semantics. Failed recovery remains inspectable; no automatic
retry, deletion or inference of success. Local activated/restored seals
are observed completion receipts, not crash-durable or remote locks.
One absolute FTP deadline per activation/recovery. No change to guest
payloads. Mock tests cover full activation, absent INI, unchanged XBE,
lost reply, explicit recovery, idempotence, unknown bytes and review
gate. Real dashboard FTP compatibility and rename semantics, session
wrapper end-to-end network execution, automatic rollback scheduling,
GUI wiring and physical hardware qualification remain outstanding.

## Unified sampled memory and presentation-call metrics (experimental)

Optional reviewed DiagnosticRequest mailbox mode uses the existing
four-argument FXSAVE/FXRSTOR wrapper with a dedicated 420-byte state
(200-byte legacy metrics layout and adjacent 220-byte mailbox).
New xbt_metrics_tick_publish payload calls only original resolved
clock (125), memory query (181) and IRQL (103) imports. No new imports,
hardcoded kernel VAs, drawing, allocation or filesystem activity.
Wrapper owns the metrics gate at word 1; writer publishes through a
separate mailbox adapter that atomically samples entry counter word 0
and normalizes word 1. Reader never takes the metrics writer lock.
Initial sample is not published until a subsequent valid clock window;
sample physical pages only at passive level and invalidate current
memory reading on failed/nonpassive query. Minimum is sampled minimum,
not true high-frequency low-water mark. Hook rate counts successful
writer call entries over a bounded clock window, not actual scanout
FPS, and contention can undercount it. Review clock/ABI, hook frequency,
stack and FX context independently. No claimed hardware timing.

XBR2 now supports kind 1 with 55 mailbox words (200-byte body), canonical
first row. The 6100-byte report ceiling and existing 21-row controller
ABI remain unchanged; over-budget combinations are explicitly refused.
Combined installer accepts an optional source-bound reviewed metrics
request using fixed metrics-wrapper/state/payload names. Independent
transaction and union checks apply; manifest adds a metrics extension
only if selected. Additional fixed runtime storage 420 bytes plus
wrapper/payload/alignment, within existing 32 KiB plan. Existing
non-mailbox diagnostic mode and other package formats unchanged.
Native tests exercise initial deferral, 60-call synthetic clock,
physical pages, generation, nonpassive memory invalidation and
combined installation/reconstruction with synthetic RET payloads.
No automatic hook selection, real guest execution, heartbeat,
phase-complete history or patch authority. Logging off still leaves
the explicitly installed metrics wrapper sampling; the INI gates
report collection, not every recorder's instrumentation overhead.

## Detailed telemetry and capacity comparison (experimental)

MetricsSnapshot now retains the six kernel-reported memory categories
and 24 optional integer-millisecond call intervals. Categories may
overlap and are not additive; invalid current memory suppresses all
category values. Sentinel intervals become null. The separate
probe_report_details_json view exposes them without changing the
canonical report.json bytes used by existing archive seals or the
legacy memory checkpoint format. No additional guest state or wire
format changes.

compare_capacity_probe_sessions independently regenerates the next
reviewed pool or linked arena capacity experiment from the original
and pre-experiment MemorySession. It checks the raw trial source,
exact base config and hardware, both reconstructed combined packages,
equal recorder locations and driver placement, measurement payloads,
hook targets, polling policy and recorder inventories. Baseline
candidate must match the session baseline. Each archived one-shot
report is reopened against its own prepared configuration and run ID;
the base configuration is common but generated session INIs differ.
Requires two distinct runs per variant per requested phase and valid
sampled memory and call-rate measurements. Conservative gain is the
worst trial sampled minimum minus best baseline sampled minimum,
minimum over phases; call-rate delta computed separately. Observed
usable ledger allocation failures or failing device HRESULT and
explicit local compatibility are reported separately; missing other
recorders do not prove no failure. No promotion into legacy XBDM
CaptureProof or MemorySession outcome. One-shot reports can finish
early, and phase assignments/completion are local declarations only.
No physical RAM reclamation, true FPS, identity, phase or patch
authorization claim. No automatic trial packaging/deployment bridge
yet. Synthetic comparison tests cover duplicate/invalid runs, missing
phase, memory and rate differences and failure flags. Detailed
telemetry tests use actual guest producer with mock kernel. Full paired
archive integration and real hardware remain untested.

## Matched reusable capacity experiments and delayed collection

The new export_capacity_probe_pair API takes a verified combined
metrics/reusable baseline and the pre-experiment MemorySession plus
independent pool or arena review. Regenerates the next bounded raw
capacity edit, restores the baseline's empty workspace, replays only
the reviewed original code journal spans and independently derives
affected section digests. Qualifies that same workspace against the
modified raw source; no second allocator invocation. Rebinds recorder
source identities and the reviewed arena capacity where applicable,
derives a distinct trial experiment ID, reconstructs the combined
installer, and requires exact component/recorder/driver placement.
Refuses capacity edits overlapping existing instrumentation.
The fresh trial directory is a normal combined package with additional
raw-capacity.xbtj, capacity-pair.xbtp and pair-complete.sha256. Pair
verification independently reconstructs every artifact. Capacity
comparison now requires this exact sealed matched pair, and verifies
all supplied collected sessions against the corresponding package.
No automatic promotion to MemorySession outcomes or deployment.

Optional ProbeDriverRequest.delay_calls (0..60000) packs the initial
delay in the high half of the existing ticks word, retaining the
500-byte descriptor and 532-byte reusable delivery storage ABI.
Runtime uses the reserved state word as a bounded count before
initializing the controller. Low half remains the 1..4096 poll limit.
Zero delay preserves legacy config and manifest bytes. Nonzero delay
has an explicit manifest extension and must match across variants.
Use freshly compiled trusted payloads supporting this feature;
older payloads safely refuse encoded ticks. Counts are successful
driver gate entries, not wall-clock seconds, frames, or evidence that
a menu/gameplay/FMV phase occurred. No reset of recorder history
or prior memory minimum; one-shot sampling may still finish early.
Delayed requests can miss one-time device observations. Hardware
latency and hook frequency remain unqualified. No new guest storage.
Regression adds delay/refusal tests and synthetic matched pool
package/archive comparison with distinct sessions across three
phases. Linked arena pair generation uses the existing reviewed
two-writer generator; full new arena pair integration not yet tested.
No real title or firmware committed. No release.

## Replayable offline capacity refinement campaign (experimental)

replay_offline_capacity starts from independent reviewed CapacityEvidence,
a verified reusable baseline, original bytes, hardware, base config and
required phases. At most eight ordered trial steps. Every trial is
reconstructed against the current original-relative capacity plan, not
merely accepted by candidate filename. Reopen archived reports, enforce
unique run IDs across all steps and compare at least two runs per variant
per required phase. The comparison now exposes all_recorders_usable;
missing/unusable publications, pending device results and invalid
recorders block retention. No observed failure is not proof of none.

Retain a cut FOR FURTHER EXPERIMENTS ONLY when the local qualification
review is explicit, all required comparison inputs are usable, local
compatibility is reported, conservative sampled gain is at least 256 KiB,
conservative call-rate delta is nonnegative and no observed allocation or
device failure is present. These are intentionally strict experimental
policy defaults, not calibrated game compatibility thresholds. An
explicit reviewed hard failure with no run declarations sets an upper
bound without fabricating a report. Missing/incomplete evidence or
regression is inconclusive and blocks escalation at or above that cut.
The existing capacity planner chooses the next cut or retains a prior
smaller successful candidate. No automatic deployment or release.

Offline records are explicitly tagged inside the transient MemorySession
planning state. Legacy XBTM v1 serialization refuses them rather than
misrepresenting mailbox evidence as CaptureProof. Callers must retain
the ordered step declarations and sealed packages/archives and replay
on reopen; standalone durable campaign manifest persistence and GUI
orchestration are future work. JSON is a read-only summary, not a
checkpoint or authorization. The replay cannot attest actual phase,
runtime configuration or executable consumption, physical RAM or FPS.
Tests extend the synthetic matched-pool archive workflow through
retention, next pair generation, upper-bound failure, missing review,
incomplete evidence, reused runs and checkpoint refusal.
No added guest code, RAM or Python.

## Reviewed static display memory-reduction experiments (experimental)

display_experiment adds exact source-bound executable candidates for
one fewer backbuffer, disabled multisampling, 32-to-16-bit color, or
32-to-16-bit automatic depth. One reduction family per trial, preserving
resolution, presentation flags, refresh and all other recovered fields.
Require exact ordered inventory of every recovered CreateDevice/Reset
request with all 13 original fields, complete conventional discovery,
independent review of lifecycle, consumers and layout and the
reduction-specific review (buffer indices/timing, paired resolves,
color alpha/dither, or depth/stencil precision). No assumption that
unrecognized/inlined paths are absent. Unsupported or mixed ineligible
requests refuse the entire atomic group.

The dedicated scoped path changes only the immediate of the exact
recovered unprefixed C7 parameter stores (absolute, EBP or ESP forms);
it does not broaden the general immediate experiment whitelist.
No alternate decoded references into the writer, shared writers or
changed instruction topology. Reparse and re-discover all candidate
requests, check unchanged address forms/targets/writers and expected
field values, and verify exact rollback. Fresh candidate.xbe,
rollback.xbtj, display.xbtd and complete.sha256 export binds the
source, symbol inventory, config/hardware scope, selected reduction,
expected field values and journal. Local checksums are not attestation.

Minimum nominal saving is the smallest individual request difference,
never the sum across possible CreateDevice/Reset lifetimes. No front
buffer, physical/tiled allocation, compression tag or GPU retirement
claim. compare_display_observations compares published completed device
request fields and return code against the chosen raw variant; missing,
pending, mismatched and failing results remain distinct. Caller must
independently verify the archived report contract; this helper is not
runtime identity verification. It does not prove effective graphics
state, pixels or correct behavior. Actual matched instrumentation
packaging, measured memory comparison, automated review discovery and
hardware qualification remain outstanding. No resolution patch here:
native HD requires coordinated targets, viewport, projection and UI,
and does not require an existing HD compositing path.

Tests extend native device-request regression with absolute/ESP store
trials, reduction-specific review refusals, exact rollback, grouped
requests, MSAA, report matching/missing/failure and sealed export.
No additional runtime memory or Python.

## Matched graphics memory-reduction diagnostics (experimental)

export_display_probe_pair shares the existing qualified workspace
replay machinery with capacity pairs. Reconstructs the reviewed raw
display reduction, requires metrics, reusable driver and device
recorders covering every reviewed creation/reset request, and checks
the same symbol inventory. Exact code journal spans are applied into
the restored empty baseline workspace; section digests are derived
again, instrumentation conflicts are refused, and all component and
recorder placements must match (including arena capacity).
Rebinds raw trial identities and a domain-separated experiment ID.
Separate raw-display.xbtj and display-pair.xbtp bind the display plan
and both package identities, plus pair-complete.sha256. Capacity pair
format is unchanged. No second allocator invocation. No resolution
change, guessed consumers, or automatic release.

compare_display_probe_sessions independently reconstructs the pair
and every sealed run archive; compares all 13 recorded parameters
and completed device result against the expected variant, and uses
the existing per-phase conservative sampled memory and call-rate
comparison. At least two independent runs per variant per phase.
Experimental retention requires all device requests observed and
matching, all selected recorders usable, local compatibility and
explicit review, no observed allocation/device failure, at least
256 KiB sampled gain and nonnegative conservative call-rate delta.
These strict defaults can refuse valid games whose resets do not
execute in every run, or whose one-shot publication misses startup.
Missing evidence is not failure or successful qualification.
Nominal saving remains separate from sampled gain. No physical
reclamation, scanout, actual FPS, pixel, phase, runtime identity or
HD authorization. No added Xbox storage or payloads.
Synthetic regression adds shared-layout graphics pair generation,
reconstruction, four independently archived reports, missing review,
parameter mismatch and damaged seal. Actual Xbox execution, automatic
review discovery, retained-candidate orchestration and continuous
device lifecycle reporting remain outstanding.

## Retained device publications (experimental)

Optional DeviceRecordRequest.retained requires mailbox mode and a new
xbt_device_record_retained payload. Same 80-byte recorder, 100-byte
mailbox, wrapper ABI and workspace reservation. The writer publishes
on entry and completion regardless of whether the collector has
started. A tagged extent (0x80000019 in the existing driver descriptor)
selects retained reads instead of requests. Controller only accepts
completed or faulted records newer than the last collected generation.
Initial pending calls are not reported as completed. One-shot reports
can now retrieve startup-only calls after a collection delay. New
driver payloads understand the tag; older ones reject it. Ordinary
request-mode payloads and untagged manifests remain compatible.
Device export manifest v3 and combined RET extension bind the mode.

Retained snapshots are not a complete event history. Preserve first
failing completed result even if subsequent calls succeed; changed
parameters at a previously completed site produce a sticky fault.
Recorder contention or missed cache publication marks the retained
mailbox unavailable rather than silently reusing uncertain bytes.
The collector takes only the cache gate, never the recorder lock,
and copies a bounded 20-word publication. No additional data storage,
allocation or I/O; new payload code and alignment still count toward
workspace capacity. Writer generation is event-based, not a requested
generation or wall-clock timestamp. A report cannot observe events
after its collection. No proof of GPU retirement, effective state,
phase coverage or actual runtime identity. Reset sites never executed
remain unavailable, and strict graphics retention may still refuse
them. No new device hooks are discovered automatically.

Tests cover pending versus completed startup, late collector, no
reused generation, sticky failed result, changed request, lost
publication, invalid tag, retained descriptor and matched graphics
package reconstruction. Native payload inventory now 30. Real
compiled payload installation and hardware execution remain unverified.

## Bounded surface lifetime ledger (experimental runtime/decoder)

A distinct freestanding xbt_surface_ledger_publish payload tracks up
to 48 independently reviewed outstanding resource objects, using
1024 bytes of state and a 1044-byte requested-publication mailbox.
Begin/return events must match exact call site and object, with one
in-flight operation; a known nominal byte count (or zero for unknown)
is supplied at creation entry. HRESULT failure is counted separately.
Nonfinal Release returns retain the object; zero refcount removes
it. Reused pointer after final release is a new lifetime. Unknown
release, duplicate live identity, contention, capacity/sequence
overflow, malformed pairing or device/ownership boundary permanently
invalidate totals. The recorder does not dereference objects, invoke
D3D, allocate, release or modify original calls. Event zero allows a
reviewed passive writer tick to publish even after all startup
creations have finished. Pending operations defer publication unless
faulted. No reset of a live ledger.

Host decoder independently checks the slot inventory, creation
sequence identities, totals, event counts and monotonic progress.
JSON reports known nominal live/peak bytes and unknown live/peak
counts separately; never exposes object pointers. These are selected
object lifetimes, not unique backing allocation identities, physical
RAM or GPU retirement. XBR2 kind 5 adds one 1024-byte body (site=0,
capacity=0); XBR1 unchanged/refuses kind 5. Existing controller ABI,
6100-byte ceiling and other wire formats remain unchanged. The
comparison engine recognizes usable/failing surface publications.
Conventional static graphics discovery now permits exact resolved
kernel imports, not unknown indirect dispatch.

Executable hook selection/installation, output-pointer read safety,
reference ownership/alias review, device boundary instrumentation,
passive tick integration, actual package export and hardware testing
are NOT implemented for this new recorder yet. The payload and
controller/decoder are independently usable under the reviewed
caller contract, not a deployable graphics patch. Tests exercise
entry/return, known/unknown bytes, nonfinal/final release, pointer
reuse, failure, boundary invalidation, bad totals, duplicate identity,
overlap, saturation and actual XBR2 collection through a simulated
passive tick. No additional memory for existing patches.

## Reviewed native surface recorder installation (experimental)

discover_surface_hooks reconstructs a conservative inventory of
conventional CreateImageSurface and Release calls linked by unique
writable output slots, plus named device creation/reset/release
boundaries and one independently selected periodic direct call.
Unknown references to a selected output slot, ambiguous ownership,
unmatched named release, unsupported/aliased lifecycle calls, and
incomplete discovery refuse the experiment. These are static leads;
explicit ABI, integer context, ownership, output-read, lifecycle and
tick reviews remain mandatory. No inference of absence of inlined
or unrecognized paths.

The installer allocates one shared surface state/mailbox, a relocated
trusted payload, and 192 bytes per wrapper (at most 32 hooks). Entry
and return wrappers preserve integer registers/flags and duplicate
the exact original stdcall arguments. A reviewed CreateImageSurface
success reads only the mapped global output slot; failure does not
read it. No object dereference or reference modification. Release
passes original object argument and returned refcount. Periodic tick
and lifecycle wrappers tail-jump to original targets. Device
creation entry before any ledger activity is permitted (event 6);
a later creation, reset or device release invalidates the ledger.
This intentionally narrow policy does not model a new device generation.

Combined package support adds optional SurfaceRecordRequest, a
domain-separated review identity extension, kind-5 publication
location and fixed 261-word mailbox descriptor. Reuses the single
qualified 32 KiB workspace, 6100-byte report cap, package rebuilding,
journal rollback and existing INI/file-delivery flow. Same-site hook
conflicts (notably device recorder versus surface lifecycle guards)
refuse installation; no stacked wrapper or silent omission. Use a
separate surface experiment if device recording conflicts. Matched
capacity/display workspace rebuild rebinds the source and refuses
changed surface site inventory; capacity comparison checks exact
review identity. Real device lifecycle ABI, resource ownership and
output-slot safety are assertions requiring independent evidence.
Raw reports remain private and contain object values; aggregate JSON
does not expose them. Instrumentation runs even if report logging
is disabled. No runtime memory cost for non-selected surface mode.

Regression constructs a synthetic conventional create/release,
initialization/reset and tick sequence, verifies generated wrappers,
combined descriptor, package reconstruction, exact rollback and
conflict/refusal paths. Uses a RET fixture payload, not real Xbox
execution or proof of actual ABI. Full runtime payload placement,
guest wrapper execution, shared device/surface boundary dispatch,
continuous coverage and automatic review remain outstanding.

## Shared graphics lifecycle dispatch and resource-specific live totals

When both device and surface recorders are selected, both independent
installers reconstruct their transactions against the same empty
workspace. Require exact common symbol scan and one matching surface
lifecycle guard at every device request. Retain the guard's original
call redirect, omit only the duplicate device redirect, retarget only
its final direct JMP to the independently generated device wrapper.
The guard restores integer context before the tail transfer, preserving
the original stack frame; device wrapper calls original target once.
No new wrapper reservation, state or runtime payload. All other hook
overlaps remain refused, including driver/metrics collisions. Validate
the exact analyzed instruction/reference union with only the authorized
tail-edge changes, disjoint recipes, exact rollback, and deterministic
package reconstruction. Hook count counts unique original call sites.
Shared combined manifest SHR extension identifies the mode. Existing
single-recorder formats remain unchanged.

Surface detailed JSON now groups currently outstanding object counts,
known nominal live bytes and unknown object counts by creation call
site. Per-site totals are checked during the existing slot reconstruction
and never include raw object pointers. No invented per-site historical
peak, physical allocation identity or complete lifecycle claim.
Canonical surface report JSON remains byte compatible; expanded view
only. Same-sequence progress also checks per-site totals.

Regression extends the synthetic surface fixture with complete
CreateDevice/Reset parameter stores, retained device recorder, shared
guard tail verification, original target reference count, unique hook
count, combined rollback, package rebuild and refusal of mismatched
symbol identity or driver collision. These are host tests, not guest
execution. Initial device creation before ledger activity remains
permitted; reset still invalidates the ledger, even if the device
recorder successfully observes it. Texture creation instrumentation,
reset-generation tracking, actual compiled-payload execution and
hardware qualification remain outstanding.

## Conventional 2D texture diagnostics and shared fixture correction

The shared graphics regression fixture introduced accidental unaligned
literal values in the workspace range from its synthetic E8 call
displacements. Move its synthetic targets farther away, retaining all
production alias checks. Surface refusal now includes the raw file
offset. Batch 55 Linux failed this test; rerun required.

Conventional D3D8 CreateTexture (seven stack arguments) joins
CreateImageSurface discovery, with reviewed global output slot and
Release relationship. SetTexture is a recognized slot consumer, not
a runtime binding recorder. All arguments must be recovered exactly;
unknown/inlined/cube/volume or ambiguous ownership paths still refuse
the reviewed combined ledger. Texture wrapper uses the same create
entry/return events, success-only output-slot read, original stdcall
argument copying and 28-byte return cleanup. Request identity binds
levels, usage and pool for texture hooks, preserving the prior
non-texture identity format. No new runtime payload or writable state.

texture_cost models tightly packed power-of-two 2D mip levels, including
the full chain when Levels=0, rectangular chains and minimum 4x4
blocks for DXT1 (8 bytes), DXT2/3 and DXT4/5 (16 bytes). Unsupported
formats/layouts remain unknown; no palette storage, alignment, tiling,
metadata or actual residency inferred. Reference: public Cxbx-Reloaded
XbD3D8Types.h and Direct3D9.cpp.unused-patches (conventional signature);
public XboxDevWiki XPR format reference. Independently authored
arithmetic and wrapper, no copied private SDK code.
Tests cover block arithmetic, invalid formats/levels, mixed synthetic
surface/texture wrapper and shared lifecycle package reconstruction.
Texture locks, uploads, mip selection, render-target aliasing, resource
generations, effective GPU state, actual allocations and hardware
execution remain unqualified. No texture format or resolution edits
are automatically authorized by this analysis.

## Reviewed secondary surface format experiments (experimental)

Generate and export an original-relative, reversible format reduction
for explicitly selected private non-primary CreateImageSurface origins.
Require exact source/hardware/config scope, complete conventional
graphics discovery, exact call/slot/dimensions/format inventory, unique
slot, known release, unambiguous color or depth bindings, no observed
copy/texture consumers or other slot references. Independent reviews of
private ownership, all consumers and layout, and alpha/dither or depth/
stencil precision are mandatory. Change only the recovered format PUSH
via the existing immediate transaction whitelist. No dimension edits,
new GPU calls, synchronization removal or automatic format conversion
of texture data. Re-discover the complete graph and verify all other
origins/bindings and rollback. Report per-site nominal saving, never
sum across unproved simultaneous lifetimes. Seal original-relative
candidate, rollback and manifest in a fresh directory. No runtime
qualification or automatic patch authority. Matched secondary trial
instrumentation and actual physical savings comparison are future work.

Batch 56 failed the synthetic graphics alias guard again at raw offset
4277 (0x10b5), where an unaligned texture argument sequence equals
0x16800. Use a larger synthetic zero-fill data virtual extent to place
the mock workspace at 0x93000, keeping file extent and original code
unchanged. Assert no raw fixture words alias the workspace. Do not
weaken any production alias checks. Await CI before claiming a fix.

## Matched secondary surface format trials (experimental)

export_secondary_probe_pair reconstructs the original-relative reviewed
secondary format transaction, reuses the baseline's qualified workspace
and binds a distinct experiment identity and raw-secondary.xbtj /
secondary-pair.xbtp / pair-complete.sha256. Requires reusable metrics
and surface recorder and exact common symbol inventory. Only selected
CreateImageSurface recorder format and nominal byte metadata may change;
the normal installer independently re-discovers all trial sites.
Preserve every recorder location, driver placement and other review
settings. No additional allocator invocation or guest storage.

compare_secondary_probe_sessions re-verifies every archived run and
uses the conservative per-phase memory/rate comparison. Selected
creation sites must have a matching nonzero live count across all
baseline/trial runs in each phase, known nominal bytes consistent with
the expected wrapper metadata, no unknown sizes and usable fault-free
ledger. Require two independent runs per variant and phase, all selected
recorders usable, explicit local compatibility review, no observed
allocation failure, at least 256 KiB sampled gain and nonnegative
conservative call-rate delta. This intentionally refuses missing or
different selected live inventories; matching wrapper-reported nominal
bytes does NOT independently measure actual GPU format, unique backing
storage, GPU retirement or complete phase coverage. No retention as
release, HD authorization or automatic deployment. Per-site nominal
live difference is separate from physical sampled gain and is not
summed over phases. Other resource count/phase variations can still
confound sampled comparisons. Synthetic host regression exercises
sealed baseline/trial, four independent archived reports, review
refusal, changed count and broken seal. Actual hardware, automatic
review discovery and secondary dimension/sampling changes outstanding.

## Coordinated private secondary surface and viewport reduction

New generate_secondary_resize/export/verify path supports a narrow
original-relative group: private unsampled CreateImageSurface color
and optional paired depth, exactly one common SetRenderTarget, followed
immediately by six absolute C7 stores to a private mapped writable
24-byte viewport prefix and a one-argument direct conventional D3D8
SetViewport. Full target at origin zero, MinZ=0 MaxZ=1; only integer
width and height stores change. Preserve format, depth range, aspect,
binding slots and unrelated instructions. Require exact reviewed
ownership, ABI, layout, viewport restoration, projection, screen-space
and sampling/consumer compatibility; these are independent assertions,
not automatically proven. Refuse known copy/texture consumers, unknown
slot references, additional bindings, mismatched paired depth, alias
references into the viewport prefix, or incompatible dimensions.
Same-aspect reductions only. All four or six instruction edits are
atomic, with exact candidate topology, graph reconstruction and
byte-identical rollback. Separate sealed resize.xbts manifest.
Per-resource nominal savings only; no physical reclamation claim.
Does not patch sampling coordinates, quads, projection, or other
viewport writers; requires independent evidence those do not require
changes. No claim of actual effective GPU state or hardware behavior.
Matched diagnostics for this new resize family not yet integrated.
Tests exercise paired color/depth, viewport readback, missing depth,
wrong aspect, missing review, mismatched viewport, altered origin,
export and rollback. No added guest storage, payloads or Python.

## Matched secondary resize trials

The matched workspace builder now accepts exact reviewed surface metadata
changes (format or dimensions), with separate domain-separated resize
plan/pair identities and raw-resize.xbtj / resize-pair.xbtp artifacts.
No change to existing format, capacity or display pair identities.
For a resize, both selected color and optional depth sites must match
the independent original review; only their dimensions and derived
nominal extent change in recorder metadata. The candidate's full
surface hook inventory is rediscovered. Viewport instruction edits
are included in the raw journal and must not overlap instrumentation.
Every component, recorder and driver placement remains identical.

The archive comparator shares the format retention rules and adds a
strict unchanged live-site inventory check for all nonselected
resources within each resize phase. Both selected surfaces must be
present, with matching nonzero counts and expected nominal bytes in
every report; missing depth is not a memory gain. As before, no
observed failures, valid recorders, at least two runs per variant per
phase, explicit local compatibility review, >=256 KiB sampled gain
and nonnegative conservative call-rate delta. Nominal byte values
come from recorder metadata, not effective GPU measurements; no
claim of actual viewport, format, physical allocation or complete
phase evidence. Unknown or variable lifetime paths may be refused.
No extra guest payload/state or allocator call. Host synthetic tests
exercise paired resize, sealed archive comparison, missing depth,
changed counts, local review and tampered seal. Hardware qualification
and runtime viewport measurement remain outstanding.

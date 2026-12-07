# XBETune native migration — foundation 0.1

C++20, CMake, Windows BCrypt / Linux OpenSSL. No Python interpreter,
Qt or web runtime needed for this core and read-only CLI. Introduce
Qt 6 Widgets after native engine contracts stabilize.

Build: cmake -S native -B build/native
Then cmake --build build/native --config Release --parallel
and ctest --test-dir build/native -C Release --output-on-failure.
Linux requires OpenSSL development headers. Windows MSVC uses BCrypt.
CLI: xbetune-native inspect default.xbe emits identity JSON without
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

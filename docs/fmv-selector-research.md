# Decoded native FMV format selector research

The next structural discovery pass does not depend on a helper's symbol
name. It recognises a deliberately narrow decoded cdecl frame-pointer
comparison, two forward branches loading distinct linear color-format
literals (0x1e / 0x11) into the same register, and a shared join. These
constants alone do not prove typed D3D formats. Caller evidence requires
four adjacent pushes and explicit 16-byte cleanup; register-passed
selectors remain unresolved. No fixed addresses or commercial bytes.

The scan prioritises helpers with named texture creation edges, then
considers unnamed prologue matches within the shared 4 MiB decode budget.
It records direct callers, unknown argument values, branch references,
movie/texture context and truncation. All flags for conversion, pitch,
caller completeness and patch eligibility remain false. Indirect callers,
switch tables, optimized calling conventions, global selector storage,
register argument propagation and actual consumers require further work.
This is a reusable structural lead, not a working Steel Battalion patch
port or an automatic selector change.

Integrated in original-resolution memory preparation; cancellation and
bounds preserve the hands-off path. No extra hardware test or Companion
requirement. Synthetic relocated fixtures test recognition and rejection.

A second narrow pass recognizes adjacent register definitions (literal MOV
or self-XOR), rejecting branch entries into the push region. It also traces
the joined format register through seven contiguous pushes into a recognized
standard CreateTexture call, using the existing signature checker. This
is conditional local flow only; decoder format, pitch and lifetime remain
unresolved. No general optimized ABI or register propagation is claimed.

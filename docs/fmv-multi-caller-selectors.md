# Broader bounded native FMV selector experiments

Revision 216 supported one immediate selector caller and one linked Bink
copy path. This extends the same minimal helper and absolute-slot audited
resource chain to at most four fully reconstructed indexed direct callers.
Every caller must use the original 32-bit selector branch; all exact
immediate pushes are edited together with the one decoder conversion.
For a locally proven register selector (adjacent MOV or self-XOR),
do not change its potentially shared definition. If every caller passes
the same original value, change the sole minimal helper comparison to
select its existing RGB565 arm. No other selector use is permitted;
this is an isolated experimental group, not a general switch rewrite.
Reject indexed alternate entry, raw mapped helper-address literals,
unresolved callers, differing register modes, non-32-bit pushes, unknown
API cleanup or overlap. Scan at most 32 MiB for raw address references.
Computed references are still not proven absent. The single immediate
call route retains its legacy IDs and behavior except tighter ABI/stack
checks. Every edit depends on every other edit. Existing baseline runtime,
local compatibility, matched memory diagnostics and HD composition gates
remain in effect. No additional console code or decoder buffer edits.

The Steel Battalion project documents multiple register-supplied mode
callers and wrapper-relative mode/pitch/format propagation, and a
setting-dependent mission crash when earlier FMV changes were combined.
This motivated bounded caller coverage and isolation; it does not mean
the wrapper-based Steel Battalion structure meets this minimal helper
or fixed-slot chain. No title-specific addresses or retail bytes imported.
Synthetic real-decoded XBE cases cover immediate multi-caller, mixed
register/immediate, incompatible selector values, helper address escape
and a 16-bit stack push. Actual hardware compatibility remains unverified.

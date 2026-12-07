# FMV resource-slot linkage

Extend the local selector and copy-flow inventories with a conditional
cross-function identity lead: a mapped literal CreateTexture output
slot, an original recognized GetSurfaceLevel2 call at level zero storing
its return in a distinct mapped surface slot, and a recognized locked
surface operand reading that same slot. No assumption that a texture
pointer is a surface pointer. Reuse existing standard API signature
recognition, raw direct-call checks and mapped slot validation.

This is a static linkage, not proof of runtime object identity. The
creation, accessor, and decoder may run at different times or in
different branches. Aliases, initialization, overwrite, unlock/release,
failure paths, and all other references are not closed. Report multiple
indexed leads and compare supported conversion literals only to locally
observed selector arguments; never claim actual format compatibility
or authorize any edit. No direct global literal replacement. No
addresses or binaries from a commercial game. Independent synthetic
tests cover linkage, mismatched slots, absent accessor, branch joins,
nonzero level and source identity.

This batch is staged on dev/fmv-resource-linkage, based on PR #7 head
e4d7e2b, so the existing PR's full verification can finish without
cancellation. Do not merge or publish until tests and review are complete.

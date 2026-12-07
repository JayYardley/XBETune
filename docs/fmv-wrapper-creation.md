# Conditional object-relative FMV initialization linkage

Extend wrapper research with a bounded same-caller initializer pattern.
A conventional cdecl helper receives an object and literal dimensions
and selector; it preserves the object register, stores paired decoder
conversion values (3 or 10) in one distinct field, selects the matching
linear native color format (0x1e or 0x11), passes the address of a separate
texture field to CreateTexture, branches on negative HRESULT and null
texture, and stores the level-zero surface accessor result into a third
field. Exact decoded bytes, API identities and stack cleanup required.

The caller must invoke this helper with the same preserved object register
immediately before the recognized lock/copy sequence, test the returned
pointer and branch past the copy on null. Match field offsets and literal
destination height; no intervening clobber, alternative indexed entry,
or matching unrelated object based solely on offsets. The direct-lock
and adapter flow also refuse output LEAs that overwrite nonvolatile
object registers.

Reports are conditional static leads, never evidence of actual allocation,
lock or copy success, valid object memory, matching heap allocation,
all callers/aliases, successful cleanup, measured savings or patch
authorization. No new hooks or edits, no title-specific addresses.
The table-indexed mode translation and separate movie lifetimes described
in Steel Battalion still require different structural recovery.
Memory scan revision 219 refreshes this research on applicable resumed
sessions. Synthetic decoded fixtures cover both local lock shapes, both
native mode branches, mismatched mode/field/object/height, clobbers,
alternate entries, cleanup and budgets.

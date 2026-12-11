# Guarded table-driven movie wrapper analysis

A bounded, immutable 32-bit conversion lookup can translate a stored
native mode into Bink conversion flags. The recognizer requires an
exact same-base surface lock and mode load, unsigned CMP/JA upper
bound, scale-four lookup into preloaded non-writable non-executable
mapped data, and original local pitch and destination arguments.
No speculative table length or writable/runtime initialized table
is accepted. The initializer's existing native format branches
must map their stored mode to the correct decoder conversion.
No table or movie code is changed.

Recognize the same-caller guarded initialization chain or a narrowly
bounded separate initializer and playback caller using the same
mapped object-pointer slot, both with null guards and matching literal
height. The latter is only a shared-slot provenance lead. Count raw
mapped slot literals including unclassified occurrences; even zero
unclassified literals cannot prove ordering, allocation generation,
alias closure or runtime object identity. Ambiguous initializer
candidates do not produce a link. No new probe or automatic patch
eligibility. Results appear in memory analysis revision 220.
Synthetic decoded fixtures cover both modes, separate caller origin,
wrong slot, unsigned bounds, immutable data and mismatched creation.

Steel Battalion's actual mode table may be initialized at runtime
and uses separate engine helpers. That form is deliberately outside
this recognizer. No commercial binary validation or measured RAM
saving. Published revision 216 is unchanged.

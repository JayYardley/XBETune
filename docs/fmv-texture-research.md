# Native movie texture memory investigation

The Steel Battalion RC19.8 research demonstrates a useful pattern:
an existing movie texture selector controls output format, pixel width
and the decoder conversion path together. It is not a generic replacement
of every 32-bit texture or Bink conversion immediate. No game-specific
addresses or commercial code are copied here. Hardware playback remains
unverified for that research patch.

The desktop now inventories Bink 1 headers from explicitly staged full
game media. Header offsets and supported Bink 1 tags were checked against
https://github.com/FFmpeg/FFmpeg/blob/master/libavformat/bink.c
(independent small metadata reader; no decoder code imported). The scan
reads only 44 bytes per supported file, bounds traversal and file counts,
does not follow symlinks, and does not read frame payloads or indices.
It reports container size, dimensions, frame rate, audio count and
hypothetical single unpadded 32/16-bit movie texture sizes. It does not
assume the game uses these dimensions, that all movies are simultaneous,
or that decoder workspaces shrink. Bink 2, archives, XMV headers and
other codecs are not interpreted by this scanner. Loose XBE selection
does not scan adjacent media.

Named direct-call neighborhoods around Bink copy calls are bounded and
report positive texture creation, lock, bind, unlock and release leads.
They do not establish value flow, exact selector ABI, native format
mapping, alpha requirements or lifetime. Stripped symbols may produce
no leads; that is not absence of a movie path. Existing XMV allocation
discovery remains in place.

Original-mode memory preparation records the asset inventory and the
selector review checklist. Asset paths remain local; only aggregate
metadata is placed in the memory preparation result. No new trial,
game modification or test requirement is introduced. Next establish
decoded selector dataflow, verify all callers and format consumers, and
derive a reversible original-mode candidate with ordinary preflight.

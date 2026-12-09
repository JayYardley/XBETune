#ifndef XBT_PROBE_MAILBOX_H
#define XBT_PROBE_MAILBOX_H
#ifdef __cplusplus
extern "C" {
#endif
/* Caller-owned aligned, zero-initialized word array, exactly
 * XBT_MAILBOX_HEADER_WORDS + state words. Separate from recorder state.
 * Single reader and one recorder identity for entire lifetime.
 * No reset or reuse while any producer or consumer can access it.
 * Reader requests one generation; the next recorder update can publish.
 * A failed read/try is NOT a recorder fault; no spin, no I/O, no heap.
 */
#define XBT_MAILBOX_HEADER_WORDS 5u
#define XBT_MAILBOX_LEDGER_WORDS 1029u
#define XBT_MAILBOX_ARENA_WORDS 13u
#define XBT_MAILBOX_DEVICE_WORDS 25u
#define XBT_MAILBOX_METRICS_WORDS 55u
#define XBT_MAILBOX_SURFACE_WORDS 261u
#define XBT_MAILBOX_RETAINED_DEVICE 0x80000019u
unsigned int xbt_probe_request(unsigned int *mailbox,unsigned int words);
int xbt_probe_read(unsigned int *mailbox,unsigned int words,unsigned int generation,
    unsigned int *out,unsigned int out_words);
/* Experimental writer variants, NOT installed by legacy wrappers.
 * All addresses/lengths must be prequalified and nonoverlapping.
 * Metrics uses a separate writer-owned adapter for its different lock layout.
 */
void xbt_metrics_publish_locked(unsigned int *state,unsigned int *mailbox);
void xbt_lifetime_ledger_publish(unsigned int *state,unsigned int ordinal,unsigned int pointer,
    unsigned int requested_bytes,unsigned int *mailbox,unsigned int mailbox_words);
void xbt_arena_highwater_publish(unsigned int *state,unsigned int base,unsigned int cursor,
    unsigned int limit,unsigned int capacity,unsigned int *mailbox,unsigned int mailbox_words);
/* Retained device mode uses the same 25-word reservation, but no
 * request protocol. A sticky lost update makes the cache unavailable.
 * Returns a writer generation strictly newer than after, or zero.
 */
unsigned int xbt_probe_read_retained_device(unsigned int *mailbox,unsigned int after,unsigned int *out);
void xbt_device_record_retained(unsigned int *state,unsigned int phase,const unsigned int *params,
    unsigned int result,unsigned int *mailbox,unsigned int mailbox_words);
void xbt_device_record_publish(unsigned int *state,unsigned int phase,const unsigned int *params,
    unsigned int result,unsigned int *mailbox,unsigned int mailbox_words);
#ifdef __cplusplus
}
#endif
#endif

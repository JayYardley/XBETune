#ifndef XBT_SURFACE_LEDGER_H
#define XBT_SURFACE_LEDGER_H
#ifdef __cplusplus
extern "C" {
#endif
#define XBT_SURFACE_WORDS 256u
#define XBT_SURFACE_CAPACITY 48u
#define XBT_SURFACE_MAILBOX_WORDS 261u
/* Caller provides private, zeroed, aligned state and mailbox. All
 * events refer to independently reviewed conventional call sites.
 * No dereference of resource pointers. Event 0 = passive publish tick;
 * 1 = create entry (bytes = known nominal, or zero unknown);
 * 2 = create return (object only on success, result = HRESULT);
 * 3 = release entry (object); 4 = release return (same object,
 * result = refcount); 5 = invalidating device/ownership boundary;
 * 6 = device creation entry: only allowed before ledger activity.
 * A single in-flight operation across selected hooks, no spin.
 * All unused arguments must be zero. No reset while live. */
void xbt_surface_ledger_publish(unsigned int *state,unsigned int event,unsigned int site,
    unsigned int object,unsigned int bytes,unsigned int result,unsigned int *mailbox,unsigned int words);
#ifdef __cplusplus
}
#endif
#endif

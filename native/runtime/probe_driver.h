#ifndef XBT_PROBE_DRIVER_H
#define XBT_PROBE_DRIVER_H
#include "probe_controller.h"
#ifdef __cplusplus
extern "C" {
#endif
/* Immutable config, serialized as LE32 fields and i386 pointers.
 * Independently reviewed one-shot collection, not an INI reader.
 * All pointers valid, aligned, backed, disjoint and fixed for a run.
 * ticks low 16 bits: poll limit 1..4096; high 16 bits: initial delay
 * 0..60000 successful driver gate entries. Neither is wall-clock time.
 */
typedef struct {
    unsigned int enabled,stride,ticks,count;
    unsigned char experiment[32],run[32];
    xbt_controller_probe probes[XBT_CONTROLLER_ROWS];
} xbt_driver_config;
typedef struct {
    unsigned int gate,status,skip,reserved;
    xbt_probe_controller controller;
} xbt_driver_state;
/* status: 0 not started, 1 collecting, 2 immutable report ready,
 * 3 refused. No restart until a new executable launch. */
void xbt_probe_drive(xbt_driver_state *,const xbt_driver_config *,unsigned int *output);
#ifdef __cplusplus
}
#endif
#endif

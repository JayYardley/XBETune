#ifndef XBT_PROBE_CONTROLLER_H
#define XBT_PROBE_CONTROLLER_H
#ifdef __cplusplus
extern "C" {
#endif
/* Single owner, immutable prequalified mailbox list, disjoint aligned
 * buffers, little-endian i386. No arbitrary pointer discovery or I/O.
 * Initialize once per run, never reinitialize while producers are live.
 * Call begin only when enabled and output is no longer being consumed.
 * One mailbox operation per tick; caller supplies scheduling/deadline.
 */
#define XBT_CONTROLLER_ROWS 21u
#define XBT_CONTROLLER_MAX_WORDS 1525u
typedef struct {
    unsigned int kind,site,capacity,words;
    unsigned int *mailbox;
} xbt_controller_probe;
typedef struct {
    unsigned int count,sequence,active,cursor,ticks,limit,ready,output_words;
    unsigned int pending[XBT_CONTROLLER_ROWS],current[XBT_CONTROLLER_ROWS],offset[XBT_CONTROLLER_ROWS];
    xbt_controller_probe probes[XBT_CONTROLLER_ROWS];
    unsigned char experiment[32],run[32];
    unsigned int *output;
} xbt_probe_controller;
int xbt_controller_init(xbt_probe_controller *c,const xbt_controller_probe *p,unsigned int count,
    const unsigned char experiment[32],const unsigned char run[32]);
/* ticks is the maximum number of bounded polling calls (not milliseconds).
 * Output must have the requested extent and be exclusively controller owned
 * until ready. Returns zero if disabled, active, saturated or invalid. */
int xbt_controller_begin(xbt_probe_controller *c,unsigned int enabled,unsigned int ticks,
    unsigned int *output,unsigned int words);
/* 0=inactive, 1=collecting, 2=report ready. finish=1 ends this cycle now.
 * Unpublished rows are explicitly unavailable; abandoned generations are
 * drained/discarded before issuing a fresh request in later cycles. */
unsigned int xbt_controller_tick(xbt_probe_controller *c,unsigned int finish);
#ifdef __cplusplus
}
#endif
#endif

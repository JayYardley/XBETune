#ifndef XBT_PROBE_REPORT_H
#define XBT_PROBE_REPORT_H
#ifdef __cplusplus
extern "C" {
#endif
/* Portable freestanding ABI. All inputs are caller-owned, immutable,
 * readable, nonoverlapping with the output. Capture both copies at a
 * reviewed quiescent boundary; this packer never reads live game state.
 * The caller must provide the exact lengths. No arbitrary read service.
 */
#define XBT_PROBE_MAX_BYTES 16384u
#define XBT_PROBE_MAX_ROWS 22u
typedef struct {
    unsigned int kind,site,bytes,capacity;
    const unsigned char *first,*second;
} xbt_probe_input;
unsigned int xbt_probe_pack(unsigned char *out,unsigned int out_capacity,
    const unsigned char experiment[32],const unsigned char run[32],
    unsigned int sequence,const xbt_probe_input *rows,unsigned int count);
#ifdef __cplusplus
}
#endif
#endif

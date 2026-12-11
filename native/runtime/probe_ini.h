#ifndef XBT_PROBE_INI_H
#define XBT_PROBE_INI_H
#include "probe_delivery.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef xbt_file_word (XBT_FILECALL *xbt_file_open)(void **,xbt_file_word,xbt_file_object *,xbt_file_io *,xbt_file_word,xbt_file_word);
typedef xbt_file_word (XBT_FILECALL *xbt_file_read)(void *,void *,void *,void *,xbt_file_io *,void *,xbt_file_word,xbt_file_offset *);
typedef struct {
    xbt_delivery_state delivery;
    unsigned int gate,bytes,crc,reserved;
} xbt_ini_delivery_state;
/* Gate 0 unread, 1 reading, 2 enabled, 3 explicit off, 4 refused.
 * One read attempt at reviewed passive hook. Config.enabled is permission
 * for the adapter, not the user setting. Output (6100 bytes) doubles
 * as scratch before collection; no concurrent use before publication. */
void xbt_probe_drive_ini(xbt_driver_state *,const xbt_driver_config *,unsigned int *,
    xbt_ini_delivery_state *,xbt_file_create,xbt_file_write,xbt_file_flush,xbt_file_close,xbt_file_irql,
    const xbt_file_string *,xbt_file_open,xbt_file_read,const unsigned char *,unsigned int);
/* Reusable executable mode: independent explicit nonzero 64-hex run
 * ID required when logging is enabled. Effective config is private
 * writable storage, published once with the INI gate. */
typedef struct {
    xbt_ini_delivery_state ini;
    xbt_driver_config effective;
} xbt_reusable_delivery_state;
void xbt_probe_drive_run(xbt_driver_state *,const xbt_driver_config *,unsigned int *,
    xbt_reusable_delivery_state *,xbt_file_create,xbt_file_write,xbt_file_flush,xbt_file_close,xbt_file_irql,
    const xbt_file_string *,xbt_file_open,xbt_file_read,const unsigned char *,unsigned int);
#ifdef __cplusplus
}
#endif
#endif

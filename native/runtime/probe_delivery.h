#ifndef XBT_PROBE_DELIVERY_H
#define XBT_PROBE_DELIVERY_H
#include "probe_driver.h"
#ifdef __cplusplus
extern "C" {
#endif
#if defined(__i386__)
#define XBT_FILECALL __attribute__((stdcall))
#elif defined(_MSC_VER) && defined(_M_IX86)
#define XBT_FILECALL __stdcall
#else
#define XBT_FILECALL
#endif
typedef unsigned int xbt_file_word;
typedef struct {unsigned short length,capacity;const char *buffer;} xbt_file_string;
typedef struct {void *root;xbt_file_string *name;xbt_file_word attributes;} xbt_file_object;
typedef struct {xbt_file_word status,info;} xbt_file_io;
typedef struct {xbt_file_word lo,hi;} xbt_file_offset;
typedef xbt_file_word (XBT_FILECALL *xbt_file_create)(void **,xbt_file_word,xbt_file_object *,xbt_file_io *,xbt_file_offset *,xbt_file_word,xbt_file_word,xbt_file_word,xbt_file_word);
typedef xbt_file_word (XBT_FILECALL *xbt_file_write)(void *,void *,void *,void *,xbt_file_io *,const void *,xbt_file_word,xbt_file_offset *);
typedef xbt_file_word (XBT_FILECALL *xbt_file_flush)(void *,xbt_file_io *);
typedef xbt_file_word (XBT_FILECALL *xbt_file_close)(void *);
typedef unsigned char (XBT_FILECALL *xbt_file_irql)(void);
/* Zero initialized. Status 0 idle, 1 attempted/in progress, 2 closed
 * after successful flush, 3 refused/failed. Stage 1=create, 2=write,
 * 3=flush, 4=close, 5=validation. No retries or delete-on-failure.
 * Read status atomically before inspecting terminal fields.
 */
typedef struct {xbt_file_word status,stage,result,bytes;} xbt_delivery_state;
/* Synchronous file I/O, ONLY at independently reviewed passive-level
 * I/O-safe hook, with FPU/SSE context and stack budget reviewed.
 * No proprietary SDK, external allocation or hardcoded kernel addresses.
 * The original loader-resolved imports must be supplied by caller.
 */
void xbt_probe_drive_file(xbt_driver_state *,const xbt_driver_config *,unsigned int *,
    xbt_delivery_state *,xbt_file_create,xbt_file_write,xbt_file_flush,xbt_file_close,xbt_file_irql);
#ifdef __cplusplus
}
#endif
#endif

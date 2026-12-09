#ifndef XBT_PROBE_METRICS_H
#define XBT_PROBE_METRICS_H
#ifdef __cplusplus
extern "C" {
#endif
#if defined(__i386__)
#define XBT_METRICCALL __attribute__((stdcall))
#elif defined(_MSC_VER) && defined(_M_IX86)
#define XBT_METRICCALL __stdcall
#else
#define XBT_METRICCALL
#endif
typedef unsigned int xbt_metric_word;
typedef struct {xbt_metric_word length,total,available,committed,reserved,cache,pool,stack,image;} xbt_metric_stats;
typedef unsigned long long (XBT_METRICCALL *xbt_metric_clock)(void);
typedef xbt_metric_word (XBT_METRICCALL *xbt_metric_query)(xbt_metric_stats *);
typedef unsigned char (XBT_METRICCALL *xbt_metric_irql)(void);
/* 420-byte private state: original 200-byte metrics layout followed
 * immediately by a 220-byte mailbox. Wrapper owns word1 gate and
 * atomically increments word0. No drawing, I/O, heap or kernel probing.
 * Calls require reviewed context and three original resolved imports. */
int xbt_metrics_tick_publish(xbt_metric_word *,xbt_metric_clock,xbt_metric_query,xbt_metric_irql);
#ifdef __cplusplus
}
#endif
#endif

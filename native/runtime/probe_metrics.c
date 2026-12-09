#include "probe_metrics.h"
#include "probe_mailbox.h"
typedef unsigned int word;
#if defined(_MSC_VER)
#include <intrin.h>
static word atomic_read(word *p){return (word)_InterlockedOr((volatile long*)p,0);}
#else
static word atomic_read(word *p){return __atomic_load_n(p,__ATOMIC_RELAXED);}
#endif
int xbt_metrics_tick_publish(word *s,xbt_metric_clock clock,xbt_metric_query query,xbt_metric_irql irql){
    word now,dt,elapsed,i;
    xbt_metric_stats m={0,0,0,0,0,0,0,0,0};
    if(!s||!clock||!query||!irql||atomic_read(s+1)!=1)return 0;
    now=(word)clock();
    if(!s[2]){
        s[2]=1;s[3]=s[4]=now;s[5]=0;s[8]=3;
        s[9]=s[10]=s[11]=s[12]=s[13]=0xffffffffu;
        for(i=15;i<39;++i)s[i]=0xffffffffu;
        /* Initial memory measurement, but do not publish until a
         * subsequent timing window has completed. */
    }else{
        if(s[5]!=0xffffffffu)++s[5];
        dt=now-s[3];s[3]=now;elapsed=now-s[4];
        s[13]=dt<=9990000u?dt/10000u:0xffffffffu;
        for(i=15;i<38;++i)s[i]=s[i+1];
        s[38]=s[13];
        if(elapsed<10000000u)return 0;
        s[9]=(elapsed<=100000000u&&s[5]<=9999u)?s[5]*1000u/(elapsed/10000u):0xffffffffu;
        if(s[9]>999)s[9]=0xffffffffu;
        s[4]=now;s[5]=0;
    }
    s[39]=0;s[10]=s[11]=0xffffffffu;
    if(irql()==0){
        m.length=sizeof(m);
        if(query(&m)==0&&m.length==sizeof(m)&&m.total&&m.total<=65536u&&m.available<=m.total&&s[43]!=0xffffffffu&&
           (!s[43]||s[40]==m.total)){
            s[39]=1;s[40]=m.total;s[41]=m.available;
            if(!s[43]||m.available<s[42])s[42]=m.available;
            ++s[43];s[10]=m.available/256u;s[11]=m.total/256u;s[12]=s[42]/256u;
            s[44]=m.committed;s[45]=m.reserved;s[46]=m.cache;s[47]=m.pool;s[48]=m.stack;s[49]=m.image;
        }
    }
    if(s[6]!=0xffffffffu)++s[6];
    if(s[6]>1&&s[9]!=0xffffffffu)xbt_metrics_publish_locked(s,s+50);
    return 1;
}

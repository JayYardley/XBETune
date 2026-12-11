#include "probe_driver.h"
typedef unsigned int word;
#if defined(_MSC_VER)
#include <intrin.h>
static word exchange(word *p,word v){return (word)_InterlockedExchange((volatile long*)p,(long)v);}
static word read_word(word *p){return (word)_InterlockedOr((volatile long*)p,0);}
#else
static word exchange(word *p,word v){return __atomic_exchange_n(p,v,__ATOMIC_ACQ_REL);}
static word read_word(word *p){return __atomic_load_n(p,__ATOMIC_ACQUIRE);}
#endif
#if defined(__i386__)
typedef char fixed_state[sizeof(xbt_driver_state)<=1024?1:-1];
typedef char fixed_config[sizeof(xbt_driver_config)==500?1:-1];
#endif
void xbt_probe_drive(xbt_driver_state *s,const xbt_driver_config *c,word *out){
    word result,delay,ticks;
    if(!s||!c||!out||c->enabled!=1||read_word(&s->status)>=2)return;
    if(exchange(&s->gate,1))return;
    if(read_word(&s->status)>=2)goto done;
    delay=c->ticks>>16;ticks=c->ticks&65535u;
    if(delay>60000u||s->reserved>delay||!c->stride||c->stride>120||!ticks||ticks>4096){
        (void)exchange(&s->status,3);goto done;
    }
    if(!read_word(&s->status)){
        if(s->reserved<delay){++s->reserved;goto done;}
        if(!xbt_controller_init(&s->controller,c->probes,c->count,c->experiment,c->run)||
           !xbt_controller_begin(&s->controller,1,ticks,out,XBT_CONTROLLER_MAX_WORDS)){
            (void)exchange(&s->status,3);goto done;
        }
        (void)exchange(&s->status,1);
    }
    if(s->skip){--s->skip;goto done;}
    s->skip=c->stride-1;
    result=xbt_controller_tick(&s->controller,0);
    if(result==2)(void)exchange(&s->status,2);
    else if(result!=1)(void)exchange(&s->status,3);
done:
    (void)exchange(&s->gate,0);
}

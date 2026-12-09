/* Freestanding i386 guest recorder. All mutable state is in a private,
 * zero-initialized, aligned 4096-byte workspace. No heap, I/O or kernel calls.
 * Caller preserves game registers/flags and invokes only after the original
 * stdcall returns. Completion observation order is not kernel linearization.
 */
typedef unsigned int word;
typedef char word_must_be_32_bits[sizeof(word)==4?1:-1];
#if defined(_MSC_VER)
#include <intrin.h>
static word exchange(word *p,word n){return (word)_InterlockedExchange((volatile long*)p,(long)n);}
static void fault(word *p,word n){(void)_InterlockedOr((volatile long*)p,(long)n);}
static word status(word *p){return (word)_InterlockedOr((volatile long*)p,0);}
#else
static word exchange(word *p,word n){return __atomic_exchange_n(p,n,__ATOMIC_ACQ_REL);}
static void fault(word *p,word n){(void)__atomic_fetch_or(p,n,__ATOMIC_RELAXED);}
static word status(word *p){return __atomic_load_n(p,__ATOMIC_RELAXED);}
#endif
/* Header words: lock, sticky fault, published count, reserved zero.
 * Each record: sequence (one-based), exact call VA, pointer, requested bytes.
 * Release events carry requested_bytes=0. A null allocation result is valid.
 */
void xbt_lifetime_record(word *state,word site,word pointer,word requested_bytes){
    word n;word *row;
    if(exchange(state,1)){fault(state+1,1);return;}
    if(status(state+1))goto unlock;
    n=state[2];
    if(n>=255){fault(state+1,2);goto unlock;}
    if(!site||requested_bytes>128u*1024u*1024u||state[3]){fault(state+1,4);goto unlock;}
    row=state+4+n*4;
    row[0]=n+1;row[1]=site;row[2]=pointer;row[3]=requested_bytes;
    state[2]=n+1;
unlock:
    (void)exchange(state,0);
}

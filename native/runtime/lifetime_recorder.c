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

/* Reusable ledger, same 4096-byte reservation, distinct payload ABI:
 * second argument is exact imported ordinal, not original call VA.
 * Header: lock, faults, sequence, reserved; pool and contiguous six-word
 * totals (live count, live bytes, peak bytes, successes, failures, frees).
 * 336 slots: pointer, requested bytes, family (1 pool, 2 contiguous).
 * No historic event retention, no mutation of original kernel parameters.
 */
void xbt_lifetime_ledger(word *state,word ordinal,word pointer,word requested_bytes){
    word family,release,i,empty=336,found=336,*tot,*row;
    if(exchange(state,1)){fault(state+1,1);return;}
    if(status(state+1))goto unlock;
    if(ordinal==14||ordinal==15||ordinal==17)family=1;
    else if(ordinal==165||ordinal==166||ordinal==171)family=2;
    else{fault(state+1,4);goto unlock;}
    release=(ordinal==17||ordinal==171);
    tot=state+4+(family-1)*6;
    if(state[3]||state[2]==0xffffffffu){fault(state+1,8);goto unlock;}
    if((release&&(!pointer||requested_bytes))||(!release&&(!requested_bytes||requested_bytes>128u*1024u*1024u))){
        fault(state+1,4);goto unlock;
    }
    if(!release&&!pointer){
        if(tot[4]==0xffffffffu){fault(state+1,8);goto unlock;}
        ++tot[4];++state[2];goto unlock;
    }
    for(i=0;i<336;++i){
        row=state+16+i*3;
        if(row[0]==pointer){found=i;break;}
        if(!row[0]&&empty==336)empty=i;
    }
    if(release){
        if(found==336){fault(state+1,16);goto unlock;}
        row=state+16+found*3;
        if(row[2]!=family){fault(state+1,16);goto unlock;}
        if(!tot[0]||tot[1]<row[1]||tot[5]==0xffffffffu){fault(state+1,8);goto unlock;}
        --tot[0];tot[1]-=row[1];++tot[5];row[0]=row[1]=row[2]=0;
    }else{
        if(found!=336){fault(state+1,32);goto unlock;}
        if(empty==336){fault(state+1,2);goto unlock;}
        if(tot[0]>=336||tot[1]>0xffffffffu-requested_bytes||tot[3]==0xffffffffu){fault(state+1,8);goto unlock;}
        row=state+16+empty*3;row[0]=pointer;row[1]=requested_bytes;row[2]=family;
        ++tot[0];tot[1]+=requested_bytes;if(tot[1]>tot[2])tot[2]=tot[1];++tot[3];
    }
    ++state[2];
unlock:
    (void)exchange(state,0);
}

/* Arena high-water state: eight words, zero-initialized. Called after
 * original cursor store. No allocation, I/O, kernel calls or resets.
 * Caller provides reviewed pointer-valued root, new cursor and limit.
 * A relocated root or invalid range permanently invalidates this run.
 */
void xbt_arena_highwater(word *state,word base,word cursor,word limit,word capacity){
    word used;
    if(exchange(state,1)){fault(state+1,1);return;}
    if(status(state+1))goto unlock;
    if(!base||(base&3)||!capacity||(capacity&4095)||capacity>128u*1024u*1024u||
        limit<base||limit>0x80000000u||limit-base!=capacity||cursor<base||cursor>limit||state[7]){
        fault(state+1,4);goto unlock;
    }
    if(state[2]==0xffffffffu){fault(state+1,8);goto unlock;}
    if(state[2]&&(state[5]!=base||state[6]!=capacity)){fault(state+1,16);goto unlock;}
    used=cursor-base;
    state[5]=base;state[6]=capacity;state[4]=used;
    if(used>state[3])state[3]=used;
    ++state[2];
unlock:
    (void)exchange(state,0);
}

/* One private 80-byte record per reviewed device call. Entry and return
 * recorded separately; lock never held across the original call. Same-site
 * recursion/concurrency invalidates attribution. Prefix pointer must be
 * readable for 52 bytes under the reviewed original ABI; no fault handler.
 */
void xbt_device_record(word *state,word phase,const word *params,word result){
    word i;
    if(exchange(state,1)){fault(state+1,1);return;}
    if(status(state+1))goto unlock;
    if(state[18]||state[19]){fault(state+1,4);goto unlock;}
    if(phase==0){
        if(state[2]!=state[3]||state[2]==0xffffffffu||!params||result){
            fault(state+1,2);goto unlock;
        }
        for(i=0;i<13;++i)state[5+i]=params[i];
        state[4]=0;
        ++state[2];
    }else if(phase==1){
        if(params||state[2]==0||state[3]!=state[2]-1){fault(state+1,2);goto unlock;}
        state[4]=result;
        ++state[3];
    }else fault(state+1,4);
unlock:
    (void)exchange(state,0);
}

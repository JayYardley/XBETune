#include "surface_ledger.h"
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

/* Separate mailbox gate, never take the recorder lock from a reader.
 * Header: gate, requested generation, published generation, extent
 * (words), reserved zero. The publication request is atomic; the body
 * and extent are accessed only while holding the mailbox gate.
 * Producer owns recorder lock, uses one mailbox try; a reader can only
 * defer publication, not cause recorder lock contention by itself.
 */
static int mailbox_extent(word words){return words==1029u||words==13u||words==25u||words==55u||words==261u;}
static int mailbox_header(word *m,word words){
    return !m[4]&&(!m[3]||m[3]==words)&&status(m+2)<=status(m+1)&&
        status(m+1)-status(m+2)<=1;
}
word xbt_probe_request(word *m,word words){
    word generation=0,requested;
    if(!m||!mailbox_extent(words)||exchange(m,1))return 0;
    if(!mailbox_header(m,words))goto unlock;
    requested=status(m+1);
    if(requested!=status(m+2)||requested==0xffffffffu)goto unlock;
    m[3]=words;
    generation=requested+1;
    (void)exchange(m+1,generation);
unlock:
    (void)exchange(m,0);return generation;
}
int xbt_probe_read(word *m,word words,word generation,word *out,word out_words){
    word i;int ok=0;
    if(!m||!out||!generation||!mailbox_extent(words)||out_words!=words-5u||exchange(m,1))return 0;
    if(!mailbox_header(m,words)||m[3]!=words||status(m+2)!=generation||status(m+1)!=generation)goto unlock;
    for(i=0;i<out_words;++i)out[i]=m[5+i];
    ok=1;
unlock:
    (void)exchange(m,0);return ok;
}
static void publish_locked(word *state,word state_words,word *m,word words){
    word requested,i;
    if(!m||words!=state_words+5u||!mailbox_extent(words))return;
    /* Cheap no-request fast path. All shared generation words are
     * accessed atomically. No reader ever touches recorder memory. */
    if(status(m+1)==status(m+2)||exchange(m,1))return;
    if(!mailbox_header(m,words)||m[3]!=words)goto unlock;
    requested=status(m+1);
    if(requested==status(m+2))goto unlock;
    /* State word zero is the producer-owned busy lock, not a recorded
     * fault. Normalize it to zero in the immutable published copy.
     * Word one can be set concurrently by a failed recorder writer;
     * sample it atomically after copying the other protected words. */
    m[5]=0;
    for(i=2;i<state_words;++i)m[5+i]=state[i];
    m[6]=status(state+1);
    (void)exchange(m+2,requested);
unlock:
    (void)exchange(m,0);
}

/* Metrics lock is word 1, while word 0 is an atomic entry counter
 * incremented by the wrapper even when another writer holds the gate.
 * Caller holds word 1 throughout; never read an unlocked mutable state. */
void xbt_metrics_publish_locked(word *state,word *m){
    word i,requested;
    if(!state||!m||status(state+1)!=1||status(m+1)==status(m+2)||exchange(m,1))return;
    if(!mailbox_header(m,55)||m[3]!=55)goto unlock;
    requested=status(m+1);if(requested==status(m+2))goto unlock;
    m[5]=status(state);m[6]=0;
    for(i=2;i<50;++i)m[5+i]=state[i];
    (void)exchange(m+2,requested);
unlock:
    (void)exchange(m,0);
}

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
static void xbt_lifetime_ledger_impl(word *state,word ordinal,word pointer,word requested_bytes,word *mailbox,word mailbox_words){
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
    publish_locked(state,1024u,mailbox,mailbox_words);
    (void)exchange(state,0);
}
void xbt_lifetime_ledger(word *state,word ordinal,word pointer,word requested_bytes){xbt_lifetime_ledger_impl(state,ordinal,pointer,requested_bytes,(word*)0,0);}
void xbt_lifetime_ledger_publish(word *state,word ordinal,word pointer,word requested_bytes,word *mailbox,word mailbox_words){xbt_lifetime_ledger_impl(state,ordinal,pointer,requested_bytes,mailbox,mailbox_words);}


/* Arena high-water state: eight words, zero-initialized. Called after
 * original cursor store. No allocation, I/O, kernel calls or resets.
 * Caller provides reviewed pointer-valued root, new cursor and limit.
 * A relocated root or invalid range permanently invalidates this run.
 */
static void xbt_arena_highwater_impl(word *state,word base,word cursor,word limit,word capacity,word *mailbox,word mailbox_words){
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
    publish_locked(state,8u,mailbox,mailbox_words);
    (void)exchange(state,0);
}
void xbt_arena_highwater(word *state,word base,word cursor,word limit,word capacity){xbt_arena_highwater_impl(state,base,cursor,limit,capacity,(word*)0,0);}
void xbt_arena_highwater_publish(word *state,word base,word cursor,word limit,word capacity,word *mailbox,word mailbox_words){xbt_arena_highwater_impl(state,base,cursor,limit,capacity,mailbox,mailbox_words);}


/* One private 80-byte record per reviewed device call. Entry and return
 * recorded separately; lock never held across the original call. Same-site
 * recursion/concurrency invalidates attribution. Prefix pointer must be
 * readable for 52 bytes under the reviewed original ABI; no fault handler.
 */
static void xbt_device_record_impl(word *state,word phase,const word *params,word result,word *mailbox,word mailbox_words){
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
    publish_locked(state,20u,mailbox,mailbox_words);
    (void)exchange(state,0);
}
void xbt_device_record(word *state,word phase,const word *params,word result){xbt_device_record_impl(state,phase,params,result,(word*)0,0);}
void xbt_device_record_publish(word *state,word phase,const word *params,word result,word *mailbox,word mailbox_words){xbt_device_record_impl(state,phase,params,result,mailbox,mailbox_words);}


/* Retained mode has a distinct extent tag and publication sequence.
 * Header words: gate, generation, duplicate generation, tagged extent,
 * sticky lost-publication flag. No consumer requests or recorder lock
 * acquisition. The publisher refuses to silently lose an update. */
#define RETAINED_DEVICE_TAG 0x80000019u
static void retain_device_locked(word *s,word *m){
    word i,g;
    if(exchange(m,1)){fault(m+4,1);return;}
    if(status(m+4))goto done;
    if((m[3]&&m[3]!=RETAINED_DEVICE_TAG)||m[1]!=m[2]||m[1]==0xffffffffu){
        fault(m+4,2);goto done;
    }
    g=m[1]+1;m[3]=RETAINED_DEVICE_TAG;
    m[5]=0;
    for(i=2;i<20;++i)m[5+i]=s[i];
    m[6]=status(s+1);
    m[1]=g;m[2]=g;
done:
    (void)exchange(m,0);
}
void xbt_device_record_retained(word *s,word phase,const word *params,word result,word *m,word words){
    word i;
    if(!s||!m||words!=25)return;
    if(exchange(s,1)){fault(s+1,1);fault(m+4,1);return;}
    if(status(s+1))goto publish;
    /* Keep the first failing completed call permanently visible. A
     * later success must not erase evidence of earlier failure. */
    if(s[3]&&s[2]==s[3]&&(s[4]&0x80000000u))goto done;
    if(s[18]||s[19]){fault(s+1,4);goto publish;}
    if(phase==0){
        if(s[2]!=s[3]||s[2]==0xffffffffu||!params||result){fault(s+1,2);goto publish;}
        /* A changed request at this site is not a constant-parameter
         * experiment. Preserve a sticky fault rather than hiding it. */
        if(s[3])for(i=0;i<13;++i)if(s[5+i]!=params[i]){fault(s+1,16);goto publish;}
        for(i=0;i<13;++i)s[5+i]=params[i];
        s[4]=0;++s[2];
    }else if(phase==1){
        if(params||!s[2]||s[3]!=s[2]-1){fault(s+1,2);goto publish;}
        s[4]=result;++s[3];
    }else fault(s+1,4);
publish:
    retain_device_locked(s,m);
done:
    (void)exchange(s,0);
}
word xbt_probe_read_retained_device(word *m,word after,word *out){
    word i,g=0;
    if(!m||!out||exchange(m,1))return 0;
    if(status(m+4)||m[3]!=RETAINED_DEVICE_TAG||m[1]!=m[2]||m[1]<=after)goto done;
    /* Wait for completion rather than ending a report on an entry
     * publication. Faulted records are still useful evidence. */
    if(!m[6]&&(!m[8]||m[7]!=m[8]))goto done;
    for(i=0;i<20;++i)out[i]=m[5+i];
    if(!status(m+4))g=m[1];
done:
    (void)exchange(m,0);return g;
}

/* Surface ledger: 16-word header and 48 five-word slots.
 * lock,faults,completed events,pending kind/site/object/bytes,
 * creations,failures,release returns,final releases,live count,
 * known nominal live/peak,unknown live/peak. Slot:
 * object,nominal bytes,creation site,creation sequence,reserved.
 * Identity is local outstanding object, never physical allocation.
 */
void xbt_surface_ledger_publish(word *s,word event,word site,word object,word bytes,word result,word *m,word words){
    word i,found=48,empty=48,*row;
    if(!s||!m||words!=261)return;
    if(exchange(s,1)){fault(s+1,1);return;}
    if(status(s+1))goto publish;
    if(event==0){
        if(site||object||bytes||result)fault(s+1,2);
        goto publish;
    }
    if(event==5||event==6){
        if(event==5||s[2]||s[3]||s[11])fault(s+1,4);
        goto publish;
    }
    if(!site||event>4){fault(s+1,2);goto publish;}
    if(event==1||event==3){
        if(s[3]||result||(event==1?(object||bytes>128u*1024u*1024u):(!object||bytes))){
            fault(s+1,2);goto publish;
        }
        if(event==3){
            for(i=0;i<48;++i)if(s[16+5*i]==object){found=i;break;}
            if(found==48){fault(s+1,8);goto publish;}
        }
        s[3]=event;s[4]=site;s[5]=object;s[6]=bytes;
        goto publish;
    }
    if(s[3]!=event-1||s[4]!=site||bytes||s[2]==0xffffffffu){fault(s+1,2);goto publish;}
    if(event==2){
        if(result&0x80000000u){
            if(object||s[8]==0xffffffffu){fault(s+1,2);goto publish;}
            ++s[8];
        }else{
            if(!object){fault(s+1,2);goto publish;}
            for(i=0;i<48;++i){
                row=s+16+5*i;
                if(row[0]==object){fault(s+1,8);goto publish;}
                if(!row[0]&&empty==48)empty=i;
            }
            if(empty==48||s[7]==0xffffffffu||s[11]>=48||
                s[6]>0xffffffffu-s[12]){fault(s+1,16);goto publish;}
            row=s+16+5*empty;row[0]=object;row[1]=s[6];row[2]=site;row[3]=s[2]+1;row[4]=0;
            ++s[7];++s[11];s[12]+=s[6];
            if(!s[6])++s[14];
            if(s[12]>s[13])s[13]=s[12];
            if(s[14]>s[15])s[15]=s[14];
        }
    }else{
        if(object!=s[5]||s[9]==0xffffffffu){fault(s+1,2);goto publish;}
        for(i=0;i<48;++i)if(s[16+5*i]==object){found=i;break;}
        if(found==48){fault(s+1,8);goto publish;}
        row=s+16+5*found;
        if(!result){
            if(!s[11]||s[12]<row[1]||(!row[1]&&!s[14])||s[10]==0xffffffffu){fault(s+1,16);goto publish;}
            --s[11];s[12]-=row[1];if(!row[1])--s[14];++s[10];
            for(i=0;i<5;++i)row[i]=0;
        }
        ++s[9];
    }
    ++s[2];s[3]=s[4]=s[5]=s[6]=0;
publish:
    /* A report requested while an operation is in flight waits for
     * completion. Faulted states are published as invalid evidence. */
    if(!s[3]||status(s+1))publish_locked(s,256u,m,words);
    (void)exchange(s,0);
}

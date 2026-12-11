#include "probe_controller.h"
#include "probe_mailbox.h"
typedef unsigned int word;
typedef char word_is_32[sizeof(word)==4?1:-1];
static word extent(const xbt_controller_probe *p){return p->words&0x7fffffffu;}
static int retained(const xbt_controller_probe *p){return p->kind==4&&p->words==XBT_MAILBOX_RETAINED_DEVICE;}
static int nonzero(const unsigned char *p){word i;unsigned char n=0;for(i=0;i<32;++i)n|=p[i];return n!=0;}
static void copy(unsigned char *d,const unsigned char *s,word n){word i;for(i=0;i<n;++i)d[i]=s[i];}
static word crc(const unsigned char *p,word n){
    word i,k,c=0xffffffffu;for(i=0;i<n;++i){c^=p[i];for(k=0;k<8;++k)c=(c>>1)^((0u-(c&1u))&0xedb88320u);}return ~c;
}
int xbt_controller_init(xbt_probe_controller *c,const xbt_controller_probe *p,word n,
        const unsigned char experiment[32],const unsigned char run[32]){
    word i,j,pk=0,ps=0,counts[6]={0,0,0,0,0,0},at=22;
    if(!c||!p||!experiment||!run||!n||n>XBT_CONTROLLER_ROWS||!nonzero(experiment)||!nonzero(run))return 0;
    /* Caller provides a fresh zeroed controller; reject accidental reuse. */
    if(c->count||c->sequence||c->active||c->ready)return 0;
    for(i=0;i<n;++i){
        word k=p[i].kind,extent,limit;
        if(k==1){extent=55;limit=1;}
        else if(k==2){extent=1029;limit=1;}
        else if(k==3){extent=13;limit=4;}
        else if(k==4){extent=25;limit=16;}
        else if(k==5){extent=261;limit=1;}
        else return 0;
        if(!p[i].mailbox||(p[i].words!=extent&&!retained(p+i))||++counts[k]>limit||
            ((k<=2||k==5)?p[i].site!=0:p[i].site==0)||k<pk||(k==pk&&p[i].site<=ps))return 0;
        if(k==3){if(!p[i].capacity||(p[i].capacity&4095)||p[i].capacity>128u*1024u*1024u)return 0;}
        else if(p[i].capacity)return 0;
        for(j=0;j<i;++j)if(p[j].mailbox==p[i].mailbox)return 0;
        pk=k;ps=p[i].site;at+=6+extent-5;
    }
    if(at+1>XBT_CONTROLLER_MAX_WORDS)return 0;
    at=22;
    for(i=0;i<n;++i){
        c->probes[i]=p[i];c->pending[i]=0;c->current[i]=0;c->offset[i]=at;
        at+=6+(p[i].words&0x7fffffffu)-5;
    }
    copy(c->experiment,experiment,32);copy(c->run,run,32);
    c->count=n;c->output_words=at+1;return 1;
}
int xbt_controller_begin(xbt_probe_controller *c,word enabled,word ticks,word *out,word words){
    word i;
    if(!c||enabled!=1||!c->count||c->count>XBT_CONTROLLER_ROWS||c->active||
        !ticks||ticks>4096||!out||words<c->output_words||c->output_words>XBT_CONTROLLER_MAX_WORDS||c->sequence==0xffffffffu)return 0;
    c->ready=0;c->output=out;c->cursor=0;c->ticks=0;c->limit=ticks;++c->sequence;
    for(i=0;i<c->output_words;++i)out[i]=0;
    out[0]=0x32524258u; /* XBR2 */
    out[1]=2;out[2]=c->output_words*4;out[3]=c->count;out[4]=c->sequence;
    copy((unsigned char *)(out+6),c->experiment,32);copy((unsigned char *)(out+14),c->run,32);
    for(i=0;i<c->count;++i){
        const xbt_controller_probe *p=c->probes+i;word *r=out+c->offset[i];
        c->current[i]=0; /* old pending generation deliberately retained */
        r[0]=p->kind;r[1]=p->site;r[2]=(extent(p)-5)*4;r[3]=p->capacity;
    }
    c->active=1;return 1;
}
static word complete(xbt_probe_controller *c){
    word i,j;
    for(i=0;i<c->count;++i){
        word *r=c->output+c->offset[i];
        if(!r[4]){
            /* An outstanding request is not a publication. No stale bytes. */
            r[5]=0;for(j=0;j<extent(c->probes+i)-5;++j)r[6+j]=0;
        }
    }
    c->output[c->output_words-1]=crc((const unsigned char *)c->output,(c->output_words-1)*4);
    c->active=0;c->ready=1;return 2;
}
word xbt_controller_tick(xbt_probe_controller *c,word finish){
    word i,j,all=1,*r;const xbt_controller_probe *p;
    if(!c||!c->active)return c&&c->ready?2:0;
    if(finish)return complete(c);
    i=c->cursor;p=c->probes+i;r=c->output+c->offset[i];
    if(!r[4]){
        if(retained(p)){
            word g=xbt_probe_read_retained_device(p->mailbox,c->pending[i],r+6);
            if(g){r[4]=1;r[5]=g;c->pending[i]=g;}
        }else if(!c->pending[i]){
            c->pending[i]=xbt_probe_request(p->mailbox,p->words);
            c->current[i]=c->pending[i];
        }else if(xbt_probe_read(p->mailbox,p->words,c->pending[i],r+6,extent(p)-5)){
            if(c->pending[i]==c->current[i]){r[4]=1;r[5]=c->pending[i];}
            else for(j=0;j<extent(p)-5;++j)r[6+j]=0; /* discard old generation */
            c->pending[i]=0;
        }
    }
    c->cursor=(i+1==c->count)?0:i+1;++c->ticks;
    for(j=0;j<c->count;++j)if(!c->output[c->offset[j]+4]){all=0;break;}
    if(all||c->ticks>=c->limit)return complete(c);
    return 1;
}

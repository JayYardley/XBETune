#include "probe_report.h"
typedef unsigned int word;
typedef char word_is_32[sizeof(word)==4?1:-1];
static void put(unsigned char *b,word v){word i;for(i=0;i<4;++i)b[i]=(unsigned char)(v>>(8*i));}
static void copy(unsigned char *dst,const unsigned char *src,word n){word i;for(i=0;i<n;++i)dst[i]=src[i];}
static int nonzero(const unsigned char *p){word i;unsigned char n=0;for(i=0;i<32;++i)n|=p[i];return n!=0;}
static word crc(const unsigned char *p,word n){
    word i,k,c=0xffffffffu;for(i=0;i<n;++i){c^=p[i];for(k=0;k<8;++k)c=(c>>1)^((0u-(c&1u))&0xedb88320u);}return ~c;
}
unsigned int xbt_probe_pack(unsigned char *out,word cap,const unsigned char experiment[32],const unsigned char run[32],
        word sequence,const xbt_probe_input *rows,word count){
    word i,at,n=88+4,pk=0,ps=0,counts[5]={0,0,0,0,0};
    if(!out||!experiment||!run||!rows||!count||count>XBT_PROBE_MAX_ROWS||!sequence||!nonzero(experiment)||!nonzero(run))return 0;
    for(i=0;i<count;++i){
        const xbt_probe_input *r=rows+i;word k=r->kind,bytes=0,limit=0;
        if(k==1){bytes=200;limit=1;}
        else if(k==2){bytes=4096;limit=1;}
        else if(k==3){bytes=32;limit=4;}
        else if(k==4){bytes=80;limit=16;}
        else return 0;
        if(r->bytes!=bytes||!r->first||!r->second||++counts[k]>limit||
            (k<=2?r->site!=0:r->site==0)||(k<pk)||(k==pk&&r->site<=ps))return 0;
        if(k==3){if(!r->capacity||(r->capacity&4095)||r->capacity>128u*1024u*1024u)return 0;}
        else if(r->capacity)return 0;
        pk=k;ps=r->site;n+=16+2*bytes;
    }
    if(n>cap||n>XBT_PROBE_MAX_BYTES)return 0;
    out[0]='X';out[1]='B';out[2]='R';out[3]='1';
    put(out+4,1);put(out+8,n);put(out+12,count);put(out+16,sequence);put(out+20,0);
    copy(out+24,experiment,32);copy(out+56,run,32);at=88;
    for(i=0;i<count;++i){
        const xbt_probe_input *r=rows+i;
        put(out+at,r->kind);put(out+at+4,r->site);put(out+at+8,r->bytes);put(out+at+12,r->capacity);at+=16;
        copy(out+at,r->first,r->bytes);at+=r->bytes;copy(out+at,r->second,r->bytes);at+=r->bytes;
    }
    put(out+at,crc(out,at));return n;
}

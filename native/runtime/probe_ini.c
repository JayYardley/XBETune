#include "probe_ini.h"
typedef unsigned int word;
extern int xbt_ini_u32(const char *,word,const char *,const char *,word,word,word *);
extern int xbt_resolve_ini(const unsigned char *,word,const char *,word,char *,word);
#if defined(_MSC_VER)
#include <intrin.h>
static word load_word(word *p){return (word)_InterlockedOr((volatile long*)p,0);}
static void store_word(word *p,word v){(void)_InterlockedExchange((volatile long*)p,(long)v);}
static int claim(word *p){return _InterlockedCompareExchange((volatile long*)p,1,0)==0;}
#else
static word load_word(word *p){return __atomic_load_n(p,__ATOMIC_ACQUIRE);}
static void store_word(word *p,word v){__atomic_store_n(p,v,__ATOMIC_RELEASE);}
static int claim(word *p){word old=0;return __atomic_compare_exchange_n(p,&old,1,0,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED);}
#endif
static word le16(const unsigned char *p){return (word)p[0]|((word)p[1]<<8);}
static word checksum(const char *p,word n){
    word i,k,c=0xffffffffu;for(i=0;i<n;++i){c^=(unsigned char)p[i];for(k=0;k<8;++k)c=(c>>1)^((0u-(c&1u))&0xedb88320u);}return ~c;
}
static word read_gate(xbt_ini_delivery_state *d,char *buf,const xbt_file_string *image,
        xbt_file_open open,xbt_file_read read,xbt_file_close close,const unsigned char *blob,word len){
    enum {PATH=2049,SCRATCH=6100-PATH};
    char *data=buf+PATH;
    xbt_file_string name;xbt_file_object obj;xbt_file_io io;xbt_file_offset pos;
    void *handle=0;word n=0,count=0,i,status,ok=0,value=0,calls=0;
    if(!image||!image->buffer||!image->length||image->length>image->capacity||image->length>2048||
        !open||!read||!close||!blob||len<15||len>4096||d->reserved)return 4;
    if(!xbt_resolve_ini(blob,len,image->buffer,image->length,buf,PATH)||buf[0]!='\\')return 4;
    while(n<PATH&&buf[n])++n;
    if(n>=PATH)return 4;
    name.length=(unsigned short)n;name.capacity=(unsigned short)(n+1);name.buffer=buf;
    obj.root=0;obj.name=&name;obj.attributes=0x40;
    io.status=io.info=0;
    status=open(&handle,0x00100001u,&obj,&io,1,0x60);
    if(status||!handle)return 4;
    while(count<SCRATCH&&calls++<64){
        io.status=io.info=0;pos.lo=count;pos.hi=0;
        status=read(handle,0,0,0,&io,data+count,SCRATCH-count,&pos);
        if(status==0xc0000011u||(status==0&&!io.status&&!io.info)){ok=count!=0;break;}
        if(status||io.status||io.info>SCRATCH-count)break;
        count+=io.info;
    }
    if(close(handle))ok=0;
    if(ok){
        const char *section=(const char *)blob+14+le16(blob+6)+le16(blob+8);
        d->bytes=count;d->crc=checksum(data,count);
        ok=xbt_ini_u32(data,count,section,"diagnostic_logging",0,1,&value);
    }
    for(i=0;i<6100;++i)buf[i]=0;
    return ok?(value?2u:3u):4u;
}
void xbt_probe_drive_ini(xbt_driver_state *s,const xbt_driver_config *c,word *out,
        xbt_ini_delivery_state *d,xbt_file_create create,xbt_file_write write,xbt_file_flush flush,
        xbt_file_close close,xbt_file_irql irql,const xbt_file_string *image,
        xbt_file_open open,xbt_file_read read,const unsigned char *blob,word len){
    word gate;
    if(!s||!c||!out||!d||c->enabled!=1)return;
    gate=load_word(&d->gate);
    if(!gate){
        if(!irql||irql()!=0||!claim(&d->gate))return;
        gate=read_gate(d,(char*)out,image,open,read,close,blob,len);
        store_word(&d->gate,gate);
    }
    if(gate==2)xbt_probe_drive_file(s,c,out,&d->delivery,create,write,flush,close,irql);
}

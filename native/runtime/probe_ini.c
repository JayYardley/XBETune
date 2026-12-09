#include "probe_ini.h"
typedef unsigned int word;
extern int xbt_ini_scan_line(const char *,word,const char *,const char *,word,word,word *,word);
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
static word read_gate(xbt_ini_delivery_state *d,char *buf,const xbt_file_string *image,
        xbt_file_open open,xbt_file_read read,xbt_file_close close,const unsigned char *blob,word len){
    enum {PATH=2049,LINE=4096,CHUNK=512,MAX_FILE=256*1024,MAX_READS=4096};
    char *chunk=buf+LINE;const char *section;
    xbt_file_string name;xbt_file_object obj;xbt_file_io io;xbt_file_offset pos;
    void *handle=0;word n=0,count=0,i,j,status,ok=0,calls=0,line_len=0,bad=0,crc=0xffffffffu,state[4]={0,0,0,0};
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
    /* NtOpenFile has consumed the pathname before returning. Reuse the
     * buffer as line storage + I/O chunk, never concurrently. */
    section=(const char *)blob+14+le16(blob+6)+le16(blob+8);
    while(calls++<MAX_READS){
        word want=MAX_FILE+1u-count;
        if(want>CHUNK)want=CHUNK;
        if(!want)break;
        io.status=io.info=0;pos.lo=count;pos.hi=0;
        status=read(handle,0,0,0,&io,chunk,want,&pos);
        if(status==0xc0000011u||(status==0&&!io.status&&!io.info)){
            ok=count!=0&&count<=MAX_FILE&&io.info==0;break;
        }
        if(status||io.status||io.info>want)break;
        n=io.info;
        for(i=0;i<n;++i){
            unsigned char ch=(unsigned char)chunk[i];
            crc^=ch;for(j=0;j<8;++j)crc=(crc>>1)^((0u-(crc&1u))&0xedb88320u);
            if(bad)continue;
            if(ch=='\n'){
                if(!xbt_ini_scan_line(buf,line_len,section,"diagnostic_logging",0,1,state,1))bad=1;
                line_len=0;
            }else if(line_len>=LINE)bad=1;
            else buf[line_len++]=(char)ch;
        }
        count+=n;
    }
    if(close(handle))ok=0;
    if(ok){
        d->bytes=count;d->crc=~crc;
        if(line_len&&!bad&&!xbt_ini_scan_line(buf,line_len,section,"diagnostic_logging",0,1,state,0))bad=1;
        ok=!bad&&state[0]==1&&state[2]==1;
    }
    for(i=0;i<6100;++i)buf[i]=0;
    return ok?(state[3]?2u:3u):4u;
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

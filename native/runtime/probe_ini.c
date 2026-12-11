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
static int whitespace(char c){return c==' '||c=='\t'||c=='\r';}
static int nibble(char c){
    if(c>='0'&&c<='9')return c-'0';
    if(c>='a'&&c<='f')return c-'a'+10;
    if(c>='A'&&c<='F')return c-'A'+10;
    return -1;
}
/* The shared line scanner already validates the entire line and sets
 * the active section. Only the exact additional key is interpreted here. */
static int run_line(const char *p,word n,word active,word *seen,unsigned char *run){
    static const char key[]="diagnostic_run_id";
    word a=0,b=n,k,i,end;unsigned char nonzero=0;
    if(!active)return 1;
    while(a<b&&whitespace(p[a]))++a;
    while(b>a&&whitespace(p[b-1]))--b;
    if(a==b||p[a]=='['||p[a]==';'||p[a]=='#')return 1;
    k=a;while(k<b&&p[k]!='=')++k;
    end=k;while(end>a&&whitespace(p[end-1]))--end;
    if(end-a!=sizeof(key)-1)return 1;
    for(i=0;i<sizeof(key)-1;++i)if(p[a+i]!=key[i])return 1;
    if(++*seen!=1||k==b)return 0;
    ++k;while(k<b&&whitespace(p[k]))++k;
    if(b-k!=64)return 0;
    for(i=0;i<32;++i){
        int hi=nibble(p[k+i*2]),lo=nibble(p[k+i*2+1]);
        if(hi<0||lo<0)return 0;
        run[i]=(unsigned char)((hi<<4)|lo);
        if(i<16)nonzero|=run[i];
    }
    return nonzero!=0;
}
static int scan(const char *p,word n,const char *section,word *state,word terminated,word *seen,unsigned char *run){
    return xbt_ini_scan_line(p,n,section,"diagnostic_logging",0,1,state,terminated)&&
        (!run||run_line(p,n,state[1],seen,run));
}
static word read_gate(xbt_ini_delivery_state *d,char *buf,const xbt_file_string *image,
        xbt_file_open open,xbt_file_read read,xbt_file_close close,const unsigned char *blob,word len,unsigned char *run){
    enum {PATH=2049,LINE=4096,CHUNK=512,MAX_FILE=256*1024,MAX_READS=4096};
    char *chunk=buf+LINE;const char *section;
    xbt_file_string name;xbt_file_object obj;xbt_file_io io;xbt_file_offset pos;
    void *handle=0;word n=0,count=0,i,j,status,ok=0,calls=0,line_len=0,bad=0,crc=0xffffffffu,state[4]={0,0,0,0},seen_run=0;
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
                if(!scan(buf,line_len,section,state,1,&seen_run,run))bad=1;
                line_len=0;
            }else if(line_len>=LINE)bad=1;
            else buf[line_len++]=(char)ch;
        }
        count+=n;
    }
    if(close(handle))ok=0;
    if(ok){
        d->bytes=count;d->crc=~crc;
        if(line_len&&!bad&&!scan(buf,line_len,section,state,0,&seen_run,run))bad=1;
        ok=!bad&&state[0]==1&&state[2]==1&&(!run||!state[3]||seen_run==1);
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
        gate=read_gate(d,(char*)out,image,open,read,close,blob,len,0);
        store_word(&d->gate,gate);
    }
    if(gate==2)xbt_probe_drive_file(s,c,out,&d->delivery,create,write,flush,close,irql);
}

#if defined(__i386__)
typedef char reusable_state_size[sizeof(xbt_reusable_delivery_state)==532?1:-1];
#endif
void xbt_probe_drive_run(xbt_driver_state *s,const xbt_driver_config *c,word *out,
        xbt_reusable_delivery_state *r,xbt_file_create create,xbt_file_write write,xbt_file_flush flush,
        xbt_file_close close,xbt_file_irql irql,const xbt_file_string *image,
        xbt_file_open open,xbt_file_read read,const unsigned char *blob,word len){
    word gate,i;unsigned char *dst;const unsigned char *src;
    if(!s||!c||!out||!r||c->enabled!=1)return;
    gate=load_word(&r->ini.gate);
    if(!gate){
        if(!irql||irql()!=0||!claim(&r->ini.gate))return;
        /* Immutable template has a zero run ID. Only this privately
         * owned effective copy will be used after the gate publishes. */
        dst=(unsigned char*)&r->effective;src=(const unsigned char*)c;
        for(i=0;i<sizeof(r->effective);++i)dst[i]=src[i];
        for(i=0;i<32;++i)if(c->run[i]){store_word(&r->ini.gate,4);return;}
        gate=read_gate(&r->ini,(char*)out,image,open,read,close,blob,len,r->effective.run);
        store_word(&r->ini.gate,gate);
    }
    if(gate==2)xbt_probe_drive_file(s,&r->effective,out,&r->ini.delivery,create,write,flush,close,irql);
}

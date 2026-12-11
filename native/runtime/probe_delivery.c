#include "probe_delivery.h"
typedef unsigned int word;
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
static word crc(const unsigned char *p,word n){
    word i,k,c=0xffffffffu;for(i=0;i<n;++i){c^=p[i];for(k=0;k<8;++k)c=(c>>1)^((0u-(c&1u))&0xedb88320u);}return ~c;
}
void xbt_probe_drive_file(xbt_driver_state *s,const xbt_driver_config *c,word *out,
        xbt_delivery_state *d,xbt_file_create create,xbt_file_write write,xbt_file_flush flush,
        xbt_file_close close,xbt_file_irql irql){
    static const char prefix[]="\\Device\\Harddisk0\\Partition1\\XBT-";
    static const char digits[]="0123456789ABCDEF";
    char path[80];word i,n=0,bytes,status,ok=0,stage=5,result=0,close_status;
    xbt_file_string name;xbt_file_object obj;xbt_file_io io;xbt_file_offset pos={0,0};
    void *handle=0;
    if(!s||!c||!out||!d||c->enabled!=1||load_word(&d->status))return;
    xbt_probe_drive(s,c,out);
    if(load_word(&s->status)!=2||!create||!write||!flush||!close||!irql||irql()!=0)return;
    if(!claim(&d->status))return;
    /* Ready is a release-published immutable controller output. */
    bytes=out[2];
    if(out[0]!=0x32524258u||out[1]!=2||bytes<92||bytes>6100||bytes%4||
        bytes!=s->controller.output_words*4||out[4]!=1||out[5]||
        crc((const unsigned char*)out,bytes-4)!=out[bytes/4-1])goto done;
    for(i=0;i<32;++i)if(((const unsigned char*)out)[24+i]!=c->experiment[i]||
        ((const unsigned char*)out)[56+i]!=c->run[i])goto done;
    for(i=0;i<sizeof(prefix)-1;++i)path[n++]=prefix[i];
    for(i=0;i<16;++i){unsigned char v=c->run[i];path[n++]=digits[v>>4];path[n++]=digits[v&15];}
    path[n++]='.';path[n++]='X';path[n++]='B';path[n++]='R';path[n]=0;
    name.length=(unsigned short)n;name.capacity=(unsigned short)(n+1);name.buffer=path;
    obj.root=0;obj.name=&name;obj.attributes=0x40;
    io.status=io.info=0;stage=1;
    /* FILE_CREATE=2: fail if already exists. No overwrite or append. */
    status=create(&handle,0x00100002u,&obj,&io,0,0x80,0,2,0x60);
    if(status||!handle){result=status;goto done;}
    if(io.status||io.info!=2){result=io.status;goto closing;}
    stage=2;io.status=io.info=0;
    status=write(handle,0,0,0,&io,out,bytes,&pos);
    if(status||io.status||io.info!=bytes){result=status?status:io.status;goto closing;}
    d->bytes=bytes;stage=3;io.status=io.info=0;
    status=flush(handle,&io);
    if(status||io.status){result=status?status:io.status;goto closing;}
    ok=1;
closing:
    close_status=close(handle);
    if(close_status&&ok){stage=4;result=close_status;ok=0;}
done:
    d->stage=stage;d->result=result;store_word(&d->status,ok?2:3);
}

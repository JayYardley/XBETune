/*
 * Freestanding runtime parser core. No libc, dynamic memory or I/O.
 * This is NOT yet an Xbox hook: caller must provide a bounded file
 * buffer, exact baked section and a known safe default.
 * Returns 1 only on an unambiguous in-range unsigned value.
 * On any error, leaves *out unchanged.
 */
typedef unsigned int u32;
#define MAX_INI (256u*1024u)
#define MAX_LINE 4096u
#define MAX_SECTION 2048u

static int eq(const char *a,u32 n,const char *b,u32 m) {
    u32 i;
    if(n!=m) return 0;
    for(i=0;i<n;i++) if(a[i]!=b[i]) return 0;
    return 1;
}
static u32 length(const char *s,u32 max) {
    u32 i;
    for(i=0;i<max;i++) if(!s[i]) return i;
    return max;
}
static int space(char c) { return c==' ' || c=='\t' || c=='\r'; }

/* Shared strict line parser. The four caller-owned words are seen
 * section count, active section, found key count, value. Zero once;
 * discard the state after any refusal. Line has no LF; CR is permitted
 * only as the final byte when followed by LF. Streaming and buffered
 * readers both use this parser. */
int xbt_ini_scan_line(const char *data,u32 len,const char *section,const char *key,
                      u32 minimum,u32 maximum,u32 *state,u32 terminated) {
    u32 sn,kn,a=0,b=len,k,e,n=0,i;
    if(!data || !section || !key || !state || len>MAX_LINE || minimum>maximum || terminated>1)return 0;
    sn=length(section,MAX_SECTION+1);kn=length(key,129);
    if(!sn || sn>MAX_SECTION || !kn || kn>128)return 0;
    for(i=0;i<len;i++){
        unsigned char ch=(unsigned char)data[i];
        if(!ch || (ch<32 && ch!='\t' && ch!='\r') || ch>126)return 0;
        if(ch=='\r' && (!terminated || i+1!=len))return 0;
    }
    while(a<b && space(data[a]))a++;
    while(b>a && space(data[b-1]))b--;
    if(a==b || data[a]=='#' || data[a]==';')return 1;
    if(data[a]=='['){
        if(b-a<3 || data[b-1]!=']')return 0;
        state[1]=(u32)eq(data+a+1,b-a-2,section,sn);
        if(state[1] && ++state[0]>1)return 0;
        return 1;
    }
    if(!state[1])return 1;
    k=a;while(k<b && data[k]!='=')k++;
    if(k==b)return 0;
    e=k;while(e>a && space(data[e-1]))e--;
    if(!eq(data+a,e-a,key,kn))return 1;
    if(++state[2]>1)return 0;
    k++;while(k<b && space(data[k]))k++;
    if(k==b || b-k>10)return 0;
    for(;k<b;k++){
        u32 d;
        if(data[k]<'0' || data[k]>'9')return 0;
        d=(u32)(data[k]-'0');
        if(n>429496729u || (n==429496729u && d>5u))return 0;
        n=n*10u+d;
    }
    if(n<minimum || n>maximum)return 0;
    state[3]=n;return 1;
}
int xbt_ini_u32(const char *data,u32 len,const char *section,const char *key,
                u32 minimum,u32 maximum,u32 *out) {
    u32 i=0,state[4]={0,0,0,0};
    if(!data || !section || !key || !out || !len || len>MAX_INI || minimum>maximum)return 0;
    while(i<len){
        u32 a=i;
        while(i<len && data[i]!='\n'){
            if(i-a>=MAX_LINE)return 0;
            i++;
        }
        if(!xbt_ini_scan_line(data+a,i-a,section,key,minimum,maximum,state,i<len))return 0;
        if(i<len)i++;
    }
    if(state[0]!=1 || state[2]!=1)return 0;
    *out=state[3];return 1;
}


/* Resolve the shared INI from a verified absolute loaded-image name.
 * Descriptor v1: XBTC, version, three little-endian lengths, then
 * NUL-terminated relative XBE path, relative INI, stable section.
 * ASCII Xbox paths only; fail closed for unsupported encodings.
 * No output writes before complete validation.
 */
static u32 le16(const unsigned char *p) { return (u32)p[0]|((u32)p[1]<<8); }
static char lower(char c) { return c>='A' && c<='Z' ? (char)(c+32) : c; }
static int ieq(const char *a,const char *b,u32 n) {
    u32 i;
    for(i=0;i<n;i++) if(lower(a[i])!=lower(b[i]))return 0;
    return 1;
}
static int path_parts(const char *s,u32 n) {
    u32 i=0,start=0;
    if(!n)return 0;
    for(i=0;i<=n;i++) {
        if(i==n || s[i]=='\\') {
            u32 size=i-start;
            if(!size || (size==1 && s[start]=='.') ||
               (size==2 && s[start]=='.' && s[start+1]=='.'))return 0;
            start=i+1;
        } else {
            unsigned char c=(unsigned char)s[i];
            if(c<32 || c>126 || c==':' || c=='/' || c=='<' || c=='>' ||
               c=='"' || c=='|' || c=='?' || c=='*')return 0;
        }
    }
    return 1;
}
static u32 root_prefix(const char *s,u32 n) {
    u32 i;
    if(n>=3 && lower(s[0])>='a' && lower(s[0])<='z' && s[1]==':' && s[2]=='\\')return 3;
    if(n>=15 && ieq(s,"\\Device\\CdRom0\\",15))return 15;
    if(n>27 && ieq(s,"\\Device\\Harddisk0\\Partition",27)) {
        i=27;
        while(i<n && s[i]>='0' && s[i]<='9')i++;
        if(i>27 && i<n && s[i]=='\\')return i+1;
    }
    return 0;
}
int xbt_resolve_ini(const unsigned char *blob,u32 blob_len,const char *loaded,u32 loaded_len,
                    char *out,u32 out_capacity) {
    u32 pn,rn,sn,root,start,i,depth=0,offset=0,nn;
    const char *path,*rel,*name,*section;
    if(!blob || !loaded || !out || blob_len<15 || loaded_len>2048 || !loaded_len ||
       !eq((const char*)blob,4,"XBTC",4) || le16(blob+4)!=1)return 0;
    pn=le16(blob+6);rn=le16(blob+8);sn=le16(blob+10);
    if(!pn || pn>1024 || !rn || rn>1024 || !sn || sn>2048 ||
       blob_len!=15+pn+rn+sn)return 0;
    path=(const char*)blob+12;rel=path+pn+1;section=rel+rn+1;
    if(path[pn] || rel[rn] || section[sn] || !path_parts(path,pn))return 0;
    if(pn<4 || !ieq(path+pn-4,".xbe",4))return 0;
    for(i=0;i<sn;i++) if((unsigned char)section[i]<32 || (unsigned char)section[i]>126)return 0;
    if(sn<8 || !eq(section,8,"runtime:",8))return 0;
    for(i=0;i<pn;i++)if(path[i]=='\\')depth++;
    for(i=0;i<depth;i++) {
        if(offset+3>rn || !eq(rel+offset,3,"..\\",3))return 0;
        offset+=3;
    }
    name=rel+offset;nn=rn-offset;
    if(nn<11 || nn>16 || !eq(name,7,"xbetune",7) ||
       !eq(name+nn-4,4,".ini",4))return 0;
    if(nn!=11) {
        if(nn<13 || name[7]!='-' || name[8]<'1' || name[8]>'9')return 0;
        for(i=9;i<nn-4;i++)if(name[i]<'0' || name[i]>'9')return 0;
    }
    root=root_prefix(loaded,loaded_len);
    if(!root || loaded_len<root+pn || !path_parts(loaded+root,loaded_len-root))return 0;
    start=loaded_len-pn;
    if(start<root || (start>root && loaded[start-1]!='\\') || !ieq(loaded+start,path,pn))return 0;
    if(start+nn+1>out_capacity)return 0;
    for(i=0;i<start;i++)out[i]=loaded[i];
    for(i=0;i<nn;i++)out[start+i]=name[i];
    out[start+nn]=0;
    return 1;
}


/* Xbox ABI adapter. The caller supplies the *resolved values* of existing
 * kernel thunk slots, not the addresses of the slots. No fixed kernel VAs.
 * The scratch buffer is caller-owned; no allocation or writes to the disc.
 * Only call at a proven passive-level initialization site, once per XBE.
 */
#if defined(__i386__)
#define XBT_STDCALL __attribute__((stdcall))
#else
#define XBT_STDCALL
#endif
typedef struct { unsigned short len,capacity; const char *buffer; } xbt_string;
typedef struct { void *root; xbt_string *name; u32 attributes; } xbt_object;
typedef struct { u32 status; unsigned long information; } xbt_io;
typedef struct { u32 lo,hi; } xbt_large;
typedef u32 (XBT_STDCALL *xbt_open)(void **,u32,xbt_object *,xbt_io *,u32,u32);
typedef u32 (XBT_STDCALL *xbt_read)(void *,void *,void *,void *,xbt_io *,void *,u32,xbt_large *);
typedef u32 (XBT_STDCALL *xbt_close)(void *);
typedef unsigned char (XBT_STDCALL *xbt_irql)(void);
typedef struct { const xbt_string *image; xbt_open open; xbt_read read; xbt_close close; xbt_irql irql; } xbt_kernel;

/* Read the complete shared INI into caller-owned storage. No writes to the game.
 * Read a bounded complete file, require an explicit EOF after the data,
 * reject partial reads that cannot establish EOF, and always close handles.
 * Scratch must be MAX_INI+1 bytes or less; no large stack allocation.
 */
static u32 xbt_read_ini(const xbt_kernel *k,const unsigned char *blob,u32 blob_len,
                     char *path,u32 path_capacity,char *scratch,u32 scratch_capacity) {
    xbt_string name;
    xbt_object obj;
    xbt_io io;
    xbt_large pos;
    void *handle=0;
    u32 count=0,n,status,close_status,ok=0;
    if(!k || !k->image || !k->open || !k->read || !k->close || !k->irql ||
       !path || !scratch || scratch_capacity<2 || scratch_capacity>MAX_INI+1 ||
       path_capacity<2 || path_capacity>2049 || k->irql()!=0)return 0;
    if(!k->image->buffer || !k->image->len || k->image->len>k->image->capacity ||
       k->image->len>2048)return 0;
    if(!xbt_resolve_ini(blob,blob_len,k->image->buffer,k->image->len,path,path_capacity))return 0;
    /* NtOpenFile requires native object paths. Drive-letter paths are
       accepted by the general resolver but not by this native adapter. */
    if(path[0]!='\\')return 0;
    n=length(path,path_capacity);
    if(n>=path_capacity)return 0;
    name.len=(unsigned short)n;name.capacity=(unsigned short)(n+1);name.buffer=path;
    obj.root=0;obj.name=&name;obj.attributes=0x40u;
    io.status=0;io.information=0;
    status=k->open(&handle,0x00100001u,&obj,&io,1u,0x60u);
    if(status!=0 || !handle)return 0;
    while(count<scratch_capacity) {
        pos.lo=count;pos.hi=0;io.status=0;io.information=0;
        status=k->read(handle,0,0,0,&io,scratch+count,scratch_capacity-count,&pos);
        if(status==0xc0000011u || (status==0 && io.status==0 && io.information==0)) {
            if(count && count<=MAX_INI)ok=1;
            break;
        }
        if(status!=0 || io.status!=0 || io.information>scratch_capacity-count)break;
        count+=(u32)io.information;
    }
    close_status=k->close(handle);
    if(ok && close_status==0)return count;
    return 0;
}

static const char *xbt_section(const unsigned char *blob) {
    return (const char*)blob+12+le16(blob+6)+1+le16(blob+8)+1;
}

int xbt_load_enabled(const xbt_kernel *k,const unsigned char *blob,u32 blob_len,
                     char *path,u32 path_capacity,char *scratch,u32 scratch_capacity,u32 *out) {
    u32 count;
    if(!out)return 0;
    count=xbt_read_ini(k,blob,blob_len,path,path_capacity,scratch,scratch_capacity);
    if(!count)return 0;
    return xbt_ini_u32(scratch,count,xbt_section(blob),"enabled",0,1,out);
}

/* Declared hardware only. This cannot change or measure clocks, RAM,
 * frame pacing or fan settings. All fields validated before publication.
 * Caller must supply a verified descriptor for its own hardware-profile
 * identity and independently validate any actual consumer of these values.
 */
typedef struct { u32 cpu_hz,ram_mb,gpu_hz,timing_mode; } xbt_hardware;
#define XBT_STOCK_CPU_HZ 733333333u
#define XBT_STOCK_GPU_HZ 233000000u
#define XBT_STOCK_RAM_MB 64u

void xbt_stock_hardware(xbt_hardware *out) {
    if(!out)return;
    out->cpu_hz=XBT_STOCK_CPU_HZ;out->ram_mb=XBT_STOCK_RAM_MB;
    out->gpu_hz=XBT_STOCK_GPU_HZ;out->timing_mode=0;
}
int xbt_parse_hardware(const char *data,u32 len,const char *section,xbt_hardware *out) {
    xbt_hardware v;
    if(!out || !xbt_ini_u32(data,len,section,"cpu_hz",0,2000000000u,&v.cpu_hz) ||
       !xbt_ini_u32(data,len,section,"ram_mb",0,256u,&v.ram_mb) ||
       !xbt_ini_u32(data,len,section,"gpu_hz",0,1000000000u,&v.gpu_hz) ||
       !xbt_ini_u32(data,len,section,"timing_mode",0,2u,&v.timing_mode))return 0;
    if((v.cpu_hz && v.cpu_hz<100000000u) ||
       (v.ram_mb && v.ram_mb!=64 && v.ram_mb!=128 && v.ram_mb!=256) ||
       (v.gpu_hz && v.gpu_hz<100000000u) ||
       (v.timing_mode==1 && !v.cpu_hz))return 0;
    *out=v;
    return 1;
}
int xbt_load_hardware(const xbt_kernel *k,const unsigned char *blob,u32 blob_len,
                      char *path,u32 path_capacity,char *scratch,u32 scratch_capacity,xbt_hardware *out) {
    u32 count;
    xbt_hardware v;
    if(!out)return 0;
    /* A failure returns the nominal stock profile, never a stale
     * previous upgraded declaration. Return 0 identifies fallback.
     * This does not assert the hardware was detected or change clocks. */
    xbt_stock_hardware(out);
    count=xbt_read_ini(k,blob,blob_len,path,path_capacity,scratch,scratch_capacity);
    if(!count || !xbt_parse_hardware(scratch,count,xbt_section(blob),&v))return 0;
    if(!v.cpu_hz)v.cpu_hz=XBT_STOCK_CPU_HZ;
    if(!v.ram_mb)v.ram_mb=XBT_STOCK_RAM_MB;
    if(!v.gpu_hz)v.gpu_hz=XBT_STOCK_GPU_HZ;
    *out=v;
    return 1;
}


/* Only for an independently reviewed CPU-cycle-to-time divisor in Hz.
 * Preserve original game behavior for mode 0, mode 2, or any invalid
 * or missing profile. Not a physical frequency measurement or command.
 */
int xbt_load_timing_hz(const xbt_kernel *k,const unsigned char *blob,u32 blob_len,
                       char *path,u32 path_capacity,char *scratch,u32 scratch_capacity,u32 *out) {
    xbt_hardware v;
    if(!out || !xbt_load_hardware(k,blob,blob_len,path,path_capacity,scratch,scratch_capacity,&v) ||
       v.timing_mode!=1)return 0;
    *out=v.cpu_hz;
    return 1;
}

/* Read-only physical memory observation, based on nxdk xboxkrnl.h
 * MM_STATISTICS (36 bytes, ordinal 181). Counts are kernel-reported,
 * not inferred from the user profile. No allocations or GPU address
 * window guarantees are implied.
 */
typedef struct {u32 length,total,available,committed,reserved,cache,pool,stack,image;} xbt_mm_stats;
typedef u32 (XBT_STDCALL *xbt_query_memory)(xbt_mm_stats *);
typedef struct {u32 total_pages,available_pages,budget_pages;} xbt_memory;
int xbt_memory_budget(xbt_query_memory query,xbt_irql irql,u32 declared_mb,u32 reserve_pages,xbt_memory *out) {
    xbt_mm_stats s={0,0,0,0,0,0,0,0,0};
    xbt_memory v={0,0,0};
    u32 cap;
    if(!out)return 0;
    *out=v;
    if(!query || !irql || irql()!=0 || (declared_mb!=0 && declared_mb!=64 && declared_mb!=128 && declared_mb!=256))return 0;
    s.length=sizeof(s);
    if(query(&s)!=0 || s.length!=sizeof(s) || !s.total || s.total>65536u || s.available>s.total)return 0;
    /* Conservative cap: never grant more than the declared RAM profile,
     * actual reported free pages, or total reported pages. Stock on zero.
     * Caller chooses an independently justified reserve. */
    cap=(declared_mb?declared_mb:64u)*256u;
    v.total_pages=s.total;v.available_pages=s.available;
    if(cap>s.total)cap=s.total;
    if(cap>s.available)cap=s.available;
    v.budget_pages=cap>reserve_pages?cap-reserve_pages:0;
    *out=v;
    return 1;
}


/* Diagnostic probe with one supplemental, independently relocated kernel
 * import. Original enabled semantics remain unchanged. Output dwords:
 * enabled, reserved for trampoline return status, memory success,
 * total pages, available pages. No graphics or allocator modifications.
 */
typedef struct {xbt_kernel core;xbt_query_memory query;} xbt_kernel_memory;
int xbt_load_enabled_and_memory(const xbt_kernel_memory *k,const unsigned char *blob,u32 blob_len,
                                char *path,u32 path_capacity,char *scratch,u32 scratch_capacity,u32 *out) {
    xbt_memory m;
    int ok;
    if(!k || !out)return 0;
    ok=xbt_load_enabled(&k->core,blob,blob_len,path,path_capacity,scratch,scratch_capacity,out);
    out[2]=(u32)xbt_memory_budget(k->query,k->core.irql,0,0,&m);
    out[3]=m.total_pages;out[4]=m.available_pages;
    return ok;
}


/* Standard passive diagnostics v1. One bounded file read; no changes to
 * game options, allocator, video or clocks. The trampoline publishes
 * completion last. CRC32 is a correlation aid, not cryptographic proof.
 * out points to state+4; out[1] is written by the trampoline. */
static u32 xbt_debug_crc32(const char *data,u32 len) {
    u32 crc=0xffffffffu,i,j;
    for(i=0;i<len;i++){
        crc^=(unsigned char)data[i];
        for(j=0;j<8;j++)crc=(crc>>1)^((0u-(crc&1u))&0xedb88320u);
    }
    return crc^0xffffffffu;
}
int xbt_load_standard_debug(const xbt_kernel_memory *k,const unsigned char *blob,u32 blob_len,
                            char *path,u32 path_capacity,char *scratch,u32 scratch_capacity,u32 *out) {
    xbt_hardware v;
    xbt_memory m;
    u32 count,ok=0;
    if(!k || !out)return 0;
    xbt_stock_hardware(&v);
    count=xbt_read_ini(&k->core,blob,blob_len,path,path_capacity,scratch,scratch_capacity);
    if(count){
        xbt_hardware parsed;
        if(xbt_parse_hardware(scratch,count,xbt_section(blob),&parsed)){
            v=parsed;
            if(!v.cpu_hz)v.cpu_hz=XBT_STOCK_CPU_HZ;
            if(!v.ram_mb)v.ram_mb=XBT_STOCK_RAM_MB;
            if(!v.gpu_hz)v.gpu_hz=XBT_STOCK_GPU_HZ;
            ok=1;
        }
    }
    out[0]=count;
    out[2]=(u32)xbt_memory_budget(k->query,k->core.irql,v.ram_mb,0,&m);
    out[3]=m.total_pages;out[4]=m.available_pages;
    out[5]=v.cpu_hz;out[6]=v.ram_mb;out[7]=v.gpu_hz;out[8]=v.timing_mode;
    out[9]=count?xbt_debug_crc32(scratch,count):0;
    out[10]=0x31444258u; /* XBD1, little-endian */
    return (int)ok;
}


/* Standard debug v2: bounded streaming profile parser. 4096-byte line
 * storage plus a 512-byte I/O chunk, no large stack buffer. Consume the
 * complete file even after syntax errors so the fingerprint describes
 * the bytes actually read. Never publish a partially parsed profile. */
#define XBT_STREAM_CHUNK 512u
#define XBT_STREAM_SCRATCH (MAX_LINE+XBT_STREAM_CHUNK)
typedef struct {
    u32 seen,active,found,bad;
    u32 values[11];
} xbt_stream_profile;

static int xbt_stream_line(xbt_stream_profile *p,const char *line,u32 n,const char *section,u32 key_count,u32 three_mode) {
    static const char *const keys[11]={"cpu_hz","ram_mb","gpu_hz","timing_mode","overlay_enabled","show_fps","show_memory","show_frame_time","show_framebuffer","show_allocator_failures","show_debugger_status"};
    static const u32 limits[11]={2000000000u,256u,1000000000u,2u,1u,1u,1u,1u,1u,1u,1u};
    u32 a=0,b=n,k,e,i,v;
    while(a<b && space(line[a]))a++;
    while(b>a && space(line[b-1]))b--;
    if(a==b || line[a]=='#' || line[a]==';')return 1;
    if(line[a]=='['){
        if(b-a<3 || line[b-1]!=']')return 0;
        p->active=(u32)eq(line+a+1,b-a-2,section,length(section,MAX_SECTION+1));
        if(p->active && ++p->seen>1)return 0;
        return 1;
    }
    if(!p->active)return 1;
    k=a;
    while(k<b && line[k]!='=')k++;
    if(k==b)return 0;
    e=k;while(e>a && space(line[e-1]))e--;
    for(i=0;i<key_count;i++)if(eq(line+a,e-a,keys[i],length(keys[i],32)))break;
    if(i==key_count)return 1;
    if(p->found&(1u<<i))return 0;
    k++;while(k<b && space(line[k]))k++;
    if(k==b || b-k>10)return 0;
    v=0;
    for(;k<b;k++){
        u32 d;
        if(line[k]<'0' || line[k]>'9')return 0;
        d=(u32)(line[k]-'0');
        if(v>429496729u || (v==429496729u && d>5u))return 0;
        v=v*10u+d;
    }
    if(v>(i==4 && three_mode?2u:limits[i]))return 0;
    p->values[i]=v;p->found|=1u<<i;
    return 1;
}

static int xbt_stream_hardware(const xbt_kernel *k,const unsigned char *blob,u32 blob_len,
                              char *path,u32 path_capacity,char *scratch,u32 scratch_capacity,
                              xbt_hardware *out,u32 *bytes_read,u32 *crc_out,u32 *overlay_enabled,u32 *metrics,u32 three_mode) {
    xbt_string name;xbt_object obj;xbt_io io;xbt_large pos;
    xbt_stream_profile p={0,0,0,0,{0}};
    void *handle=0;
    u32 count=0,crc=0xffffffffu,n,status,ok=0,line_len=0,previous_cr=0,calls=0;
    char *chunk;
    const char *section;
    *bytes_read=0;*crc_out=0;xbt_stock_hardware(out);
    if(overlay_enabled)*overlay_enabled=0;
    if(metrics)*metrics=0;
    if(!k || !k->image || !k->open || !k->read || !k->close || !k->irql ||
       !path || !scratch || scratch_capacity!=XBT_STREAM_SCRATCH ||
       path_capacity<2 || path_capacity>2049 || k->irql()!=0)return 0;
    if(!k->image->buffer || !k->image->len || k->image->len>k->image->capacity ||
       k->image->len>2048)return 0;
    if(!xbt_resolve_ini(blob,blob_len,k->image->buffer,k->image->len,path,path_capacity) || path[0]!='\\')return 0;
    n=length(path,path_capacity);
    if(n>=path_capacity)return 0;
    section=xbt_section(blob);chunk=scratch+MAX_LINE;
    name.len=(unsigned short)n;name.capacity=(unsigned short)(n+1);name.buffer=path;
    obj.root=0;obj.name=&name;obj.attributes=0x40u;
    io.status=0;io.information=0;
    status=k->open(&handle,0x00100001u,&obj,&io,1u,0x60u);
    if(status!=0 || !handle)return 0;
    while(calls++<32768u){
        u32 want=MAX_INI+1u-count,i,j;
        if(want>XBT_STREAM_CHUNK)want=XBT_STREAM_CHUNK;
        if(!want)break;
        pos.lo=count;pos.hi=0;io.status=0;io.information=0;
        status=k->read(handle,0,0,0,&io,chunk,want,&pos);
        if(status==0xc0000011u || (status==0 && io.status==0 && io.information==0)){
            ok=(count!=0 && count<=MAX_INI);break;
        }
        if(status!=0 || io.status!=0 || io.information>want)break;
        n=(u32)io.information;
        for(i=0;i<n;i++){
            unsigned char ch=(unsigned char)chunk[i];
            crc^=ch;
            for(j=0;j<8;j++)crc=(crc>>1)^((0u-(crc&1u))&0xedb88320u);
            if(p.bad)continue;
            if(previous_cr && ch!='\n'){p.bad=1;continue;}
            previous_cr=(ch=='\r');
            if(ch=='\n'){
                if(!xbt_stream_line(&p,scratch,line_len,section,metrics?11u:overlay_enabled?5u:4u,three_mode))p.bad=1;
                line_len=0;
            }else if(!ch || (ch<32 && ch!='\t' && ch!='\r') || ch>126 || line_len>=MAX_LINE){
                p.bad=1;
            }else scratch[line_len++]=(char)ch;
        }
        count+=n;
    }
    status=k->close(handle);
    if(!ok || status!=0)return 0;
    *bytes_read=count;*crc_out=crc^0xffffffffu;
    if(previous_cr || p.bad || (line_len && !xbt_stream_line(&p,scratch,line_len,section,metrics?11u:overlay_enabled?5u:4u,three_mode)) ||
       p.seen!=1 || p.found!=(metrics?2047u:overlay_enabled?31u:15u))return 0;
    if((p.values[0] && p.values[0]<100000000u) ||
       (p.values[1] && p.values[1]!=64 && p.values[1]!=128 && p.values[1]!=256) ||
       (p.values[2] && p.values[2]<100000000u) ||
       (p.values[3]==1 && !p.values[0]))return 0;
    out->cpu_hz=p.values[0]?p.values[0]:XBT_STOCK_CPU_HZ;
    out->ram_mb=p.values[1]?p.values[1]:XBT_STOCK_RAM_MB;
    out->gpu_hz=p.values[2]?p.values[2]:XBT_STOCK_GPU_HZ;
    out->timing_mode=p.values[3];
    if(overlay_enabled)*overlay_enabled=p.values[4];
    if(metrics){u32 i;for(i=0;i<6;i++)*metrics|=p.values[5+i]<<i;}
    return 1;
}

int xbt_load_standard_debug_stream(const xbt_kernel_memory *k,const unsigned char *blob,u32 blob_len,
                                   char *path,u32 path_capacity,char *scratch,u32 scratch_capacity,u32 *out) {
    xbt_hardware v;xbt_memory m;u32 count,crc;
    int ok;
    if(!k || !out)return 0;
    ok=xbt_stream_hardware(&k->core,blob,blob_len,path,path_capacity,scratch,scratch_capacity,&v,&count,&crc,0,0,0);
    out[0]=count;
    out[2]=(u32)xbt_memory_budget(k->query,k->core.irql,v.ram_mb,0,&m);
    out[3]=m.total_pages;out[4]=m.available_pages;
    out[5]=v.cpu_hz;out[6]=v.ram_mb;out[7]=v.gpu_hz;out[8]=v.timing_mode;
    out[9]=crc;out[10]=0x32444258u; /* XBD2 */
    return ok;
}

/* Version 3: explicit startup visibility gate. Missing, duplicate, invalid
 * or unreadable configuration leaves drawing disabled. The original title
 * and passive startup observations still run. No frame-thread file I/O. */
int xbt_load_standard_debug_overlay(const xbt_kernel_memory *k,const unsigned char *blob,u32 blob_len,
                                    char *path,u32 path_capacity,char *scratch,u32 scratch_capacity,u32 *out) {
    xbt_hardware v;xbt_memory m;u32 count,crc,enabled=0;
    int ok;
    if(!k || !out)return 0;
    ok=xbt_stream_hardware(&k->core,blob,blob_len,path,path_capacity,scratch,scratch_capacity,&v,&count,&crc,&enabled,0,0);
    out[0]=count;
    out[2]=(u32)xbt_memory_budget(k->query,k->core.irql,v.ram_mb,0,&m);
    out[3]=m.total_pages;out[4]=m.available_pages;
    out[5]=v.cpu_hz;out[6]=v.ram_mb;out[7]=v.gpu_hz;out[8]=v.timing_mode;
    out[9]=crc;out[10]=0x33444258u;
    out[11]=(ok && enabled==1u)?1u:0u;
    return ok;
}

/* V4 extends the immutable startup configuration by a six-bit metric mask.
 * No INI reads or allocations occur on the presentation path. */
int xbt_load_standard_debug_metrics(const xbt_kernel_memory *k,const unsigned char *blob,u32 blob_len,
                                    char *path,u32 path_capacity,char *scratch,u32 scratch_capacity,u32 *out) {
    xbt_hardware v;xbt_memory m;u32 count,crc,enabled=0,metrics=0;
    int ok;
    if(!k || !out)return 0;
    ok=xbt_stream_hardware(&k->core,blob,blob_len,path,path_capacity,scratch,scratch_capacity,&v,&count,&crc,&enabled,&metrics,0);
    out[0]=count;
    out[2]=(u32)xbt_memory_budget(k->query,k->core.irql,v.ram_mb,0,&m);
    out[3]=m.total_pages;out[4]=m.available_pages;
    out[5]=v.cpu_hz;out[6]=v.ram_mb;out[7]=v.gpu_hz;out[8]=v.timing_mode;
    out[9]=crc;out[10]=0x34444258u;
    out[11]=(ok && enabled==1u)?1u:0u;
    out[12]=ok?metrics:0u;
    return ok;
}

/* V5: one mode value, startup defaults only. Guest-owned presentation
 * state can subsequently accept a bounded debugger mailbox command. */
int xbt_load_standard_debug_mode(const xbt_kernel_memory *k,const unsigned char *blob,u32 blob_len,
                                 char *path,u32 path_capacity,char *scratch,u32 scratch_capacity,u32 *out) {
    xbt_hardware v;xbt_memory m;u32 count,crc,mode=0;
    int ok;
    if(!k || !out)return 0;
    ok=xbt_stream_hardware(&k->core,blob,blob_len,path,path_capacity,scratch,scratch_capacity,&v,&count,&crc,&mode,0,1);
    out[0]=count;
    out[2]=(u32)xbt_memory_budget(k->query,k->core.irql,v.ram_mb,0,&m);
    out[3]=m.total_pages;out[4]=m.available_pages;
    out[5]=v.cpu_hz;out[6]=v.ram_mb;out[7]=v.gpu_hz;out[8]=v.timing_mode;
    out[9]=crc;out[10]=0x35444258u;
    out[11]=ok?mode:0u;
    return ok;
}


/*
 * XBETune native CPU overlay renderer v1.
 * The caller owns a synchronized, CPU-writable, non-multisampled LINEAR
 * presentation surface. No hardware registers, graphics API, texture,
 * imports, allocation, or game resource access in this renderer.
 * The ownership flags document the adapter contract; they do NOT establish
 * ownership or validate a random pointer. Never accept them from an INI or
 * a debugger command. Only a trusted in-guest surface adapter may set them.
 */
#define XBT_NATIVE_LINEAR_OWNED 7u
#define XBT_NATIVE_RGB565 0x11u
#define XBT_NATIVE_ARGB8888 0x12u
#define XBT_NATIVE_XRGB8888 0x1eu
#define XBT_NATIVE_MAX_BYTES (16u*1024u*1024u)
typedef struct {
    unsigned char *pixels;
    u32 capacity, width, height, pitch, format, contract;
} xbt_native_surface;
typedef struct {
    u32 mode, fps, free_mib, total_mib, min_mib, frame_ms, pc_connected;
    u32 history[24];
} xbt_native_metrics;
/* Original compact 5x7 bitmap font. No external fonts or assets. */
static const unsigned char xbt_native_font[][7] = {
    {14,17,19,21,25,17,14}, {4,12,4,4,4,4,14}, {14,17,1,2,4,8,31},
    {30,1,1,14,1,1,30}, {2,6,10,18,31,2,2}, {31,16,16,30,1,1,30},
    {14,16,16,30,17,17,14}, {31,1,2,4,8,8,8}, {14,17,17,14,17,17,14},
    {14,17,17,15,1,1,14},
    {14,17,17,31,17,17,17}, {30,17,17,30,17,17,30}, {14,17,16,16,16,17,14},
    {30,17,17,17,17,17,30}, {31,16,16,30,16,16,31}, {31,16,16,30,16,16,16},
    {14,17,16,23,17,17,15}, {17,17,17,31,17,17,17}, {14,4,4,4,4,4,14},
    {7,2,2,2,18,18,12}, {17,18,20,24,20,18,17}, {16,16,16,16,16,16,31},
    {17,27,21,21,17,17,17}, {17,25,21,19,17,17,17}, {14,17,17,17,17,17,14},
    {30,17,17,30,16,16,16}, {14,17,17,17,21,18,13}, {30,17,17,30,20,18,17},
    {15,16,16,14,1,1,30}, {31,4,4,4,4,4,4}, {17,17,17,17,17,17,14},
    {17,17,17,17,17,10,4}, {17,17,17,21,21,21,10}, {17,17,10,4,10,17,17},
    {17,17,10,4,4,4,4}, {31,1,2,4,8,16,31},
    {0,0,0,31,0,0,0}, {0,4,4,0,4,4,0}, {0,0,0,0,0,0,0}
};
static u32 xbt_native_bpp(u32 format) {
    return format==XBT_NATIVE_RGB565?2u:
           (format==XBT_NATIVE_ARGB8888||format==XBT_NATIVE_XRGB8888)?4u:0u;
}
static int xbt_native_valid(const xbt_native_surface *s) {
    u32 bpp;
    if(!s || !s->pixels || s->contract!=XBT_NATIVE_LINEAR_OWNED) return 0;
    bpp=xbt_native_bpp(s->format);
    if(!bpp || s->width<32u || s->width>1920u || s->height<32u || s->height>1080u ||
       s->pitch<s->width*bpp || s->pitch>16384u || s->pitch%bpp ||
       s->capacity>XBT_NATIVE_MAX_BYTES || s->capacity<s->pitch*s->height ||
       (unsigned long)s->pixels%bpp ||
       (unsigned long)s->pixels+(unsigned long)s->capacity<(unsigned long)s->pixels) return 0;
    return 1;
}
static void xbt_native_pixel(const xbt_native_surface *s,u32 x,u32 y,u32 rgb) {
    unsigned char *p;
    u32 bpp;
    if(x>=s->width || y>=s->height) return;
    bpp=xbt_native_bpp(s->format);
    p=s->pixels+y*s->pitch+x*bpp;
    if(bpp==2u) {
        u32 v=((rgb>>8)&0xf800u)|((rgb>>5)&0x7e0u)|((rgb>>3)&31u);
        p[0]=(unsigned char)v;p[1]=(unsigned char)(v>>8);
    } else {
        /* Preserve destination alpha/X byte. No depth or stencil writes. */
        p[0]=(unsigned char)rgb;p[1]=(unsigned char)(rgb>>8);p[2]=(unsigned char)(rgb>>16);
    }
}
static void xbt_native_rect(const xbt_native_surface *s,u32 x,u32 y,u32 w,u32 h,u32 rgb) {
    u32 i,j;
    if(x>=s->width||y>=s->height)return;
    if(w>s->width-x)w=s->width-x;
    if(h>s->height-y)h=s->height-y;
    for(j=0;j<h;j++) for(i=0;i<w;i++) xbt_native_pixel(s,x+i,y+j,rgb);
}
static void xbt_native_char(const xbt_native_surface *s,u32 x,u32 y,u32 ch,u32 rgb,u32 scale) {
    u32 i,j,k;
    if(ch>='0'&&ch<='9')k=ch-'0';
    else if(ch>='A'&&ch<='Z')k=ch-'A'+10;
    else k=ch=='-'?36u:ch==':'?37u:38u;
    for(j=0;j<7;j++)for(i=0;i<5;i++)
        if(xbt_native_font[k][j]&(16u>>i))xbt_native_rect(s,x+i*scale,y+j*scale,scale,scale,rgb);
}
static void xbt_native_text(const xbt_native_surface *s,u32 x,u32 y,const char *text,u32 rgb,u32 scale) {
    u32 i;
    for(i=0;i<32u&&text[i];i++)xbt_native_char(s,x+i*6u*scale,y,(unsigned char)text[i],rgb,scale);
}
static void xbt_native_num(const xbt_native_surface *s,u32 x,u32 y,u32 n,u32 rgb,u32 scale) {
    u32 i;
    if(n>999u){xbt_native_text(s,x,y,"---",rgb,scale);return;}
    for(i=0;i<3;i++) {
        u32 div=i==0?100u:i==1?10u:1u;
        xbt_native_char(s,x+i*6u*scale,y,'0'+n/div%10u,rgb,scale);
    }
}
int xbt_native_overlay(const xbt_native_surface *s,const xbt_native_metrics *m) {
    u32 scale,i,v,base,top,y;
    if(!m||m->mode>3u||!xbt_native_valid(s))return 0;
    if(m->mode==0u)return 1;
    scale=s->width>=640u?2u:1u;
    /* Keep 5% horizontal and vertical action-safe margins on TV-sized
     * surfaces. Tiny private self-test surfaces retain the exact old origin. */
    base=s->width>=320u?s->width/20u:8u*scale;
    top=s->height>=240u?s->height/20u:8u*scale;
    /* One unmistakable 12x12 marker; marker mode performs no text or sampling. */
    xbt_native_rect(s,base,top,12u*scale,12u*scale,0xff00ffu);
    if(m->mode==1u)return 1;
    xbt_native_text(s,base+16u*scale,top,"XBETUNE",0xf3f7ffu,scale);
    y=top+16u*scale;
    xbt_native_text(s,base,y,"FPS:",0xffce60u,scale);xbt_native_num(s,base+30u*scale,y,m->fps,0xffffffu,scale);
    xbt_native_text(s,base+56u*scale,y,"FREE:",0x60dfe8u,scale);xbt_native_num(s,base+92u*scale,y,m->free_mib,0xffffffu,scale);
    if(m->mode==3u) {
        y+=10u*scale;
        xbt_native_text(s,base,y,"RAM:",0x60dfe8u,scale);xbt_native_num(s,base+30u*scale,y,m->total_mib,0xffffffu,scale);
        xbt_native_text(s,base+56u*scale,y,"MIN:",0x60dfe8u,scale);xbt_native_num(s,base+92u*scale,y,m->min_mib,0xffffffu,scale);
        y+=10u*scale;
        xbt_native_text(s,base,y,"MS:",0xffffffu,scale);xbt_native_num(s,base+30u*scale,y,m->frame_ms,0xffffffu,scale);
        xbt_native_text(s,base+56u*scale,y,"PC",m->pc_connected?0x36d36bu:0xe34b4bu,scale);
        y+=12u*scale;
        for(i=0;i<24;i++) {
            v=m->history[i];if(v>999u)continue;
            if(v>25u)v=25u;
            if(v)xbt_native_rect(s,base+i*4u*scale,y+(25u-v)*scale,2u*scale,v*scale,0x60dfe8u);
        }
    }
    return 1;
}

/* Independent in-workspace guest test. The only destination is the
 * caller's dedicated scratch span. Do not equate this with visible pixels. */
int xbt_native_overlay_selftest(unsigned char *scratch,u32 capacity,u32 *result) {
    xbt_native_surface s;
    xbt_native_metrics m;
    u32 i,changed=0;
    if(!scratch||!result||capacity<4096u)return 0;
    for(i=0;i<4096u;i++)scratch[i]=0x5au;
    s.pixels=scratch;s.capacity=4096;s.width=64;s.height=32;s.pitch=128;
    s.format=XBT_NATIVE_RGB565;s.contract=XBT_NATIVE_LINEAR_OWNED;
    m.mode=1;m.fps=0;m.free_mib=0;m.total_mib=0;m.min_mib=0;m.frame_ms=0;m.pc_connected=0;
    for(i=0;i<24;i++)m.history[i]=0;
    if(!xbt_native_overlay(&s,&m))return 0;
    for(i=0;i<4096u;i+=2u) {
        u32 x=(i%128u)/2u,y=i/128u;
        u32 expected=x>=8u&&x<20u&&y>=8u&&y<20u?0xf81fu:0x5a5au;
        if((u32)(scratch[i]|((u32)scratch[i+1]<<8))!=expected)return 0;
        if(expected==0xf81fu)changed++;
    }
    *result=changed;
    return changed==144u;
}


/* Bounded RGB565 -> packed YUY2 panel converter. Only private buffers;
 * no display registers or allocation. Chroma is averaged per pixel pair.
 * Integer BT.601 limited-range conversion. Row padding is untouched. */
static u32 xbt_native_clamp(int v) {return v<0?0u:v>255?255u:(u32)v;}
static void xbt_native_rgb565(const unsigned char *p,int *r,int *g,int *b) {
    u32 v=(u32)p[0]|((u32)p[1]<<8);
    *r=(int)(((v>>11)&31u)*255u/31u);
    *g=(int)(((v>>5)&63u)*255u/63u);
    *b=(int)((v&31u)*255u/31u);
}
int xbt_native_yuy2(const unsigned char *src,u32 src_bytes,u32 src_pitch,
                    unsigned char *dst,u32 dst_bytes,u32 dst_pitch,u32 width,u32 height) {
    u32 x,y;
    unsigned long a=(unsigned long)src,b=(unsigned long)dst;
    if(!src||!dst||!width||width>640u||width%2u||!height||height>480u||
       src_pitch<width*2u||dst_pitch<width*2u||src_pitch>8192u||dst_pitch>8192u||
       src_bytes<src_pitch*height||dst_bytes<dst_pitch*height||
       src_bytes>4u*1024u*1024u||dst_bytes>4u*1024u*1024u||
       a+src_bytes<a||b+dst_bytes<b||(a<b+dst_bytes&&b<a+src_bytes))return 0;
    for(y=0;y<height;y++)for(x=0;x<width;x+=2u) {
        const unsigned char *p=src+y*src_pitch+x*2u;
        unsigned char *q=dst+y*dst_pitch+x*2u;
        int r0,g0,b0,r1,g1,b1,r,g,bb;
        xbt_native_rgb565(p,&r0,&g0,&b0);xbt_native_rgb565(p+2,&r1,&g1,&b1);
        r=(r0+r1)/2;g=(g0+g1)/2;bb=(b0+b1)/2;
        q[0]=(unsigned char)xbt_native_clamp(16+(66*r0+129*g0+25*b0+128)/256);
        q[1]=(unsigned char)xbt_native_clamp(128+(-38*r-74*g+112*bb)/256);
        q[2]=(unsigned char)xbt_native_clamp(16+(66*r1+129*g1+25*b1+128)/256);
        q[3]=(unsigned char)xbt_native_clamp(128+(112*r-94*g-18*bb)/256);
    }
    return 1;
}


/* Continuous private raster producer. No actual display surface is touched.
 * The caller serializes each invocation and supplies only verified imports.
 * Low 32-bit 100ns counter deltas are valid for windows shorter than wrap;
 * invalid long intervals restart the measurement rather than divide by zero.
 */
typedef unsigned long long (XBT_STDCALL *xbt_native_clock)(void);
typedef struct {
    u32 entries,lock,initialized,previous,start,calls,updates,head;
    xbt_native_metrics metrics;
} xbt_native_live_state;
#define XBT_LIVE_PANEL_OFFSET 256u
#define XBT_LIVE_PANEL_W 128u
#define XBT_LIVE_PANEL_H 80u
#define XBT_LIVE_PANEL_BYTES (XBT_LIVE_PANEL_W*XBT_LIVE_PANEL_H*2u)
static int xbt_native_sample(xbt_native_live_state *v,xbt_native_clock clock,xbt_query_memory query,xbt_irql irql,u32 *pages) {
    u32 i,now=0,dt=0,elapsed=0,update=0;
    xbt_native_metrics *m;
    if(!v)return 0;
    m=&v->metrics;
    if(clock)now=(u32)clock();
    if(!v->initialized) {
        v->initialized=1;v->previous=now;v->start=now;v->calls=0;
        m->mode=3;m->fps=0xffffffffu;m->free_mib=0xffffffffu;m->total_mib=0xffffffffu;
        m->min_mib=0xffffffffu;m->frame_ms=0xffffffffu;m->pc_connected=0;
        for(i=0;i<24u;i++)m->history[i]=0xffffffffu;
        update=1;
    } else {
        v->calls++;
        if(clock) {
            dt=now-v->previous;v->previous=now;elapsed=now-v->start;
            m->frame_ms=dt<=9990000u?dt/10000u:0xffffffffu;
            for(i=0;i<23u;i++)m->history[i]=m->history[i+1u];
            m->history[23]=m->frame_ms;
            if(elapsed>=10000000u) {
                /* Calls are bounded before multiplication. Use millisecond
                 * window duration to avoid a 64-bit divide helper. */
                m->fps=(elapsed<=100000000u&&v->calls<=9999u)?v->calls*1000u/(elapsed/10000u):0xffffffffu;
                if(m->fps>999u)m->fps=0xffffffffu;
                v->calls=0;v->start=now;update=1;
            }
        } else if(v->calls>=120u){v->calls=0;update=1;}
    }
    if(!update)return 0;
    m->free_mib=0xffffffffu;m->total_mib=0xffffffffu;
    if(pages)pages[0]=0;
    if(query&&irql&&irql()==0) {
        xbt_mm_stats stats={0,0,0,0,0,0,0,0,0};
        stats.length=sizeof(stats);
        if(query(&stats)==0&&stats.length==sizeof(stats)&&stats.total&&stats.total<=65536u&&stats.available<=stats.total) {
            m->total_mib=stats.total/256u;m->free_mib=stats.available/256u;
            if(m->free_mib<m->min_mib)m->min_mib=m->free_mib;
            if(pages) {
                pages[0]=1;pages[1]=stats.total;pages[2]=stats.available;
                if(!pages[4]||stats.available<pages[3])pages[3]=stats.available;
                pages[4]++;
                pages[5]=stats.committed;pages[6]=stats.reserved;pages[7]=stats.cache;
                pages[8]=stats.pool;pages[9]=stats.stack;pages[10]=stats.image;
            }
        }
    }
    return 1;
}
int xbt_native_metrics_tick(xbt_native_live_state *v,xbt_native_clock clock,xbt_query_memory query,xbt_irql irql) {
    if(!v||!xbt_native_sample(v,clock,query,irql,(u32 *)((unsigned char *)v+156u)))return 0;
    v->updates++;return 1;
}
int xbt_native_live_tick(xbt_native_live_state *v,xbt_native_clock clock,xbt_query_memory query,xbt_irql irql) {
    u32 i;
    xbt_native_surface s;
    xbt_native_metrics *m;
    if(!xbt_native_sample(v,clock,query,irql,0))return 0;
    m=&v->metrics;
    s.pixels=(unsigned char *)v+XBT_LIVE_PANEL_OFFSET;
    s.capacity=XBT_LIVE_PANEL_BYTES;s.width=XBT_LIVE_PANEL_W;s.height=XBT_LIVE_PANEL_H;
    s.pitch=XBT_LIVE_PANEL_W*2u;s.format=XBT_NATIVE_RGB565;s.contract=XBT_NATIVE_LINEAR_OWNED;
    for(i=0;i<XBT_LIVE_PANEL_BYTES;i++)s.pixels[i]=0;
    if(!xbt_native_overlay(&s,m))return 0;
    v->updates++;return 1;
}

/* Experimental private metrics fallback. Verify the existing loader-resolved
 * MmQueryStatistics pointer against the bounded PE32 export table before
 * resolving other telemetry functions. Do not modify the original thunks. */
static u32 xbt_export_word(const unsigned char *k,u32 size,u32 table,u32 count,u32 base,u32 ord,u32 er,u32 es) {
    u32 rva;
    if(ord<base||ord-base>=count)return 0;
    rva=*(const u32 *)(k+table+(ord-base)*4u);
    if(rva<4096u||rva>=size||(rva>=er&&rva-er<es))return 0;
    return 0x80010000u+rva;
}
int xbt_native_metrics_resolved_tick(xbt_native_live_state *v,xbt_native_clock unused_clock,xbt_query_memory query,xbt_irql unused_irql) {
    const unsigned char *k=(const unsigned char *)0x80010000u;
    const unsigned char *pe,*exp;
    u32 off,size,er,es,base,count,table,q,clk,irq;
    (void)unused_clock;(void)unused_irql;
    if(!v||!query||(unsigned long)query<0x80011000u||(unsigned long)query>=0x81010000u)return 0;
    if(k[0]!='M'||k[1]!='Z')return 0;
    off=*(const u32 *)(k+60);
    if(off<64u||off>4096u)return 0;
    pe=k+off;
    if(*(const u32 *)pe!=0x00004550u||*(const unsigned short *)(pe+4)!=0x14cu||
       *(const unsigned short *)(pe+24)!=0x10bu)return 0;
    size=*(const u32 *)(pe+80);
    er=*(const u32 *)(pe+120);es=*(const u32 *)(pe+124);
    if(size<4096u||size>0x1000000u||es<40u||er>size||es>size-er)return 0;
    exp=k+er;base=*(const u32 *)(exp+16);count=*(const u32 *)(exp+20);table=*(const u32 *)(exp+28);
    if(!count||count>4096u||table>size||count*4u>size-table)return 0;
    q=xbt_export_word(k,size,table,count,base,181u,er,es);
    if(!q||q!=(unsigned long)query)return 0;
    clk=xbt_export_word(k,size,table,count,base,125u,er,es);
    irq=xbt_export_word(k,size,table,count,base,103u,er,es);
    if(!irq)return 0;
    return xbt_native_metrics_tick(v,(xbt_native_clock)(unsigned long)clk,query,(xbt_irql)(unsigned long)irq);
}


/* Bounded offline startup logger. Call only from an independently verified
 * startup hook. All function pointers are resolved imports, including IRQL;
 * no hardcoded kernel addresses or assumed execution level. Caller owns
 * config and record memory and must preserve the intercepted ABI.
 * Dedicated file only; no network, allocation or game-save modification.
 */
typedef struct {u32 status,info;} xbt_log_io;
typedef u32 (XBT_STDCALL *xbt_log_create)(void **,u32,xbt_object *,xbt_log_io *,xbt_large *,u32,u32,u32,u32);
typedef u32 (XBT_STDCALL *xbt_log_write)(void *,void *,void *,void *,xbt_log_io *,const void *,u32,xbt_large *);
typedef u32 (XBT_STDCALL *xbt_log_flush)(void *,xbt_log_io *);
typedef struct {
    u32 lock,seq,disabled,variant;
    xbt_log_create create;xbt_log_write write;xbt_log_flush flush;xbt_close close;xbt_irql irql;
    const char *path;
} xbt_log_config;

void xbt_offline_event(xbt_log_config *c,u32 site,u32 phase,const u32 *row) {
    u32 old=1,i,n=0,r[16],hash=2166136261u,status;
    xbt_string name;xbt_object obj;xbt_log_io ios;xbt_large pos;void *h=0;
    const char *prefix="\\Device\\Harddisk0\\Partition1\\XBT-";
    if(!c||site>=19||phase>1||c->disabled||c->seq>=38||!row||!c->variant)return;
    if(!c->irql||!c->create||!c->write||!c->flush||!c->close||!c->path)return;
    if(c->irql()!=0)return;
#if defined(__i386__) || defined(__x86_64__)
    __asm__ volatile("xchgl %0,%1":"+r"(old),"+m"(c->lock)::"memory");
#else
    return;
#endif
    if(old)return;
    if(c->disabled||c->seq>=38)goto end;
    while(n<96&&c->path[n])n++;
    /* XBT- followed by 1..12 ASCII alphanumeric or dash characters, .BIN.
       Never permit a caller-provided path to overwrite arbitrary data. */
    i=length(prefix,96);
    if(n<i+5||n>i+16||!eq(c->path,i,prefix,i)||!eq(c->path+n-4,4,".BIN",4)){c->disabled=1;goto end;}
    for(;i<n-4;i++){
        char ch=c->path[i];
        if(!((ch>='A'&&ch<='Z')||(ch>='0'&&ch<='9')||ch=='-')){c->disabled=1;goto end;}
    }
    if(row[0]<1||row[1]>row[0]||(phase&&row[1]<1))goto end;
    name.len=(unsigned short)n;name.capacity=(unsigned short)(n+1);name.buffer=c->path;
    obj.root=0;obj.name=&name;obj.attributes=0x40;
    r[0]=0x32425458u;r[1]=c->variant;r[2]=c->seq;r[3]=site;r[4]=phase;
    for(i=0;i<9;i++)r[5+i]=row[i];
    r[14]=0;
    for(i=0;i<15;i++){u32 j;for(j=0;j<4;j++){hash^=(r[i]>>(j*8))&255;hash*=16777619u;}}
    r[15]=hash;
    ios.status=ios.info=0;
    status=c->create(&h,0x00100002u,&obj,&ios,0,0x80,1,c->seq?1:5,0x62);
    if(status||!h){c->disabled=1;goto end;}
    pos.lo=c->seq*64;pos.hi=0;ios.status=ios.info=0;
    status=c->write(h,0,0,0,&ios,r,64,&pos);
    if(status||ios.status||ios.info!=64){c->disabled=1;goto close;}
    ios.status=ios.info=0;
    if(c->flush(h,&ios)||ios.status){c->disabled=1;goto close;}
    c->seq++;
close:
    if(c->close(h))c->disabled=1;
end:
#if defined(__i386__) || defined(__x86_64__)
    __asm__ volatile("":::"memory");
#endif
    c->lock=0;
}

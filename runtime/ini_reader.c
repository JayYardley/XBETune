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

int xbt_ini_u32(const char *data,u32 len,const char *section,const char *key,
                u32 minimum,u32 maximum,u32 *out) {
    u32 sn,kn,i=0,seen=0,active=0,found=0,value=0;
    if(!data || !section || !key || !out || !len || len>MAX_INI || minimum>maximum) return 0;
    sn=length(section,MAX_SECTION+1);kn=length(key,129);
    if(!sn || sn>MAX_SECTION || !kn || kn>128) return 0;
    while(i<len) {
        u32 a=i,b,k,e,n;
        while(i<len && data[i]!='\n') {
            unsigned char c=(unsigned char)data[i];
            if(!c || (c<32 && c!='\t' && c!='\r') || c>126) return 0;
            if(i-a>=MAX_LINE) return 0;
            i++;
        }
        b=i;
        if(i<len)i++;
        while(a<b && space(data[a]))a++;
        while(b>a && space(data[b-1]))b--;
        if(a==b || data[a]=='#' || data[a]==';')continue;
        if(data[a]=='[') {
            if(b-a<3 || data[b-1]!=']')return 0;
            active=eq(data+a+1,b-a-2,section,sn);
            if(active && ++seen>1)return 0;
            continue;
        }
        if(!active)continue;
        k=a;
        while(k<b && data[k]!='=')k++;
        if(k==b)return 0;
        e=k;
        while(e>a && space(data[e-1]))e--;
        if(!eq(data+a,e-a,key,kn))continue;
        if(++found>1)return 0;
        k++;
        while(k<b && space(data[k]))k++;
        if(k==b || b-k>10)return 0;
        n=0;
        for(;k<b;k++) {
            u32 d;
            if(data[k]<'0' || data[k]>'9')return 0;
            d=(u32)(data[k]-'0');
            if(n>429496729u || (n==429496729u && d>5u))return 0;
            n=n*10u+d;
        }
        if(n<minimum || n>maximum)return 0;
        value=n;
    }
    if(seen!=1 || found!=1)return 0;
    *out=value;
    return 1;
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

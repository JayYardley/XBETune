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

"""Independent diagnostic storage in existing header-page slack.
Public format references: xboxdevwiki.net/Xbe and XboxDev/nxdk.
No old section bytes or addresses are moved. Loader compatibility unverified.
"""
import hashlib, struct
PAGE=4096
NAMES=(b'.xbtcod\0',b'.xbtdat\0')
KIND='overlay-section-control'
class SectionError(ValueError):pass

def align(n,a=PAGE):return (n+a-1)//a*a

def sha(data):return hashlib.sha256(data).hexdigest()

def parse(raw):
    if len(raw)<0x178 or raw[:4]!=b'XBEH':raise SectionError('Not an XBE')
    u=lambda o:struct.unpack_from('<I',raw,o)[0]
    base,headers,image,n,table=(u(i) for i in (0x104,0x108,0x10c,0x11c,0x120));table-=base
    if base!=0x10000 or not 0x178<=headers<=len(raw) or not 1<=n<=1022 or not 0x178<=table<=headers-56*n or not headers<=image<=0x7fff0000:raise SectionError('Unsupported header layout')
    rows=[struct.unpack_from('<9I20s',raw,table+i*56) for i in range(n)]
    vr=[];rr=[];names=[]
    for flags,va,vs,ra,rs,name,ref,head,tail,digest in rows:
        if not vs or va<base+headers or va+vs>base+image or rs>vs:raise SectionError('Unsupported virtual section extent')
        if rs:
            if ra<headers or ra+rs>len(raw):raise SectionError('Invalid raw extent')
            rr.append((ra,ra+rs))
        vr.append((va,va+vs));no=name-base
        if not 0<=no<headers:raise SectionError('Section name outside headers')
        end=raw.find(b'\0',no,min(headers,no+64))
        if end<0:raise SectionError('Unterminated section name')
        names.append(bytes(raw[no:end+1]))
    for ranges in (vr,rr):
        ranges.sort()
        if any(a[1]>b[0] for a,b in zip(ranges,ranges[1:])):raise SectionError('Overlapping sections')
    if not rr:raise SectionError('No file-backed sections')
    return base,headers,image,n,table,rows,names,min(v[0] for v in rr),min(v[0] for v in vr)

def plan(raw,code_pages=1,data_pages=1):
    raw=bytes(raw)
    if any(type(n)!=int or not 1<=n<=2 for n in (code_pages,data_pages)):raise SectionError('Only one or two pages per diagnostic section')
    base,h,image,n,t,rows,names,first_raw,first_va=parse(raw)
    if any(name in names for name in NAMES):raise SectionError('Diagnostic sections already exist')
    start=align(h,4);new_table_size=(n+2)*56;names_at=start+new_table_size;refs=names_at+16;end=refs+8
    limit=min(align(h),first_raw,first_va-base,len(raw))
    if end>limit or any(raw[h:end]):raise SectionError('Not enough zero header-page slack for independent sections')
    va=align(base+image);off=align(len(raw));size=(code_pages+data_pages)*PAGE
    if va+size>0x80000000:raise SectionError('New section address out of range')
    data=bytearray(raw);data.extend(bytes(off-len(data)+size))
    data[start:start+n*56]=raw[t:t+n*56]
    for i,(flags,count,name) in enumerate(zip((6,3),(code_pages,data_pages),NAMES)):
        length=count*PAGE;pos=start+(n+i)*56;name_off=names_at+i*8;ref_off=refs+i*4
        data[name_off:name_off+8]=name
        struct.pack_into('<9I20s',data,pos,flags,va,length,off,length,base+name_off,0,base+ref_off,base+ref_off+(2 if count>1 else 0),hashlib.sha1(struct.pack('<I',length)+bytes(length)).digest())
        va+=length;off+=length
    for o,v in ((0x108,end),(0x10c,va-base),(0x11c,n+2),(0x120,base+start)):struct.pack_into('<I',data,o,v)
    y=parse(data)
    if y[5][:n]!=rows or y[6][:n]!=names or y[6][-2:]!=list(NAMES):raise SectionError('Section reconstruction differs')
    if data[first_raw:len(raw)]!=raw[first_raw:] or data[0x124:h]!=raw[0x124:h]:raise SectionError('Original content changed')
    evidence={'code_bytes':code_pages*PAGE,'data_bytes':data_pages*PAGE,'nominal_added_page_bytes':size,'file_growth_bytes':len(data)-len(raw),'section_count_before':n,'section_count_after':n+2,'header_bytes_before':h,'header_bytes_after':end,'code_va':y[5][-2][1],'data_va':y[5][-1][1]}
    journal={'xbetune_journal':3,'kind':KIND,'source_sha256':sha(raw),'patched_sha256':sha(data),'original_size':len(raw),'original_headers':h,'original_image':image,'original_count':n,'original_table':base+t,'code_pages':code_pages,'data_pages':data_pages}
    return bytes(data),evidence,journal

def restore(patched,j):
    if not isinstance(j,dict) or j.get('xbetune_journal')!=3 or j.get('kind')!=KIND or sha(patched)!=j.get('patched_sha256'):raise SectionError('Independent section journal identity differs')
    keys=('original_size','original_headers','original_image','original_count','original_table','code_pages','data_pages')
    if any(type(j.get(k))!=int for k in keys):raise SectionError('Invalid journal fields')
    size,h,image,n,table,cp,dp=(j[k] for k in keys)
    base,new_h,*_=parse(patched)
    if not 0x178<=h<new_h<=size<len(patched) or len(patched)-size>5*PAGE or not 1<=n<=1022 or not 0<=image<=0xffffffff or not base<=table<=base+h or cp not in (1,2) or dp not in (1,2):raise SectionError('Invalid original layout')
    data=bytearray(patched[:size]);data[h:new_h]=bytes(new_h-h)
    for o,v in ((0x108,h),(0x10c,image),(0x11c,n),(0x120,table)):struct.pack_into('<I',data,o,v)
    if sha(data)!=j.get('source_sha256'):raise SectionError('Restored source differs')
    y,_,expected=plan(data,cp,dp)
    if y!=patched or expected!=j:raise SectionError('Independent replay differs')
    return bytes(data)

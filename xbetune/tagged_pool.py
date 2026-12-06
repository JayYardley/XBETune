"""Recover and sample the POOL/PEND/OWNR linked allocator family.

No title IDs, addresses, guest writes, or assumptions that internal slack is
physical free memory. Require decoded constructors AND accounting semantics.
"""
import struct
from .disasm import split_ops,parse_mem,parse_imm,REG32
from .xbdm_reader import DebugError

POOL=0x4c4f4f50
PEND=0x444e4550
MAX_NODES=32
MAX_BYTES=8*1024*1024

def mem(op):
    m=parse_mem(op)
    return (m[0],m[3]) if m and m[1] is None else None

def operands(i):
    a=split_ops(i[3])
    return a if len(a)==2 else (None,None)

def absolute(op):
    m=mem(op or "")
    return m[1] if m and m[0] is None else None

def discover(x,res):
    if not hasattr(res,"disasm_function"):return []
    key=x.sha256() if hasattr(x,"sha256") else None
    cached=getattr(res,"_tagged_pool_cache",None)
    if key is not None and cached and cached[0]==key:return cached[1]
    constructors={};accounting=False;budget=MAX_BYTES
    for f in getattr(res,"funcs",{}).values():
        if not 0<f.size<=budget:continue
        budget-=f.size
        raw=x.read_va(f.va,f.size)
        if not raw:continue
        markers=struct.pack("<I",POOL) in raw and struct.pack("<I",PEND) in raw
        # Cheap prefilter for the two adjacent high-water compare/store sequences.
        stats=(b"\x4c" in raw and b"\x64" in raw and b"\x48" in raw and b"\x60" in raw and
               b"\x54" in raw and b"\x76" in raw and len(raw)>=24)
        if not markers and not stats:continue
        ins=res.disasm_function(f.va)
        if stats and not accounting:
            proofs=set()
            for i in range(len(ins)-3):
                a,b,c,d=ins[i:i+4]
                if [v[2] for v in (a,b,c,d)]!=["mov","cmp","jbe","mov"]:continue
                if not all(v[0]+v[1]==w[0] for v,w in zip((a,b,c),(b,c,d))):continue
                r,m=operands(a);r2,p=operands(b);q,r3=operands(d)
                if r not in REG32 or r!=r2 or r!=r3:continue
                src,peak,dst=mem(m or ""),mem(p or ""),mem(q or "")
                if not src or not peak or peak!=dst or src[0] is None or src[0]!=peak[0]:continue
                if parse_imm(c[3])!=d[0]+d[1]:continue
                if (src[1],peak[1]) in ((0x48,0x60),(0x4c,0x64)):proofs.add((src[0],src[1]))
            accounting=any((r,0x48) in proofs and (r,0x4c) in proofs for r in REG32)
        if not markers:continue
        starts=[];ends=[]
        for i,v in enumerate(ins):
            if v[2]!="mov":continue
            dst,src=operands(v);m=mem(dst or "")
            if not m or m[0] not in REG32:continue
            n=parse_imm(src or "")
            if m[1]==0 and n==POOL:starts.append((i,m[0]))
            if m[1]==0x70 and n==PEND:ends.append((i,m[0]))
        for i,r in starts:
            if not any(rr==r and 0<j-i<=8 for j,rr in ends):continue
            # Find load global head, store previous head at +4, publish
            # object as new head, with no intervening call or branch.
            for j in range(i+1,min(len(ins)-2,i+48)):
                load,link=ins[j:j+2]
                if load[2]!="mov" or link[2]!="mov" or load[0]+load[1]!=link[0]:continue
                prev,src=operands(load);dst,src2=operands(link)
                head=absolute(src)
                if head is None or prev not in REG32 or src2!=prev or mem(dst or "")!=(r,4):continue
                sec=x.section_of_va(head)
                if not sec or not sec.writable or not sec.flags&2 or head%4 or head+4>sec.vaddr+sec.vsize:continue
                for k in range(j+2,min(len(ins),j+8)):
                    row=ins[k]
                    if row[2] in ("call","ret","jmp") or row[2].startswith("j"):break
                    a,b=operands(row)
                    if row[2]=="mov" and absolute(a)==head and b==r:
                        constructors.setdefault(head,set()).add(f.va);break
    result=[{"head_va":h,"constructors":sorted(v),"layout":"tagged_pool_v1",
             "object_bytes":116,"next_offset":4,"capacity_field_offset":8,
             "current_requested_offset":72,"current_accounted_offset":76,
             "free_accounted_offset":84,"peak_requested_offset":96,"peak_accounted_offset":100}
            for h,v in sorted(constructors.items()) if accounting and len(v)>=2][:4]
    if key is not None:res._tagged_pool_cache=(key,result)
    return result

def summary(x,res):
    rows=discover(x,res)
    return {"recognized_pool_lists":len(rows),"structures":rows,"resize_authorized":False}

def snapshot(read,spec,*,private=False):
    def get(va,n):
        raw=read(va,n)
        if len(raw)!=n:raise DebugError("Incomplete pool read")
        return raw
    def walk():
        head=struct.unpack("<I",get(spec["head_va"],4))[0]
        p=head;seen=set();records=[]
        while p:
            if len(seen)>=MAX_NODES or p in seen or not 0x10000<=p<=0x7fffff8c or p%4:raise DebugError("Unbounded or invalid pool list")
            seen.add(p)
            raw=get(p,116)
            if struct.unpack_from("<I",raw)[0]!=POOL or struct.unpack_from("<I",raw,112)[0]!=PEND:raise DebugError("Pool tags differ")
            n,cap=struct.unpack_from("<2I",raw,4)
            req,used,free,peak_req,peak=(struct.unpack_from("<I",raw,o)[0] for o in (72,76,84,96,100))
            if any(v>128*1024*1024 for v in (cap,req,used,free,peak_req,peak)) or req>peak_req or used>peak:raise DebugError("Invalid pool accounting")
            records.append((p,n,cap,req,used,free,peak_req,peak));p=n
        return records
    first=walk()
    if first!=walk():raise DebugError("Pool list changed during capture")
    # No guest pointers exported. Do not add nested pool totals together.
    pools=[{"ordinal":i,"configured_extent_bytes":r[2],"current_requested_bytes":r[3],
            "current_accounted_bytes":r[4],"internal_free_bytes":r[5],
            "peak_requested_bytes":r[6],"peak_accounted_bytes":r[7]} for i,r in enumerate(first)]
    return {"head_va":spec["head_va"],"pool_count":len(first),"pools":pools,
            "root_pool":pools[-1] if pools else None,"physical_recovery_verified":False,
            **({"_root_identity":first[-1][0]} if private and first else {})}

def capture(read,specs,*,private=False):
    rows=[]
    for spec in specs:
        try:
            row=snapshot(read,spec,private=private)
            if row["pool_count"]:rows.append(row)
        except (DebugError,OSError,ValueError,TypeError,struct.error):continue
    return rows

class Tracker:
    """Aggregate independent reads of the same root in one diagnostic boot."""
    def __init__(self):
        self.rows={};self.stats={}
    def observe(self,now,rows):
        for row in rows:
            root=row.get("root_pool") or {}
            cap=root.get("configured_extent_bytes");peak=root.get("peak_accounted_bytes");free=root.get("internal_free_bytes")
            if any(type(v)!=int for v in (cap,peak,free)) or not 0<=peak<=cap or not 0<=free<=cap:continue
            head=row["head_va"];st=self.stats.get(head)
            identity=row.get("_root_identity")
            if st is None:
                st=self.stats[head]={"first":now,"last":now,"count":0,"cap":cap,"peak":peak,"free":free,"identity":identity,"invalid":False}
            if cap!=st["cap"] or peak<st["peak"] or identity!=st["identity"]:st["invalid"]=True
            st["count"]+=1;st["last"]=now;st["peak"]=max(st["peak"],peak);st["free"]=min(st["free"],free)
            self.rows[head]={k:v for k,v in row.items() if k!="_root_identity"}
    def results(self,now):
        return [{**row,"root_sample_count":st["count"],"root_sample_span_seconds":max(0,round(st["last"]-st["first"],2)),
                 "root_sample_age_seconds":max(0,round(now-st["last"],2)),"root_max_peak_bytes":st["peak"],
                 "root_min_free_bytes":st["free"],"root_sample_invalid":st["invalid"]}
                for head,row in self.rows.items() for st in (self.stats[head],)]

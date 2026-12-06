"""Original-mode command-ring capacity trials for a checked D3D layout.

Recognize the default pair, actual allocation consumer and every raw capacity
reference in preloaded executable sections. No title-specific offsets.
The ring's segment size, rendering formats and resolution stay unchanged.
"""
import re
import struct
from dataclasses import replace
from .patch import Recipe

CATEGORY="original-mode pushbuffer memory"
PREFIX="research-prehd-pushbuffer-"
DEFAULT=re.compile(rb"\x8b\x0d(.{4})\x85\xc9\x75\x0a\xc7\x05\1(.{4})\x8b\x0d(.{4})\x85\xc9\x75\x0a\xc7\x05\3(.{4})",re.S)
def u(v):return struct.pack("<I",v)
def value(v):return struct.unpack("<I",v)[0]
def decoded(res,va,size,mn):
    return any(a==va and n==size and m==mn for a,n,m,_ in res.disasm_function(va))

def discover(x,res):
    if not hasattr(x,"sections") or not hasattr(res,"disasm_function"):return []
    out=[]
    sections=[]
    total=0
    for sec in x.sections:
        if not sec.executable or not sec.flags&2:continue
        n=min(sec.raw_size,sec.vsize);total+=n
        if total>32*1024*1024:return []
        raw=x.read_va(sec.vaddr,n)
        if raw:sections.append((sec,raw))
    for sec,raw in sections:
        if sec.name.upper()!="D3D":continue
        for match in DEFAULT.finditer(raw):
            g,old,seg,chunk=match.groups();gv,sv,capacity,segment=map(value,(g,seg,old,chunk))
            if gv==sv or not 0x40000<=capacity<=0x400000 or not 0x2000<=segment<=0x10000 or capacity%segment or segment%4096 or capacity//segment<8:continue
            if capacity&(capacity-1) or segment&(segment-1):continue
            gs=x.section_of_va(gv);ss=x.section_of_va(sv)
            if not gs or not ss or not gs.writable or not ss.writable or not gs.flags&2 or not ss.flags&2:continue
            # The consumer reads capacity as the allocation size, checks
            # NULL, then derives the ring end and reads the segment size.
            consumer=re.compile(rb"\xa1"+re.escape(g)+rb"\x68.{4}\x50\xe8.{4}\x85\xc0\x89\x46\x24\x75\x06\xb8\x0e\x00\x07\x80\xc3\x8b\x0d"+re.escape(g)+rb"\x8b\xd1\xc1\xea\x02\x8d\x14\x90\x89\x56\x28\x57\x8b\x3d"+re.escape(seg),re.S)
            consumers=list(consumer.finditer(raw))
            if len(consumers)!=1:continue
            consumer_va=sec.vaddr+consumers[0].start()
            if not decoded(res,consumer_va,5,"mov") or not decoded(res,consumer_va+11,5,"call"):continue
            # All literal references must be known absolute reads or checked
            # immediate stores. An unknown reference blocks this experiment.
            stores=[];reads=[];bad=False
            for ssr,data in sections:
                at=0
                while (i:=data.find(g,at))>=0:
                    at=i+1
                    if i>=2 and data[i-2:i]==b"\xc7\x05" and data[i+4:i+8]==old:
                        va=ssr.vaddr+i-2
                        if not decoded(res,va,10,"mov") or any(va+j in res.branch_destinations or va+j in res.xrefs for j in range(1,10)):
                            bad=True;break
                        stores.append(va)
                    elif i>=1 and data[i-1]==0xa1 and decoded(res,ssr.vaddr+i-1,5,"mov"):reads.append(ssr.vaddr+i-1)
                    elif i>=2 and data[i-2]==0x8b and data[i-1]&0xc7==5 and decoded(res,ssr.vaddr+i-2,6,"mov"):reads.append(ssr.vaddr+i-2)
                    else:bad=True;break
                if bad:break
            default_va=sec.vaddr+match.start()+10
            if bad or not 2<=len(stores)<=8 or default_va not in stores or len(reads)<3:continue
            out.append({"capacity_global_va":gv,"segment_global_va":sv,"capacity_bytes":capacity,"segment_bytes":segment,
                        "allocation_consumer_va":consumer_va,"writer_vas":sorted(set(stores)),"read_vas":sorted(set(reads))})
    return out[:4]

def summary(x,res):
    return {"structures":discover(x,res),"physical_recovery_verified":False}

def candidates(x,res):
    from .test_lab import Experiment
    out=[]
    for d in discover(x,res):
        cap=d["capacity_bytes"];seg=d["segment_bytes"]
        # A power-of-two ring remains a power of two; segment size unchanged.
        new=cap//2
        if new<0x20000 or new//seg<4:continue
        group=f"pushbuffer-memory-{d['capacity_global_va']:x}-{new:x}"
        ids=[group+f"-{va:x}" for va in d["writer_vas"]]
        recs=[]
        for va,key in zip(d["writer_vas"],ids):
            raw=x.read_va(va,10)
            if raw!=b"\xc7\x05"+u(d["capacity_global_va"])+u(cap):break
            recs.append(Recipe(key,"Reduce verified command ring capacity",va,raw,raw[:6]+u(new),
                               category=CATEGORY,group=group,depends_on=[v for v in ids if v!=key],confidence="probable"))
        else:
            out.append(Experiment("original-mode-memory-optimization","Original-resolution GPU command ring reduction",
                "Reduce the checked command ring without modifying the segment size or rendering resolution.","ready",
                (f"One linked allocation; nominal capacity reduction {cap-new} bytes. All known capacity stores coordinated.",),
                ("Experimental; check frame pacing, effects and transitions. Smaller ring may increase stalls. Physical memory savings unverified.",),
                tuple(recs),"probable",("pushbuffer_capacity",),(640,480)))
    return out

def split(x,res,experiment):
    """Independently reconstruct any command-ring group, then validate HD separately."""
    rows=tuple(r for r in experiment.recipes if r.category==CATEGORY or (r.group or "").startswith("pushbuffer-memory-"))
    prefixed=experiment.key.startswith(PREFIX)
    if not rows:
        if prefixed:raise ValueError("Combined pushbuffer group absent")
        return experiment
    def sig(r):return (r.id,r.va,r.expected,r.new,r.category,r.group,tuple(sorted(r.depends_on)),tuple(r.conflicts_with))
    if not any(sorted(map(sig,e.recipes))==sorted(map(sig,rows)) for e in candidates(x,res)):
        raise ValueError("Command ring group differs from checked reconstruction")
    other=tuple(r for r in experiment.recipes if r not in rows)
    if not other:
        if prefixed or experiment.key!="original-mode-memory-optimization":raise ValueError("Invalid standalone command ring trial")
        return experiment
    if not prefixed:raise ValueError("Combined command ring trial has no HD parent")
    if any(set(r.depends_on)&{v.id for v in rows} for r in other):raise ValueError("HD group must remain independent")
    return replace(experiment,key=experiment.key[len(PREFIX):],recipes=other)

def compose(x,res,s,hd):
    from .reports import plan_hash
    from .test_lab import preflight
    good={v.get("plan_sha256") for v in (s.get("memory_preparation") or {}).get("optimization_trials",[]) if v.get("outcome")=="works"}
    if not good:return []
    out=[]
    for mem in candidates(x,res):
        if plan_hash(mem.recipes) not in good:continue
        for base in hd:
            if not base.ready or base.target!=(1280,720):continue
            if any(a.va<b.va+len(b.new) and b.va<a.va+len(a.new) for a in mem.recipes for b in base.recipes):continue
            exp=replace(base,key=PREFIX+base.key,title=base.title+" + tested command ring reduction",
                        recipes=tuple(base.recipes)+mem.recipes,touched=tuple(base.touched)+mem.touched,
                        evidence=tuple(base.evidence)+("Original-mode command ring trial reported working; physical savings unverified.",))
            if not preflight(x,res,exp)[0]:out.append(exp)
            if len(out)>=4:return out
    return out

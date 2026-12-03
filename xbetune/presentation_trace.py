"""Finite experimental presentation entry timestamps, not display frame times.

RDTSC is non-serializing. Clock frequency, overhead, scheduling and call
semantics must be validated on the actual machine. No kernel calls, no
spin-wait, no remote writes and no unbounded telemetry allocation.
"""
import json,math,struct,shutil
from pathlib import Path
from statistics import median
from .runtime_graphics import Code,u32,_rel32,checked_session
from .engine_experiments import direct_target,storage_check
from .engine_discovery import PlacementIndex
from .patch import PatchError

CAPACITY=64
HEADER=8
RECORD=16
SIZE=HEADER+CAPACITY*RECORD
SKIPS=(0,120,600)

def blob(cave,target,storage,skip=0,*,allocation_storage=None):
    if type(skip)!=int or skip not in SKIPS:raise PatchError("Unsupported trace start")
    c=Code(cave)
    # Preserve the original caller's GPRs, stack and flags.
    c.emit(b"\x9c\x60")
    c.emit(b"\xa1"+u32(storage)+b"\x3d"+u32(skip+CAPACITY))
    c.jump(b"\x0f\x83","done")
    # One atomic reservation attempt only. Contention invalidates the trace,
    # rather than blocking a render thread or permitting duplicate records.
    c.emit(b"\x8d\x48\x01\xf0\x0f\xb1\x0d"+u32(storage))
    c.jump(b"\x0f\x85","conflict")
    c.emit(b"\x3d"+u32(skip))
    c.jump(b"\x0f\x82","done")
    c.emit(b"\x2d"+u32(skip)+b"\xc1\xe0"+bytes([5 if allocation_storage is not None else 4])+b"\x05"+u32(storage+HEADER)+b"\x89\xc1")
    c.emit(b"\x0f\x31\x89\x41\x04\x89\x51\x08")
    if allocation_storage is not None:
        if type(allocation_storage)!=int or allocation_storage%4 or not 0x10000<=allocation_storage<=0x7ffffff0:raise PatchError("Invalid allocation counter storage")
        # Read independent cumulative counters twice. A changed snapshot
        # marks this record invalid. No retry loop or additional kernel call.
        for offset,record_offset in ((0,16),(8,20),(12,24)):
            c.emit(b"\xa1"+u32(allocation_storage+offset)+b"\x89\x41"+bytes([record_offset]))
        for offset,record_offset in ((0,16),(8,20),(12,24)):
            c.emit(b"\x8b\x41"+bytes([record_offset])+b"\x3b\x05"+u32(allocation_storage+offset))
            c.jump(b"\x0f\x85","snapshot_conflict")
    # Commit marker is stored last; each slot is written at most once.
    c.emit(b"\xc7\x01"+u32(1))
    c.jump(b"\xe9","done")
    if allocation_storage is not None:
        c.label("snapshot_conflict")
        c.emit(b"\xc7\x01"+u32(2))
        c.jump(b"\xe9","done")
    c.label("conflict")
    c.emit(b"\xc7\x05"+u32(storage+4)+u32(1))
    c.label("done")
    c.emit(b"\x61\x9d")
    c.emit(b"\xe9"+_rel32(cave+len(c.data),target))
    return c.finish()

def presentation_calls(res):
    calls=set()
    for f in res.funcs.values():
        for call,target in f.calls:
            callee=res.funcs.get(target)
            name=(callee.name or "").lower().replace("_","") if callee else ""
            if "d3d" in name and any(v in name for v in ("present","swap")):calls.add(call)
    return sorted(calls)

def recipes(x,res,call,cave,storage,skip=0,*,allocation_storage=None):
    if res.xbe.sha256()!=x.sha256() or presentation_calls(res)!=[call]:
        raise PatchError("Requires one uniquely recognized presentation call in the source analysis")
    old,target=direct_target(x,res,call)
    if storage%4:raise PatchError("Trace storage must be aligned")
    payload=blob(cave,target,storage,skip,allocation_storage=allocation_storage)
    padding=storage_check(x,res,cave,len(payload),exec=True)
    size=HEADER+CAPACITY*(32 if allocation_storage is not None else RECORD)
    if storage_check(x,res,storage,size,write=True)!=bytes(size):raise PatchError("Trace storage is not zero initialized")
    spans=[(call,5),(cave,len(payload)),(storage,size)]
    if allocation_storage is not None:
        if storage_check(x,res,allocation_storage,16,write=True)!=bytes(16):raise PatchError("Allocation storage is not zero initialized")
        spans.append((allocation_storage,16))
    for i,(va,n) in enumerate(spans):
        sec=x.section_of_va(va)
        if not sec or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):raise PatchError("Trace requires file-backed preloaded storage")
        if any(va<b+m and b<va+n for b,m in spans[:i]):raise PatchError("Trace spans overlap")
    if any(call<va<call+5 for va in getattr(res,"branch_destinations",())) or any(call<va<call+5 for va in res.xrefs):raise PatchError("Referenced interior of selected call")
    if any(va<=target<va+n for va,n in spans[1:]):raise PatchError("Trace overlaps original callee")
    from .patch import Recipe
    r=Recipe("presentation-tsc-stub","Finite presentation timestamp trampoline",cave,padding,payload,category="diagnostics")
    return [r,Recipe("presentation-tsc-hook","Redirect selected presentation call",call,old,b"\xe8"+_rel32(call,cave),category="diagnostics",depends_on=[r.id])]

def select(x,res,skip=0):
    calls=presentation_calls(res)
    if len(calls)!=1:raise PatchError("No unique named presentation call")
    call=calls[0];_,target=direct_target(x,res,call)
    idx=PlacementIndex(res);n=len(blob(call,target,call,skip))
    avoid=[(call,call+5),(target,target+1)]
    for cave in idx.find(n,executable=True,exclude=avoid,limit=8):
        for storage in idx.find(SIZE,writable=True,exclude=avoid+[(cave,cave+n)],limit=8):
            try:return (call,cave,storage),recipes(x,res,call,cave,storage,skip)
            except (PatchError,ValueError):continue
    raise PatchError("No suitable disjoint preloaded padding for finite timestamp trace")

def summarize(raw,*,tsc_hz=None):
    if len(raw)!=CAPACITY*RECORD:raise PatchError("Incomplete timestamp record set")
    timestamps=[]
    for marker,low,high,reserved in struct.iter_unpack("<IIII",raw):
        if marker!=1 or reserved:raise PatchError("Incomplete or invalid committed timestamp record")
        timestamps.append((high<<32)|low)
    intervals=[b-a for a,b in zip(timestamps,timestamps[1:])]
    if any(v<=0 for v in intervals):raise PatchError("Timestamp order is ambiguous or non-monotonic")
    if tsc_hz is not None and (type(tsc_hz) not in (float,int) or not math.isfinite(tsc_hz) or not 1e6<=tsc_hz<=10e9):raise PatchError("Invalid independently measured TSC frequency")
    ordered=sorted(intervals)
    result={"samples":CAPACITY,"interval_count":len(intervals),"interval_ticks":intervals,
            "median_ticks":median(intervals),"min_ticks":ordered[0],"max_ticks":ordered[-1],
            "p95_ticks":ordered[math.ceil(.95*len(ordered))-1],"tsc_hz":tsc_hz}
    if tsc_hz is not None:
        for k in ("median","min","max","p95"):result[k+"_ms"]=result[k+"_ticks"]*1000/tsc_hz
    return result

class Trace:
    def __init__(self,x,res,skip=0,*,correlated=False):
        self.x=x;self.skip=skip;self.allocation=None
        if correlated:
            from .correlated_trace import select as select_correlated
            self.addresses,self.allocation,recs=select_correlated(x,res,skip)
        else:self.addresses,recs=select(x,res,skip)
        self.session=checked_session(x,recs)
        self.root=None
    def prepare(self,folder,*,approved=False):
        if approved is not True:raise PatchError("Expert placement review required")
        folder=Path(folder).resolve()
        if self.x.path:
            source=Path(self.x.path).resolve()
            if source.parent==folder or source.parent in folder.parents:raise PatchError("Select output outside original game folder")
            if source.is_file() and source.read_bytes()!=bytes(self.x.data):raise PatchError("Original executable changed")
        folder.mkdir()
        try:
            out=folder/"presentation-trace.xbe"
            with out.open("xb") as f:f.write(self.session.xbe.data)
            with Path(str(out)+".xbetune-patch.json").open("x",encoding="utf-8") as f:json.dump(self.session.journal(),f,indent=2)
            self.root=folder
        except Exception:
            shutil.rmtree(folder);raise
        return out
    def capture(self,monitor,*,tsc_hz=None):
        if self.root is None:raise PatchError("Prepare trace build first")
        from .xbe import Xbe
        if Xbe.load(str(self.root/"presentation-trace.xbe")).sha256()!=self.session.xbe.sha256():raise PatchError("Prepared trace changed")
        call,cave,storage=self.addresses
        _,target=struct.unpack("<Bi",self.x.read_va(call,5));target+=call+5
        allocation=getattr(self,"allocation",None)
        n=len(blob(cave,target,storage,self.skip,allocation_storage=allocation["storage"] if allocation else None))
        expected=[(call,self.session.xbe.read_va(call,5)),(cave,self.session.xbe.read_va(cave,n))]
        record_size=RECORD
        if allocation:
            from .correlated_trace import RECORD_BYTES
            record_size=RECORD_BYTES
            expected.extend([(allocation["call"],self.session.xbe.read_va(allocation["call"],6)),(allocation["cave"],self.session.xbe.read_va(allocation["cave"],allocation["stub_bytes"]))])
        regions=monitor.readable_regions()
        def read(va,size):
            return b"".join(monitor.read_probe_bytes(va+i,min(64,size-i),regions) for i in range(0,size,64))
        def verify():
            if any(read(va,len(data))!=data for va,data in expected):raise PatchError("Running title does not match selected trace hook")
        verify()
        header=read(storage,HEADER)
        count,fault=struct.unpack("<II",header)
        if count!=self.skip+CAPACITY or fault:raise PatchError("Trace not complete or contention observed; do not interpret")
        raw=read(storage+HEADER,CAPACITY*record_size)
        if read(storage,HEADER)!=header or read(storage+HEADER,CAPACITY*record_size)!=raw:raise PatchError("Trace changed during capture; retry")
        verify()
        if allocation:
            from .correlated_trace import summarize as correlate
            return {"schema":"xbetune-presentation-allocation-v1","source_sha256":self.x.sha256(),"patched_sha256":self.session.xbe.sha256(),"skipped_calls":self.skip,"allocator_ordinal":allocation["ordinal"],"allocation_context":allocation["context"],**correlate(raw,tsc_hz=tsc_hz)}
        return {"schema":"xbetune-presentation-timestamps-v1","source_sha256":self.x.sha256(),"patched_sha256":self.session.xbe.sha256(),
                "skipped_calls":self.skip,**summarize(raw,tsc_hz=tsc_hz),
                "interpretation":"Finite selected call-entry timestamp intervals. Non-serializing RDTSC and instrumentation overhead apply. Not display frame times or a verified gameplay sample."}

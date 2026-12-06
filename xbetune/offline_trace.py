"""Read persisted bounded startup traces without XBDM.
No claim of live identity: pair each file with the exact local diagnostic
manifest and a fresh user test. Missing records do not prove a crash site.
"""
import struct
MAGIC=0x32425458
RECORD=64
MAX_RECORDS=38
ORDINALS={103:"KeGetCurrentIrql",187:"NtClose",190:"NtCreateFile",198:"NtFlushBuffersFile",236:"NtWriteFile"}

def capability(x):
    imports=getattr(x,"kernel_imports",{})
    slots={name:[va for va,o in imports.items() if o==ordinal] for ordinal,name in ORDINALS.items()}
    return {"available_import_slots":slots,"missing_or_ambiguous":[name for name,values in slots.items() if len(values)!=1],
            "injection_implemented":False,"reviewed_hook_builder_available":True,"note":"Reviewed conventional startup hook builder available; automatic selection, missing-import fallback and UI integration remain outstanding."}

def checksum(raw):
    value=2166136261
    for b in raw:value=((value^b)*16777619)&0xffffffff
    return value

def decode(raw,*,variant=None,site_count=19):
    if not isinstance(raw,(bytes,bytearray)) or len(raw)>MAX_RECORDS*RECORD:raise ValueError("Invalid trace length")
    if type(site_count)!=int or not 1<=site_count<=19:raise ValueError("Invalid site count")
    events=[];reason=None;seen=set();identity=variant
    for off in range(0,len(raw),RECORD):
        block=raw[off:off+RECORD]
        if len(block)!=RECORD:reason="partial trailing record";break
        magic,v,seq,site,phase,entered,returned,eax,*tail=struct.unpack("<16I",block)
        if identity is None:identity=v
        if (magic!=MAGIC or not v or v!=identity or seq!=len(events) or site>=site_count or phase not in (0,1)
            or (site,phase) in seen or entered<1 or returned>entered or (phase==1 and returned<1)
            or tail[-2]!=0 or checksum(block[:60])!=tail[-1]):
            reason="invalid or inconsistent record";break
        seen.add((site,phase))
        events.append(dict(sequence=seq,site=site,phase="return" if phase else "entry",entered=entered,returned=returned,
                           eax=eax if phase else None,stack_words=tail[:6]))
    return dict(variant=identity,events=events,valid_prefix_bytes=len(events)*RECORD,tail_problem=reason,
                complete=False,note="Persisted checkpoints only; missing records may reflect skipped I/O, a freeze, or logging failure.")

def compare(control,candidate,sites):
    """Compare first persisted returns at explicitly typed local sites.
    A raw register value is not a status code. Require same site list;
    caller must associate files with the exact paired diagnostic builds.
    """
    if not isinstance(sites,(tuple,list)) or not 1<=len(sites)<=19:raise ValueError("Invalid trace site descriptors")
    def returns(trace):
        return {e["site"]:e for e in trace["events"] if e["phase"]=="return"}
    a,b=returns(control),returns(candidate)
    results=[]
    for event in candidate["events"]:
        i=event["site"]
        if event["phase"]!="return" or i>=len(sites) or i not in a:continue
        kind=sites[i].get("return_type")
        av,bv=a[i]["eax"],event["eax"]
        if kind=="HRESULT" and not av&0x80000000 and bv&0x80000000:
            results.append({"site":i,"label":sites[i].get("label",""),"control_eax":av,"candidate_eax":bv,"sequence":event["sequence"],"kind":"new_hresult_failure"})
        elif kind=="pointer" and av and not bv:
            results.append({"site":i,"label":sites[i].get("label",""),"control_eax":av,"candidate_eax":bv,"sequence":event["sequence"],"kind":"new_null_pointer"})
    return {"differences":results,"first_observed_failure":results[0] if results else None,
            "control_records":len(control["events"]),"candidate_records":len(candidate["events"]),
            "identity_verified":False,"note":"First observed typed return difference, not necessarily ultimate cause."}

def failure_snapshots(raw,*,variant,sites):
    """Decode bounded failure-only traces with a local, reviewed site map.

    A kernel free-page sample is not contiguous capacity. Pool internal free
    bytes are not system free bytes. Earliest recorded failure need not be
    fatal, and absent records do not establish success or absence of failure.
    """
    if type(variant)!=int or not 1<=variant<=0xffffffff:raise ValueError("Invalid trace variant")
    if not isinstance(sites,(list,tuple)) or not 1<=len(sites)<=19:raise ValueError("Invalid local site map")
    kinds={"device_return","pool_failure","allocator_null"}
    if any(k not in kinds for k in sites):raise ValueError("Unknown failure trace site kind")
    if len(set(sites))!=len(sites):raise ValueError("Ambiguous failure trace site map")
    decoded=decode(raw,variant=variant,site_count=len(sites))
    observations=[]
    for e in decoded["events"]:
        if e["phase"]!="return" or e["entered"]!=1 or e["returned"]!=1:
            raise ValueError("Unexpected failure trace record")
        k=sites[e["site"]];args=e["stack_words"];pages=args[5]
        if pages!=0xffffffff and pages>32768:raise ValueError("Invalid sampled physical pages")
        r={"sequence":e["sequence"],"kind":k,
           "available_pages":None if pages==0xffffffff else pages,
           "sampled_available_bytes":None if pages==0xffffffff else pages*4096}
        if k=="device_return":
            r["hresult"]=e["eax"]
        else:
            if e["eax"]!=0:raise ValueError("Failure trace contains non-null result")
            r.update(requested_bytes=args[0],allocation_flags=args[1])
            if k=="pool_failure":
                cap,free,peak=args[2:5]
                valid=0<cap<=128*1024*1024 and free<=cap and peak<=cap
                r.update(pool_capacity_bytes=cap if valid else None,
                         pool_internal_free_bytes=free if valid else None,
                         pool_peak_accounted_bytes=peak if valid else None,
                         pool_fields_plausible=valid,
                         request_exceeds_reported_pool_free=bool(valid and args[0]>free))
                if valid:
                    r["pool_peak_utilization_ppm"]=peak*1000000//cap
                    r["pool_internal_free_fraction_ppm"]=free*1000000//cap
                    r["near_capacity_at_failure"]=free*100<=cap or (cap-peak)*100<=cap
                    r["pool_failure_with_system_headroom"]=bool(pages!=0xffffffff and pages*4096>=max(1024*1024,args[0]))
                    r["remaining_aggregate_covers_request"]=free>=args[0]
                    r["interpretation"]="Pool allocation rejected; aggregate free space is not largest allocatable block. Fragmentation, overhead or allocation constraints remain possible."
            else:r["caller_return_va"]=args[2]
        observations.append(r)
    return {"variant":variant,"observations":observations,
            "missing_site_kinds":[k for k in sites if not any(v["kind"]==k for v in observations)],
            "valid_prefix_bytes":decoded["valid_prefix_bytes"],"tail_problem":decoded["tail_problem"],
            "identity_verified":False,"complete":False,"qualified":False,
            "note":"First recorded visits only. Free pages sampled after the call or failure; pool fields are internal accounting. A missing record or sufficient total free bytes cannot exclude fragmentation, uninstrumented allocation failure or non-memory faults."}

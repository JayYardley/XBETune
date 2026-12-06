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
            "injection_implemented":False,"reviewed_hook_builder_available":True,"note":"Reviewed conventional startup hook builder available; automatic selection, missing-import fallback and UI integration remain outstanding."}}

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

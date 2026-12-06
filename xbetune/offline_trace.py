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
            "injection_implemented":False,"note":"Logger payload and offline decoder available; safe hook binding and import expansion not yet integrated."}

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

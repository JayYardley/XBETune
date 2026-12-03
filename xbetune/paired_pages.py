"""Reproducible paired physical-page diagnostics and capture import.

Identical observation code, addresses and storage in both copies; no HD edits.
The operator still identifies checkpoints, confirms fresh measurements and
matching test conditions. File hashes do not authenticate remote observations.
"""
import json
from pathlib import Path
from . import heap_comparison as C,heap_reduction,physical_pages_probe as P,stage_probe,arena_multi
from .analysis import Analyzer
from .runtime_graphics import checked_session
from .patch import PatchError
from .xbe import Xbe

NAMES=("original","reduced")

def _inputs(x,res,manifest):
    ids=C.identity(x,res,manifest)
    p=Path(manifest);m=heap_reduction.load_json(p)
    reduced=Xbe.load(str(p.with_name(m["output_filename"])))
    return ids,reduced,Analyzer(reduced,symbols=False).run()

def matching(x,res,reduced,rr):
    result=[]
    for _,_,call,cave,storage in P.suggestions(res):
        try:
            left=P.layout(x,res,call,cave,storage)
            right=P.layout(reduced,rr,call,cave,storage)
        except PatchError:continue
        if left==right:result.append((call,cave,storage))
    return result

def _generate(x,res,reduced,rr,addresses):
    if addresses not in matching(x,res,reduced,rr):raise ValueError("No matching supported physical statistics placement in both builds")
    outputs={}
    for name,source,analysis in (("original",x,res),("reduced",reduced,rr)):
        _,_,_,info=P.layout(source,analysis,*addresses)
        session=checked_session(source,P.recipes(source,analysis,*addresses))
        filename=name+".xbe"
        d=stage_probe.descriptor(source,session.xbe,filename,*addresses,"physical_pages",pair_info=info)
        outputs[name]=(session,d)
    return outputs

def prepare(x,res,manifest,destination,*,reviewed=False):
    if reviewed is not True:raise ValueError("Verify unused storage and single-owner statistics buffer in both builds")
    ids,reduced,rr=_inputs(x,res,manifest)
    choices=matching(x,res,reduced,rr)
    if not choices:raise ValueError("No identical supported existing statistics call and storage placement in both builds")
    addresses=choices[0]
    outputs=_generate(x,res,reduced,rr,addresses)
    root=Path(destination)
    pair={"schema":"xbetune-physical-comparison-pair-v1",**ids,"addresses":list(addresses),
          "diagnostics":{name:d for name,(_,d) in outputs.items()}}
    # Exclusive directory creation: never overwrite earlier results.
    root.mkdir()
    made=[]
    try:
        for name,(session,d) in outputs.items():
            p=root/(name+".xbe")
            with p.open("xb") as f:made.append(p);f.write(session.xbe.data)
            for suffix,obj in ((".xbetune-probe.json",d),(".xbetune-patch.json",session.journal())):
                p=root/(name+".xbe"+suffix)
                with p.open("x",encoding="utf-8") as f:made.append(p);json.dump(obj,f,indent=2)
        p=root/"pair.json"
        with p.open("x",encoding="utf-8") as f:made.append(p);json.dump(pair,f,indent=2)
    except Exception:
        for p in reversed(made):p.unlink(missing_ok=True)
        try:root.rmdir()
        except OSError:pass
        raise
    return root/"pair.json"

def load_pair(x,res,manifest,pair_path):
    ids,reduced,rr=_inputs(x,res,manifest)
    path=Path(pair_path);pair=heap_reduction.load_json(path)
    if pair.get("schema")!="xbetune-physical-comparison-pair-v1" or any(pair.get(k)!=v for k,v in ids.items()):
        raise ValueError("Pair does not match the isolated experiment")
    a=pair.get("addresses")
    if not isinstance(a,list) or len(a)!=3 or any(type(v)!=int or not 0x10000<=v<0x80000000 for v in a):
        raise ValueError("Invalid paired placement")
    outputs=_generate(x,res,reduced,rr,tuple(a))
    expected={name:d for name,(_,d) in outputs.items()}
    if pair.get("diagnostics")!=expected:raise ValueError("Diagnostic identities do not match reproducible pair")
    for name,(session,d) in outputs.items():
        if Xbe.load(str(path.parent/(name+".xbe"))).sha256()!=session.xbe.sha256() or heap_reduction.load_json(path.parent/(name+".xbe.xbetune-probe.json"))!=d:
            raise ValueError("Diagnostic executable or descriptor changed")
    # Local-only signatures distinguish the two builds, whose diagnostic
    # hook and wrapper bytes are deliberately identical.
    m=heap_reduction.load_json(manifest)
    arenas=[a for a,_ in arena_multi.groups(x,res)
            if m["patch_ids"]==[f"arena-reduction-{a.call:x}-size",f"arena-reduction-{a.call:x}-end"]]
    if len(arenas)!=1:raise ValueError("Missing unique reduced arena identity")
    a=arenas[0];ins=res.disasm_function(a.call)
    i=next((i for i,v in enumerate(ins) if v[0]==a.call),-1)
    if i<1 or i+3>=len(ins):raise ValueError("Missing capacity instruction signatures")
    spans=[(ins[j][0],ins[j][1]) for j in (i-1,i+3)]
    signatures={name:[(va,session.xbe.read_va(va,n)) for va,n in spans] for name,(session,_) in outputs.items()}
    if any(a[0]!=b[0] or not a[1] or not b[1] or a[1]==b[1] for a,b in zip(signatures["original"],signatures["reduced"])):
        raise ValueError("Diagnostic role cannot be distinguished by capacity instructions")
    return {**ids,"diagnostics":expected,"role_signatures":signatures}

def sample_value(pair,name,sample):
    if name not in NAMES:raise ValueError("Invalid diagnostic role")
    d=pair["diagnostics"][name]
    if not isinstance(sample,dict) or sample.get("schema")!="xbetune-stage-sample-v1" or sample.get("mode")!="physical_pages" or sample.get("source_sha256")!=d["source_sha256"] or sample.get("patched_sha256")!=d["patched_sha256"]:
        raise ValueError("Capture does not match this diagnostic executable")
    n,fault,total,available,minimum=(sample.get(k) for k in ("successful_queries","fault_flags","total_pages","available_pages","minimum_observed_available_pages"))
    if any(type(v)!=int for v in (n,fault,total,available,minimum)) or fault or not 0<n<=0xffffffff or not 0<=minimum<=available<=total<=P.MAX_PAGES or total!=pair["ram_mib"]*1048576//4096:
        raise ValueError("Capture lacks valid physical page statistics for selected RAM")
    return n,available,heap_reduction._utc(sample.get("utc"))

def compare(pair,rows,captures,*,environment,attested=False):
    if attested is not True:raise ValueError("Confirm same hardware and fresh query at each matched checkpoint; restart between runs")
    if not isinstance(rows,list) or len(rows)!=C.RUNS*len(C.STAGES):raise ValueError("Invalid checkpoint rows")
    if not isinstance(captures,dict) or any(type(i)!=tuple or len(i)!=2 or type(i[0])!=int or not 0<=i[0]<len(rows) or i[1] not in NAMES for i in captures):
        raise ValueError("Invalid capture positions")
    clean=[];last={};seen=set()
    for i,row in enumerate(rows):
        r=dict(row)
        for name in NAMES:
            s=captures.get((i,name))
            r[name+"_free_pages"]=None
            if s is None:continue
            n,value,t=sample_value(pair,name,s)
            key=(name,i//len(C.STAGES))
            stamp=(name,t)
            if stamp in seen or (key in last and (n<=last[key][0] or t<=last[key][1])):
                raise ValueError("Repeated or stale capture; collect a fresh successful query at each checkpoint")
            # The user attests a restart; counts alone cannot prove one.
            if key not in last and (name,key[1]-1) in last and t<=last[(name,key[1]-1)][1]:
                raise ValueError("Second run captures must follow first run")
            last[key]=(n,t);seen.add(stamp)
            r[name+"_free_pages"]=value
        clean.append(r)
    result=C.compare(pair,clean,method="kernel_physical_pages",environment=environment,attested=True)
    result["measurement_evidence"]="matched_instrumented_query_captures"
    result["diagnostic_sha256"]={name:pair["diagnostics"][name]["patched_sha256"] for name in NAMES}
    result["warning"]+=" Both binaries contain identical observation instrumentation. Query time may precede checkpoint; freshness and comparable game state are operator-attested."
    return result

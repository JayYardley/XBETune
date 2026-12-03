"""Portable structural strategy leads, never transferable patch recipes.

Only independently generated single-function immediate edits qualify.
Exact normalized function context and mutation shape are hashed together;
no addresses, original instructions, executable bytes or names are exported.
A matching hash is not proof of a shared engine or compatibility.
"""
from collections import Counter,defaultdict
import hashlib,json,struct
from . import reports as R
from .fingerprint import normalize
from .research_patch import _checked_immediate

KINDS=("present-structure","lean-present","viewport","render-surface","size-structure","computed-dimensions","linear-layout","allocated-layout")
SCHEMA="xbetune-strategy-v1"

def clean(value):
    if not isinstance(value,dict) or value.get("schema")!=SCHEMA or value.get("kind") not in KINDS or not R.hashval(value.get("signature")):return None
    return {"schema":SCHEMA,"kind":value["kind"],"signature":value["signature"]}

class Index:
    def __init__(self,x,res):
        self.x=x;self.res=res
        self.counts=Counter(f.fp.exact for f in getattr(res,"funcs",{}).values() if getattr(f,"fp",None))
        self.contexts={}
    def context(self,f):
        if f.va in self.contexts:return self.contexts[f.va]
        self.contexts[f.va]=None
        if not f.fp or self.counts[f.fp.exact]!=1 or not 8<=f.fp.n<300 or not 0<f.size<=8192:return None
        ins=self.res.disasm_function(f.va)
        if len(ins)!=f.fp.n or any(m==".byte" for _,_,m,_ in ins):return None
        cursor=f.va
        for va,n,_,_ in ins:
            if va!=cursor or not 1<=n<=15:return None
            cursor+=n
        if cursor!=f.va+f.size:return None
        fine,_,_=normalize(ins,lambda v:self.x.section_of_va(v) is not None,self.x.kernel_imports)
        result=(ins,hashlib.sha256(json.dumps(fine,separators=(",",":")).encode()).hexdigest())
        self.contexts[f.va]=result
        return result
    def signature(self,exp):
        if not exp.ready or len(exp.touched)!=1 or exp.touched[0] not in KINDS or exp.target!=(1280,720):return None
        kind=exp.touched[0]
        if exp.key!="research-"+kind+"-"+R.plan_hash(exp.recipes)[:16] or not 1<=len(exp.recipes)<=8:return None
        # Resolve each independently validated immediate to the same full
        # unique function. Reject truncated, ambiguous or data-only matches.
        if not hasattr(self.res,"func_at") or not hasattr(self.res,"disasm_function"):return None
        f=self.res.func_at(exp.recipes[0].va)
        if not f:return None
        context=self.context(f)
        if context is None:return None
        ins,fp=context;edits=[]
        for rec in exp.recipes:
            if len(rec.expected)!=4 or len(rec.new)!=4 or rec.expected==rec.new or self.x.read_va(rec.va,4)!=rec.expected:return None
            if self.res.func_at(rec.va) is not f:return None
            match=next(((i,va,n) for i,(va,n,_,_) in enumerate(ins) if va<=rec.va and rec.va+4<=va+n),None)
            if match is None:return None
            i,va,n=match
            if not _checked_immediate(self.x,{"insn_va":va,"insn_len":n,"imm_va":rec.va,"imm":struct.unpack("<I",rec.expected)[0]}):return None
            edits.append((i,rec.va-va,rec.expected.hex(),rec.new.hex()))
        if len(set(i for i,_,_,_ in edits))!=len(edits):return None
        signature=hashlib.sha256(json.dumps([SCHEMA,kind,fp,sorted(edits),exp.target],separators=(",",":")).encode()).hexdigest()
        return {"schema":SCHEMA,"kind":kind,"signature":signature}

def rank_hint(signature,reports,source,hardware):
    """At most +/-6 points; each distinct revision votes once.

    Require complete identical hardware, a baseline, ordinary 720p report,
    and exact strategy signature. Conflicting revisions cast no vote.
    No effect on eligibility, write addresses, or automatic patch approval.
    """
    signature=clean(signature)
    h=R.hardware_key({"hardware":hardware})
    if signature is None or any(v is None or v=="unknown" for v in h) or hardware.get("environment")!="original_xbox":return 0
    revisions=defaultdict(set);seen={};conflicts=set()
    for r in reports:
        if not R.valid(r) or r["source_sha256"]==source or r["source_sha256"]==r["patched_sha256"]:continue
        if r.get("stage")!="research-"+signature["kind"]+"-"+str(r.get("plan_sha256",""))[:16] or not R.hashval(r.get("plan_sha256")):continue
        if r.get("target")!=[1280,720] or r.get("baseline")!="yes" or r.get("author")!="XBETune" or R.hardware_key(r)!=h or clean(r.get("strategy_signature"))!=signature:continue
        if r["outcome"] not in ("works","black_screen","freeze","crash"):continue
        record=(r["source_sha256"],r["patched_sha256"],r["plan_sha256"],r["outcome"])
        rid=r["report_id"]
        if rid in seen and seen[rid]!=record:conflicts.add(rid)
        else:seen[rid]=record
    for rid,(src,_,__,outcome) in seen.items():
        if rid not in conflicts:revisions[src].add(outcome=="works")
    votes=[1 if v=={True} else -1 if v=={False} else 0 for v in revisions.values()]
    return max(-6,min(6,2*sum(votes)))

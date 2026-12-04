"""Credited adapter for Xbox HD Patcher format 2 definitions by Mulzoffh."""
from pathlib import Path
import hashlib,json,re
from dataclasses import dataclass
from .xbe import Xbe

AUTHOR="Mulzoffh"
SOURCE="https://github.com/mulzoffh/xbox-hd-patcher"
REVISION="8d13f55bebbe1f8546c33e4795a5caa0589b012d"
ROOT=Path(__file__).resolve().parent/"vendor"/"hd_patcher"
class CatalogError(ValueError):pass
def md5(data):return hashlib.md5(data,usedforsecurity=False).hexdigest()
def sha256(data):return hashlib.sha256(data).hexdigest()
def validate(g):
    n=len(g["options"]);size=g["size"]
    if g["format"]!=2 or not 1<=n<=12 or len(g["sizes"])!=n or not 4<=size<=256*1024*1024:raise CatalogError("Invalid catalog definition")
    if any(type(s)!=int or not size<=s<=256*1024*1024 for s in g["sizes"]):raise CatalogError("Invalid output size")
    if g["combos"].get("0"*n)!=g["md5"]:raise CatalogError("Missing retail hash")
    for key,h in g["combos"].items():
        if len(key)!=n or set(key)-{"0","1"} or not re.fullmatch("[0-9a-f]{32}",h):raise CatalogError("Invalid combination hash")
    for group in g["groups"]:
        needs=group["needs"]
        if not needs or any(type(k)!=int or not 0<=k<n for k in needs):raise CatalogError("Invalid option group")
        for offset,old,new in group["runs"]:
            a,b=bytes.fromhex(old),bytes.fromhex(new)
            if type(offset)!=int or offset<0 or not a or len(a)!=len(b) or offset+len(b)>max(g["sizes"]):raise CatalogError("Invalid patch span")
    return g
def load_catalog(root=ROOT):
    games=[validate(json.loads(p.read_text(encoding="utf-8-sig"))) for p in sorted(Path(root).glob("*.json"))]
    if not games:raise CatalogError("Bundled Xbox HD Patcher catalog missing")
    return games
@dataclass
class Match:
    game:dict
    key:str
    original:bytes
    input_sha256:str
def build(g,base,key):
    if len(base)!=g["size"] or md5(base)!=g["md5"]:raise CatalogError("Retail input hash mismatch")
    if key not in g["combos"]:raise CatalogError("Unsupported option combination")
    size=max([g["size"]]+[s for s,k in zip(g["sizes"],key) if k=="1"])
    out=bytearray(base);out.extend(bytes(size-len(base)))
    # Upstream group activation is OR, not AND.
    for group in g["groups"]:
        if not any(key[k]=="1" for k in group["needs"]):continue
        for offset,old,new in group["runs"]:
            a,b=bytes.fromhex(old),bytes.fromhex(new)
            original=base[offset:offset+len(a)];original+=bytes(len(a)-len(original))
            if original!=a or offset+len(b)>size:raise CatalogError("Original patch bytes do not match")
            out[offset:offset+len(b)]=b
    if md5(out)!=g["combos"][key]:raise CatalogError("Upstream expected output MD5 mismatch — nothing saved")
    return bytes(out)
def identify(data,games):
    h=md5(data);matches=[]
    for g in games:
        for key,expected in g["combos"].items():
            if h!=expected or len(data)<g["size"]:continue
            size=g["size"];base=bytearray(data[:size])
            for group in g["groups"]:
                for offset,old,_ in group["runs"]:
                    a=bytes.fromhex(old)
                    if offset<size:base[offset:min(size,offset+len(a))]=a[:size-offset]
            base=bytes(base)
            try:
                if build(g,base,key)!=data:continue
            except CatalogError:continue
            matches.append(Match(g,key,base,sha256(data)))
    if len(matches)>1:raise CatalogError("Ambiguous catalog match")
    return matches[0] if matches else None
def legacy(data,games):
    h=md5(data)
    return [(g["name"],g["known_builds"][h]) for g in games if h in g.get("known_builds",{})]
def export(match,key,path):
    data=build(match.game,match.original,key);Xbe(data)
    p=Path(path);report=Path(str(p)+".xbetune-lab.json")
    meta={"schema":"xbetune-lab-v1","stage":"mulzoffh-"+match.game["id"],"output_filename":p.name,
          "source_sha256":sha256(match.original),"patched_sha256":sha256(data),"input_sha256":match.input_sha256,
          "source_md5":match.game["md5"],"output_md5":md5(data),"expected_md5":match.game["combos"][key],
          "author":AUTHOR,"project":"Xbox HD Patcher","source_url":SOURCE,"source_revision":REVISION,
          "option_key":key,"options":[o["id"] for o,k in zip(match.game["options"],key) if k=="1"],
          "title_id":str(Xbe(match.original).identity().get("title_id","")),
          "target_resolution":[],"tests":[],"evidence_status":"upstream_hash_verified_not_runtime_verified"}
    from .online_safety import notice
    meta["online_safety"]=notice()
    made=[]
    try:
        with p.open("xb") as f:made.append(p);f.write(data)
        with report.open("x",encoding="utf-8") as f:made.append(report);json.dump(meta,f,indent=2)
    except Exception:
        for v in reversed(made):v.unlink(missing_ok=True)
        raise
    return meta

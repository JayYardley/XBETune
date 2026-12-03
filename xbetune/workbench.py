"""Independent workbench tools built on the existing analyzer and test lab.

Engine strings are leads, never proof of engine identity. Pipeline relationships
are a classification of static findings, not a captured GPU execution trace.
"""
from __future__ import annotations
from dataclasses import dataclass,asdict
from pathlib import Path
import hashlib
import json
import re
import struct
import zlib
from . import budget,test_lab
from .patch import PatchError,PatchSession
from .xbe import Xbe

ENGINE_MARKERS={
    "RenderWare":(b"renderware",b"rwengine",b"rwcore",b"rasterd3d8"),
    "Unreal Engine":(b"unreal engine",b"unrealengine",b"uobject",b"ugameengine"),
    "id Tech":(b"id software",b"idtech",b"quake",b"r_render"),
    "Gamebryo / NetImmerse":(b"gamebryo",b"netimmerse",b"nistream",b"nirenderer"),
    "Bink video middleware":(b"bink video",b"binkopen",b"binkdo frame",b"binkdoframe"),
    "Miles sound middleware":(b"miles sound system",b"mss32",b"ail_startup"),
}
def engine_leads(result,limit_bytes=32*1024*1024):
    if result is None:return []
    if not 1<=limit_bytes<=128*1024*1024:raise ValueError("Invalid scan budget")
    hits={k:set() for k in ENGINE_MARKERS}; remaining=limit_bytes
    for s in result.xbe.sections:
        if not remaining:break
        raw=bytes(result.xbe.data[s.raw_addr:s.raw_addr+min(s.raw_size,remaining)])
        remaining-=len(raw)
        low=raw.lower()
        for engine,markers in ENGINE_MARKERS.items():
            for m in markers:
                if m in low or m.decode("ascii").encode("utf-16le") in low:
                    hits[engine].add(m.decode())
    return [{"engine":k,"markers":sorted(v),"confidence":"multiple leads" if len(v)>1 else "single lead",
             "scope":"middleware" if "middleware" in k else "engine candidate"} for k,v in hits.items() if v]

STAGES={
 "Display and presentation":{"resolution_setup","resolution_pair","mode_dependent_resolution","resolution_table","video_kernel","video_flags","d3d_callsite"},
 "Camera and projection":{"projection_matrix","projection_call","projection_setup","aspect_constant","fov_constant","widescreen_path"},
 "Viewport and screen space":{"viewport_setup","screen_constant"},
 "Render targets and textures":{"render_target","texture"},
 "Memory and allocations":{"memory_alloc"},
 "External files and I/O":{"external_asset","file_io"},
 "Graphics API symbols":{"d3d_symbol"},
}
def pipeline(result):
    groups={s:[] for s in STAGES};groups["Other research"]=[]
    if result is None:return groups
    for f in result.findings:
        category=next((s for s,c in STAGES.items() if f.category in c),"Other research")
        groups[category].append({"id":f.id,"va":f.va,"function":f.func_va,"title":f.title,
                                  "category":f.category,"confidence":f.confidence})
    return groups

@dataclass(frozen=True)
class HardwareProfile:
    name:str="Stock Xbox"
    ram_mb:int=64
    cpu_mhz:int=733
    encoder:str="Unknown"
    bios:str=""
    cable:str="component"
    region:str="Unknown"
    environment:str="original_xbox"
    def __post_init__(self):
        if self.ram_mb not in (64,128,256) or not 100<=self.cpu_mhz<=2000:
            raise ValueError("Unsupported RAM or CPU profile")
        if self.environment not in ("original_xbox","xemu"):raise ValueError("Invalid environment")
        if self.cable not in ("component","composite","svideo"):raise ValueError("Invalid cable")
        if not self.name.strip():raise ValueError("Profile needs a name")
    def estimate(self,width,height,image_size=0,buffers=1,msaa=1):
        if width not in (640,720,1280,1920) or height not in (480,720,1080) or buffers not in (1,2) or msaa not in (1,2,4):
            raise ValueError("Unsupported video configuration")
        return budget.model(dict(width=width,height=height,back_buffers=buffers,msaa=msaa),
                            dict(width=640,height=480),image_size,(self.ram_mb,))
    def to_json(self):return asdict(self)

def campaign_variants(result,profile,target=(1280,720)):
    # Existing lab accepts 64/128 only. Higher RAM uses its conservative 128 MB
    # gate, and the campaign records actual hardware separately.
    return test_lab.experiments(result,target=target,ram_mb=min(profile.ram_mb,128),cable=profile.cable)

def create_campaign(xbe,result,profile,target,folder,*,baseline=False,recovery=False):
    """Export all ready unique cumulative variants. Never write inside source folder."""
    dest=Path(folder).resolve(strict=True)
    if not dest.is_dir():raise ValueError("Choose an existing output folder")
    if xbe.path:
        src=Path(xbe.path).resolve().parent
        # Sibling campaign folder recommended; avoid original game tree.
        if dest==src or src in dest.parents:raise PatchError("Choose a folder outside the original game directory")
    created=[];blocked=[];seen=set()
    variants=campaign_variants(result,profile,target)
    if recovery:
        from .reports import reduced_variants
        variants+=test_lab.memory_recovery_variants(xbe,result,target=target,ram_mb=min(profile.ram_mb,128),cable=profile.cable)
        parent=next((v for v in reversed(variants[:3]) if v.ready),None)
        if parent:variants+=reduced_variants(parent,xbe,result)[:8]
    if baseline:
        import tempfile
        sub=Path(tempfile.mkdtemp(prefix="baseline-",dir=dest))
        out=sub/"default.xbe";out.write_bytes(bytes(xbe.data))
        manifest=sub/"default.xbe.xbetune-lab.json";h=xbe.sha256()
        manifest.write_text(json.dumps({"schema":"xbetune-lab-v1","stage":"baseline","source_sha256":h,"patched_sha256":h,
            "output_filename":"default.xbe","target_resolution":list(target),"title_id":str(xbe.identity().get("title_id","")),
            "patch_ids":[],"tests":[],"quality":"UNMODIFIED_BASELINE"},indent=2),encoding="utf-8")
        created.append({"stage":"baseline","output":str(out),"manifest":str(manifest),"sha256":h,"profile":profile.to_json(),"target":list(target)})
    for v in variants:
        if not v.ready:
            blocked.append({"stage":v.key,"reason":"; ".join(v.evidence+v.warnings)});continue
        key=tuple(sorted((r.va,r.new) for r in v.recipes))
        if key in seen:
            blocked.append({"stage":v.key,"reason":"Identical patch bytes to earlier variant"});continue
        seen.add(key)
        # Allocate a fresh directory per variant; no name clashes or overwrites.
        import tempfile
        sub=Path(tempfile.mkdtemp(prefix=f"{v.key}-",dir=dest))
        try:
            record=test_lab.save_experiment(xbe,result,v,sub/"default.xbe",ram_mb=min(profile.ram_mb,128),active_mode="auto",cable=profile.cable)
            record.update(stage=v.key,profile=profile.to_json(),target=list(target))
            created.append(record)
        except Exception as exc:
            blocked.append({"stage":v.key,"reason":str(exc)})
            if not any(sub.iterdir()):sub.rmdir()
    return {"source_sha256":xbe.sha256(),"variants":created,"blocked":blocked}

def outcome_summary(observation):
    """Do not convert ambiguous evidence or successful launch into game success."""
    if observation.get("exited_before_timeout"):return "emulator exited early"
    if observation.get("boots") is False:return "reported boot failure"
    if observation.get("video_displayed") is False:return "reported display failure"
    if observation.get("hud_ok") is False:return "reported HUD problem"
    if observation.get("perspective_ok") is False:return "reported projection problem"
    if observation.get("boots") and observation.get("video_displayed"):return "reported boot and display"
    return "unverified telemetry"

def record_observation(kb,source_sha,patched_sha,profile,observation,stage):
    for h in (source_sha,patched_sha):
        if not re.fullmatch(r"[0-9a-f]{64}",h):raise ValueError("Invalid XBE SHA256")
    ev=kb.add_event("workbench_experiment",sha=source_sha,patched_sha=patched_sha,
                    stage=stage,hardware=profile.to_json(),observation=observation,
                    assessment=outcome_summary(observation))
    kb.save()
    return ev

def patch_runs(source,target):
    if len(source)!=len(target):raise PatchError("Only length-preserving patch export is supported")
    # Find equal/changed runs efficiently at byte granularity.
    i=0;n=len(source)
    while i<n:
        equal=source[i]==target[i];start=i;i+=1
        while i<n and (source[i]==target[i])==equal:i+=1
        yield equal,start,i

def ips_bytes(source,target):
    if len(source)!=len(target) or len(source)>0x1000000:raise PatchError("IPS requires equal lengths within 16 MiB")
    out=bytearray(b"PATCH")
    for equal,start,end in patch_runs(source,target):
        if equal:continue
        while start<end:
            stop=min(end,start+65535)
            # 0x454f46 is reserved for EOF. Include preceding unchanged byte.
            a=start-1 if start==0x454f46 else start
            if stop-a>65535:stop=a+65535
            out.extend(a.to_bytes(3,"big")+ (stop-a).to_bytes(2,"big")+target[a:stop])
            start=stop
    return bytes(out)+b"EOF"

def bps_number(n):
    if n<0:raise ValueError("Negative BPS number")
    out=bytearray()
    while True:
        v=n&127;n>>=7
        if n==0:out.append(v|128);return bytes(out)
        out.append(v);n-=1

def bps_bytes(source,target):
    if len(source)!=len(target):raise PatchError("Only length-preserving BPS exports supported")
    out=bytearray(b"BPS1"+bps_number(len(source))+bps_number(len(target))+bps_number(0))
    for equal,start,end in patch_runs(source,target):
        out.extend(bps_number(((end-start-1)<<2)|(0 if equal else 1)))
        if not equal:out.extend(target[start:end])
    out.extend(struct.pack("<II",zlib.crc32(source)&0xffffffff,zlib.crc32(target)&0xffffffff))
    out.extend(struct.pack("<I",zlib.crc32(out)&0xffffffff))
    return bytes(out)

def export_patch(original,modified,out,fmt):
    original=Path(original).resolve(strict=True);modified=Path(modified).resolve(strict=True)
    source=original.read_bytes();target=modified.read_bytes()
    Xbe(source);Xbe(target)
    if source==target:raise PatchError("The two executables are identical")
    payload={"IPS":ips_bytes,"BPS":bps_bytes}[fmt](source,target)
    path=Path(out);side=Path(str(path)+".json")
    meta={"schema":"xbetune-portable-patch-v1","format":fmt,"source_sha256":hashlib.sha256(source).hexdigest(),
          "target_sha256":hashlib.sha256(target).hexdigest(),"patch_sha256":hashlib.sha256(payload).hexdigest(),
          "provenance":"user-selected binary diff; not proof of independent authorship or hardware compatibility"}
    made=[]
    try:
        with path.open("xb") as f:made.append(path);f.write(payload)
        with side.open("x",encoding="utf-8") as f:made.append(side);json.dump(meta,f,indent=2)
    except Exception:
        for p in reversed(made):p.unlink(missing_ok=True)
        raise
    return meta

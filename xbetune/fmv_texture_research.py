"""Read-only Bink asset and texture-path research, not a decoder or patcher.

Container dimensions are not necessarily allocated texture dimensions.
No movie content is modified, copied, decoded, or uploaded.
"""
from collections import defaultdict, deque, Counter
import os
from pathlib import Path
import re
import stat
import struct

MAX_FILES=512
MAX_ENTRIES=50000
MAX_DIRS=4096
MAX_GRAPH_EDGES=131072
MAX_GRAPH_FUNCTIONS=65536
MAX_ROOTS=64
MAX_NODES=128
MAX_DEPTH=4
MAX_LEADS=32
MAX_AUDIO=256
BIK_TAGS={b"BIKb",b"BIKf",b"BIKg",b"BIKh",b"BIKi",b"BIKk"}

def estimate(width,height):
    if any(type(v) is not int or not 1<=v<=4096 for v in (width,height)):
        raise ValueError("Unsupported movie dimension")
    pixels=width*height
    return {"hypothetical_32bit_texture_bytes":4*pixels,
            "hypothetical_16bit_texture_bytes":2*pixels,
            "nominal_difference_bytes":2*pixels,
            "actual_texture_dimensions_verified":False,
            "physical_savings_verified":False}

def parse_header(raw,file_size):
    """Conservative subset of Bink 1 header, not frame/index validation.

    Offsets checked against FFmpeg libavformat/bink.c. Only the first
    44 bytes are interpreted; no allocation based on the frame count.
    """
    if len(raw)<44 or raw[:4] not in BIK_TAGS or type(file_size) is not int:
        raise ValueError("Unsupported Bink 1 header")
    size,frames,largest,unused,w,h,num,den,flags,audio=struct.unpack_from("<10I",raw,4)
    declared=size+8
    if not 44<=declared<=file_size or not 1<=frames<=1000000 or not 0<largest<=declared:
        raise ValueError("Invalid Bink size or frame count")
    if not 1<=w<=4096 or not 1<=h<=4096 or not num or not den or audio>MAX_AUDIO:
        raise ValueError("Unsupported Bink dimensions, timing or track count")
    index_end=44+(4 if raw[:4]==b"BIKk" else 0)+12*audio+4*frames
    if index_end>=declared:raise ValueError("Bink metadata exceeds declared file")
    return {"codec":"bink1","revision":chr(raw[3]),"width":w,"height":h,
            "frames":frames,"fps_numerator":num,"fps_denominator":den,
            "audio_tracks":audio,"largest_encoded_frame_bytes":largest,
            "declared_container_bytes":declared,"trailing_bytes":file_size-declared,
            "header_only":True,"frame_index_validated":False,
            "texture_estimate":estimate(w,h)}

def assets(root,*,stopped=lambda:False):
    """Only explicitly supplied staged game media. Never scan adjacent XBE files."""
    out={"schema":"xbetune-fmv-assets-v1","status":"unavailable","assets":[],
         "invalid_or_unsupported":0,"skipped_links_or_special":0,
         "entries_examined":0,"truncated":False,"cancelled":False,
         "patch_eligible":False,"runtime_movie_usage_verified":False}
    if root is None:return out
    root=Path(root)
    if root.is_symlink() or not root.is_dir():return out
    todo=[root];directories=0;files=0
    out["status"]="header_inventory"
    while todo:
        if stopped():out["cancelled"]=True;out["truncated"]=True;break
        if directories>=MAX_DIRS:out["truncated"]=True;break
        base=todo.pop();directories+=1
        try:
            with os.scandir(base) as scan:
                for entry in scan:
                    if stopped():out["cancelled"]=True;out["truncated"]=True;break
                    if out["entries_examined"]>=MAX_ENTRIES:
                        out["truncated"]=True;break
                    out["entries_examined"]+=1
                    try:
                        if entry.is_symlink():
                            out["skipped_links_or_special"]+=1;continue
                        if entry.is_dir(follow_symlinks=False):
                            if len(todo)+directories>=MAX_DIRS:
                                out["truncated"]=True;break
                            todo.append(Path(entry.path));continue
                        if Path(entry.name).suffix.lower() not in (".bik",".bink"):continue
                        if not entry.is_file(follow_symlinks=False):
                            out["skipped_links_or_special"]+=1;continue
                        if files>=MAX_FILES:out["truncated"]=True;break
                        files+=1
                        # O_NOFOLLOW where supported; verify a regular file
                        # again after opening. Read fixed metadata only.
                        fd=os.open(entry.path,os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
                        with os.fdopen(fd,"rb") as f:
                            st=os.fstat(f.fileno())
                            if not stat.S_ISREG(st.st_mode):raise ValueError("Nonregular media")
                            row=parse_header(f.read(44),st.st_size)
                        # Local inventory only; do not embed absolute paths.
                        row["relative_path"]=Path(entry.path).relative_to(root).as_posix()
                        out["assets"].append(row)
                    except (OSError,ValueError):
                        out["invalid_or_unsupported"]+=1
                if out["truncated"]:break
        except OSError:
            out["truncated"]=True;break
    out["assets"].sort(key=lambda v:(-v["texture_estimate"]["nominal_difference_bytes"],v["relative_path"].casefold()))
    out["valid_header_count"]=len(out["assets"])
    out["maximum_single_texture_nominal_difference_bytes"]=max(
        (r["texture_estimate"]["nominal_difference_bytes"] for r in out["assets"]),default=None)
    return out

def normalized(name):
    return re.sub(r"[^a-z0-9]","",name.lower()) if isinstance(name,str) else ""

def role(name):
    n=normalized(name)
    if "binkcopytobuffer" in n:return "decoder_copy"
    if "binkopen" in n:return "decoder_open"
    if "binkclose" in n:return "decoder_close"
    if "d3d" in n:
        if "createtexture" in n or "createimagesurface" in n:return "texture_create"
        if "lockrect" in n and "unlockrect" not in n:return "texture_lock"
        if "unlockrect" in n:return "texture_unlock"
        if "settexture" in n and "settexturestage" not in n:return "texture_bind"
        if "release" in n:return "resource_release"
    return None

def paths(res,*,stopped=lambda:False):
    """Named direct-call neighborhood, never selector/consumer proof."""
    funcs=getattr(res,"funcs",{}) or {}
    callers=defaultdict(set);roots=set();edges=0;truncated=False
    for i,(va,f) in enumerate(funcs.items()):
        if stopped() or i>=MAX_GRAPH_FUNCTIONS:truncated=True;break
        for _,target in getattr(f,"calls",()):
            if edges>=MAX_GRAPH_EDGES:truncated=True;break
            edges+=1
            callers[target].add(va)
            if role(getattr(funcs.get(target),"name",None))=="decoder_copy":
                roots.add(va)
                if len(roots)>MAX_ROOTS:truncated=True;break
        if truncated:break
    leads=[]
    for root in sorted(roots)[:MAX_ROOTS]:
        if stopped():truncated=True;break
        queue=deque([(root,0)])
        seen=set();found=Counter();unresolved=0;limited=False
        # Examine the caller and immediate parent(s) independently. Do not
        # merge unrelated decoder roots into one imagined movie path.
        parents=sorted(callers[root])
        if len(parents)>8:limited=True
        queue.extend((p,1) for p in parents[:8])
        visited_edges=0
        while queue:
            va,depth=queue.popleft()
            if va in seen:continue
            if stopped() or len(seen)>=MAX_NODES:limited=True;break
            seen.add(va)
            f=funcs.get(va)
            if f is None:unresolved+=1;continue
            r=role(getattr(f,"name",None))
            if r:found[r]+=1
            for _,target in getattr(f,"calls",()):
                visited_edges+=1
                if visited_edges>4096:limited=True;break
                if target not in funcs:unresolved+=1;continue
                if target in seen:continue
                if depth>=MAX_DEPTH:limited=True;continue
                queue.append((target,depth+1))
            if visited_edges>4096:break
        if found.get("decoder_copy"):
            leads.append({"decoder_copy_parent_va":root,"named_roles":dict(found),
                "functions_examined":len(seen),"unresolved_direct_edges":unresolved,
                "truncated":limited,"texture_path_lead":all(found.get(k) for k in
                   ("decoder_copy","texture_create","texture_lock")),
                "selector_verified":False,"format_mapping_verified":False,
                "pitch_flow_verified":False,"consumer_coverage_verified":False,
                "release_lifetime_verified":False,"patch_eligible":False})
        if len(leads)>=MAX_LEADS:
            truncated=True;break
    return {"schema":"xbetune-fmv-texture-paths-v1","leads":leads,
            "root_scan_edges":edges,"truncated":truncated or any(r["truncated"] for r in leads),
            "patch_eligible":False,"note":"Named call neighborhoods only; stripped/LTCG code may require structural recovery."}

def review(asset_inventory,path_inventory):
    valid=asset_inventory.get("valid_header_count",0)
    leads=path_inventory.get("leads",[])
    ready=any(v.get("texture_path_lead") for v in leads)
    return {"status":"inspect_native_format_selector" if ready else
                     "locate_decoder_texture_path" if valid else "insufficient_fmv_evidence",
            "asset_headers":valid,"named_texture_path_leads":sum(bool(v.get("texture_path_lead")) for v in leads),
            "required_dependencies":["native_selector_and_all_callers","pixel_format_and_bytes_per_pixel",
                 "decoder_conversion_mode","lock_pitch_and_dimensions","texture_sampling_and_alpha",
                 "allocation_failure_cleanup","release_and_repeated_playback"],
            "decoder_working_set_savings_verified":False,"physical_savings_verified":False,
            "patch_eligible":False}

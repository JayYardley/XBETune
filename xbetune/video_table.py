"""Packed AV table evidence, separate from bare width/height arrays.

Known mode identifiers are cross-checked against the public nxdk HAL
(lib/hal/video.c, https://github.com/XboxDev/nxdk). This is a subset,
not the proprietary SDK's four complete table layouts. No mode forcing.
"""
import numpy as np
import struct

# Mode word -> dimensions, output family (not a complete selector contract).
WORDS={
    0x44030307:(640,480,"PAL50"),0x44040408:(720,480,"PAL50"),
    0x0401010B:(640,480,"PAL60"),0x0402020C:(720,480,"PAL60"),
    0x04010101:(640,480,"NTSC-M SD"),0x04020202:(720,480,"NTSC-M SD"),
    0x04010103:(640,480,"NTSC-J SD"),0x04020204:(720,480,"NTSC-J SD"),
    0x20010101:(640,480,"NTSC-M RGB"),0x20020202:(720,480,"NTSC-M RGB"),
    0x0801010D:(640,480,"component SD"),0x0802020E:(720,480,"component SD"),
    0x88070701:(640,480,"480p"),0x88080801:(720,480,"480p"),
    0x880B0A02:(1280,720,"720p"),0x880E0C03:(1920,1080,"1080i"),
    0xC0060601:(640,480,"VGA"),0xC0030303:(800,600,"VGA"),0xC0040404:(1024,768,"VGA"),
}
MAX_WORDS=32768
MAX_TABLES=128
MAX_ROWS=4096

# Some SDKs pack dimensions into one DWORD and embed records in an
# executable-marked library section. Do not assume that section flags
# distinguish code from tables. Identify the complete terminated run.
PACKED_DIMS={(640,240),(640,288),(640,480),(640,576),(720,240),(720,288),(720,480),(720,576),(800,600),(1024,768),(1280,720),(1920,540),(1920,1080)}
MODE_FAMILIES={0x04,0x08,0x14,0x18,0x20,0x30,0x44,0x48,0x54,0x58,0x60,0x70,0x88,0xc0}

def packed_records(a,hits,sec,res):
    n=len(a);claimed=set();out=[]
    def row(i):
        if i<0 or i+2>=n:return None
        selector,wh,mode=map(int,a[i:i+3])
        w,h=wh&0xffff,wh>>16
        if (w,h) not in PACKED_DIMS or selector&255 not in (0,1,2,3,4,5) or (selector>>8)&255 not in (0,1,2,3,4,5) or mode>>24 not in MODE_FAMILIES or not mode&0xffffff:return None
        return {"selector_va":sec.vaddr+i*4,"selector":selector,"dimensions_va":sec.vaddr+(i+1)*4,"mode_va":sec.vaddr+(i+2)*4,"mode":mode,"width":w,"height":h,"output":"720p" if mode==0x880b0a02 and (w,h)==(1280,720) else "other"}
    for j in hits:
        i=int(j)-2
        if i in claimed:continue
        anchor=row(i)
        if not anchor:continue
        known=WORDS.get(anchor["mode"])
        if not known or (anchor["width"],anchor["height"])!=known[:2]:continue
        lo=i
        while i-lo<3*MAX_ROWS and row(lo-3):lo-=3
        hi=lo;rows=[]
        while len(rows)<MAX_ROWS and (r:=row(hi)):
            rows.append(r);hi+=3
        claimed.update(range(lo,hi,3))
        if len(rows)<8:continue
        if len({r["mode"] for r in rows if r["mode"] in WORDS and (r["width"],r["height"])==WORDS[r["mode"]][:2]})<4:continue
        terminated=hi+2<n and tuple(map(int,a[hi:hi+3]))==(0xffffffff,0,0)
        start=sec.vaddr+lo*4;end=sec.vaddr+(hi+3 if terminated else hi)*4
        refs=getattr(res,"xrefs",{})
        referenced=sorted(set(refs.get(start,()))|set(refs.get(start+4,()))|set(refs.get(start+8,())))
        # A complete sentinel-terminated structure or decoded base reference
        # is required; an incidental short sequence is not enough.
        if not terminated and not referenced:continue
        out.append({"start_va":start,"end_va":end,"stride_bytes":12,"layout":"selector_packed_dimensions_av","terminated":terminated,"section":sec.name,"section_executable":sec.executable,"rows":rows,"references":referenced[:128],"has_720p":any(r["output"]=="720p" for r in rows),"active_row_verified":False})
    return out

def inventory(x,res,stopped=lambda:None):
    tables=[];loose=0;truncated=False;words=np.array(list(WORDS),dtype=np.uint32)
    for sec in getattr(x,"sections",()):
        stopped()
        blob=x.section_bytes(sec)[:min(sec.vsize,sec.raw_size)]
        n=len(blob)//4
        if n<3:continue
        a=np.frombuffer(blob[:n*4],dtype="<u4")
        hits=np.flatnonzero(np.isin(a,words))
        if len(hits)>MAX_WORDS:truncated=True;hits=hits[:MAX_WORDS]
        packed=packed_records(a,hits,sec,res)
        for table in packed:
            if len(tables)>=MAX_TABLES:truncated=True;break
            if not any(table["start_va"]<t["end_va"] and t["start_va"]<table["end_va"] for t in tables):tables.append(table)
        packed_words={r["mode_va"] for table in packed for r in table["rows"]}
        if sec.executable:
            loose+=sum(sec.vaddr+int(j)*4 not in packed_words for j in hits);continue
        candidates=[]
        # Identify repeated records with a mode word and adjacent dimensions,
        # allowing fields between the mode word and the width/height pair.
        for delta in range(-5,6):
            if delta in (0,-1):continue
            points=set()
            for j in hits:
                j=int(j);k=j+delta;w,h,_=WORDS[int(a[j])]
                if 0<=k<n-1 and (int(a[k]),int(a[k+1]))==(w,h):points.add(j)
            for stride in range(3,17):
                if stride<max(0,delta+1)-min(0,delta)+1:continue
                for p in sorted(points):
                    if p-stride in points:continue
                    run=[p];q=p+stride
                    while q in points and len(run)<MAX_ROWS:run.append(q);q+=stride
                    if q in points:truncated=True
                    if len(run)<3 or len({int(a[j]) for j in run})<3:continue
                    start=sec.vaddr+4*(run[0]+min(0,delta));end=sec.vaddr+4*(run[-1]+max(0,delta+1)+1)
                    rows=[{"mode_va":sec.vaddr+j*4,"dimensions_va":sec.vaddr+(j+delta)*4,"mode":int(a[j]),"width":WORDS[int(a[j])][0],"height":WORDS[int(a[j])][1],"output":WORDS[int(a[j])][2]} for j in run]
                    candidates.append((start,end,stride,rows))
                    if len(candidates)>=MAX_TABLES*8:truncated=True;break
                if len(candidates)>=MAX_TABLES*8:break
            if len(candidates)>=MAX_TABLES*8:break
        covered=set(packed_words)
        for start,end,stride,rows in sorted(candidates,key=lambda v:(-len(v[3]),v[0],v[2])):
            if any(start<t["end_va"] and t["start_va"]<end for t in tables):continue
            if len(tables)>=MAX_TABLES:truncated=True;break
            refs=getattr(res,"xrefs",{})
            referenced=sorted({int(site) for va in (start,start-4,*(v[k] for v in rows for k in ("mode_va","dimensions_va"))) for site in refs.get(va,())})
            tables.append({"start_va":start,"end_va":end,"stride_bytes":stride*4,"rows":rows,"references":referenced[:128],"has_720p":any(v["output"]=="720p" for v in rows),"active_row_verified":False})
            covered.update(v["mode_va"] for v in rows)
        loose+=sum(sec.vaddr+int(j)*4 not in covered for j in hits)
    return {"schema":"xbetune-packed-video-tables-v2","tables":tables,"unclassified_mode_word_hits":loose,"truncated":truncated,"scope":"public mode-word anchors and packed record shape; selector semantics and active row unverified"}

def tables(res):
    return (getattr(res,"stats",{}).get("packed_video_tables") or {}).get("tables",[])

def overlaps_dimension_table(res,va,size):
    if any(va<t["end_va"] and t["start_va"]<va+size for t in tables(res)):return True
    return any(va<e["va"]+8 and e["va"]<va+size for f in getattr(res,"findings",[]) if f.category=="resolution_table" for e in f.data.get("entries",[]))

def isolated_row_reference(res,f,va):
    if any(va<t["end_va"] and t["start_va"]<va+8 for t in tables(res)):return False
    # A base pointer to an array is not evidence of the selected row.
    entries=f.data.get("entries",[])
    if not entries or va==entries[0]["va"]:return False
    refs=getattr(res,"xrefs",{})
    # Separate width and height loads must resolve to the same function.
    def owners(address):return {fn.va for a in refs.get(address,()) if (fn:=res.func_at(a)) is not None}
    owners_both=owners(va)&owners(va+4)
    # Require an explicitly linked graphics consumer in the referencing function.
    linked={v.func_va for v in getattr(res,"findings",[]) if v.category=="resolution_setup" and v.data.get("linked")}
    return bool(owners_both&linked)

def protected_edits(res,recipes):
    return ["Packed AV mode table overlaps a proposed write; selector, pitch and mode contract unresolved."] if any(r.va<t["end_va"] and t["start_va"]<r.va+len(r.new) for t in tables(res) for r in recipes) else []

def report(res,s):
    scan=getattr(res,"stats",{}).get("packed_video_tables") or {}
    ts=tables(res)
    obs=[]
    for row in (s.get("native_continuation") or {}).get("observations",[]):
        if row.get("running_disk_identity_verified") is not True or row.get("live_hook_and_payload_verified") is not True:continue
        requests=[row.get("last_completed_request")] if row.get("kind")=="display_mode_observation" else [v.get("last_completed_request") for v in row.get("display_mode_observations",[]) if isinstance(v,dict)] if row.get("kind")=="allocation_observation" else []
        for v in requests:
            if isinstance(v,dict) and type(v.get("mode"))==int:
                mode=v["mode"];obs.append({"mode":mode,"known":WORDS.get(mode),"pitch":v.get("pitch"),"matching_rows":sum(r["mode"]==mode for t in ts for r in t["rows"])})
    from .native_continuation import emulated_observations
    emulated=[]
    for row in emulated_observations(s):
        requests=[row.get("last_completed_request")] if row.get("kind") in ("display_mode_observation","scanout_observation") else [v.get("last_completed_request") for v in row.get("display_mode_observations",[]) if isinstance(v,dict)]
        for request in requests:
            if isinstance(request,dict) and type(request.get("mode"))==int:
                mode=request["mode"]
                emulated.append({"mode":mode,"known":WORDS.get(mode),"pitch":request.get("pitch"),"matching_rows":sum(r["mode"]==mode for t in ts for r in t["rows"]),"firmware_profile":row.get("firmware_profile"),"patched_sha256":row.get("patched_sha256"),"active_row_verified":False,"physical_hardware_verified":False})
    entry_leads=[]
    for row in emulated_observations(s):
        request=row.get("last_entered_request")
        if isinstance(request,dict) and type(request.get("mode"))==int:
            mode=request["mode"]
            entry_leads.append({"mode":mode,"known":WORDS.get(mode),"pitch":request.get("pitch"),"matching_rows":sum(r["mode"]==mode for t in ts for r in t["rows"]),"firmware_profile":row.get("firmware_profile"),"mode_accepted":False,"active_row_verified":False})
    return {"entry_request_leads":entry_leads,"emulated_observations":emulated,"packed_table_count":len(ts),"tables":[{**{k:v for k,v in t.items() if k!="rows"},"row_count":len(t["rows"]),"mode_words":sorted({r["mode"] for r in t["rows"]}),"hd_rows":[{k:r[k] for k in ("selector_va","selector","dimensions_va","mode_va","mode","width","height") if k in r} for r in t["rows"] if r.get("output")=="720p"][:32]} for t in ts],"unclassified_mode_word_hits":scan.get("unclassified_mode_word_hits",0),"truncated":scan.get("truncated",False),"observations":obs,"native_raster_verified":False,"mode_flag_leads":flag_leads(res,s.get("target",[1280,720]))}

def selector_flag_contract(row):
    """Describe row-derived flag requirements for the reviewed 12-byte
    selector family. A row shape alone does NOT prove that the game uses
    this selector algorithm; never use this helper as patch authority.
    """
    word=row.get("selector")
    if type(word)!=int or not 0<=word<=0xffffffff:return None
    # The reviewed selector compares bits 16, 24 and 25 with presentation
    # flag bits 4, 7 and 8, respectively; 0x200000 selects the scan family.
    required=((word>>12)&0x10)|((word>>17)&0x180)
    scan=0x20 if word&0x200000 else 0x40
    return {"flag_mask":0x1f0,"required_flags":required|scan,
            "av_pack":word&255,"standard_bits":word&0xff00,
            "capability_mask":word&0xe0000,"verified_selector":False}

def flag_leads(res,target):
    out=[]
    for t in tables(res):
        if t.get("layout")!="selector_packed_dimensions_av":continue
        for r in t.get("rows",[]):
            if (r.get("width"),r.get("height"))!=tuple(target):continue
            contract=selector_flag_contract(r)
            if contract:out.append({"selector_va":r["selector_va"],"mode":r["mode"],**contract})
    return out[:32]

# Relocated compiled selector: dimension and three presentation flag
# comparisons plus scan-family check. Deliberately narrow code recognition.
_SELECTOR_COMPARE=bytes.fromhex("8b55fc0fb752043b5508757d8b55fc0fb752063b550c75718b5514c1e910c1ea04f7d1f7d233caf6c101755d8b4dfc8b098b5514c1e918c1ea07f7d1f7d233caf6c10175448b4dfc8b098b5514c1e919c1ea08f7d1f7d233caf6c101752b8b4dfc8b0985c87422837df8007433f645f8207408f7c1000020007525f645f8407408f7c10000200074178345fc0c")

def _direct_children(x,res,fn):
    f=getattr(res,"funcs",{}).get(fn)
    if not f:return ()
    out=[]
    for site,dest in getattr(f,"calls",())[:128]:
        if not fn<=site<=fn+f.size-5:continue
        raw=x.read_va(site,5)
        if raw and len(raw)==5 and raw[0]==0xe8 and site+5+struct.unpack("<i",raw[1:])[0]==dest:
            out.append(dest)
    return out

def _linked_selector_tables(x,res,root):
    funcs=getattr(res,"funcs",{})
    candidates=[t for t in tables(res) if t.get("layout")=="selector_packed_dimensions_av" and t.get("terminated")]
    if not candidates:return []
    queue=[(root,0)];visited=set();found=[]
    while queue and len(visited)<256:
        fn,depth=queue.pop(0)
        if fn in visited:continue
        visited.add(fn);f=funcs.get(fn)
        if not f:continue
        sec=x.section_of_va(fn)
        if not sec or not sec.executable or not sec.flags&2:continue
        children=_direct_children(x,res,fn)
        if depth<5:queue.extend((v,depth+1) for v in children if v not in visited)
        if not 100<=f.size<=4096:continue
        raw=x.read_va(fn,f.size) or b""
        i=raw.find(_SELECTOR_COMPARE)
        if i<0 or raw.find(_SELECTOR_COMPARE,i+1)>=0:continue
        if not any(v[0]==fn+i and v[2]=="mov" for v in res.disasm_function(fn)):continue
        for t in candidates:
            base=t["start_va"]
            needle=b"\xbe"+struct.pack("<I",base)+bytes.fromhex("33ed8b0623c73bc189742410740f83c50c4283c60c")
            for child in children:
                cf=funcs.get(child)
                if not cf or not 32<=cf.size<=4096:continue
                at=(x.read_va(child,cf.size) or b"").find(needle)
                if at<0 or child+at not in t.get("references",()):continue
                if any(v[0]==child+at and v[2]=="mov" for v in res.disasm_function(child)):found.append((fn,t))
    return [] if queue else found

def progressive_target_flags(x,res,display,source,target,original):
    """Only propose a change for linked unanimous component-mode rows."""
    if tuple(target)!=(1280,720) or original not in (0x40,0x50):return None
    links=display.data.get("presentation_calls") or []
    if not 1<=len(links)<=8:return None
    answers=[]
    for link in links:
        site=link.get("call_va")
        if type(site)!=int:return None
        raw=x.read_va(site,5)
        if not raw or len(raw)!=5 or raw[0]!=0xe8:return None
        matches=_linked_selector_tables(x,res,site+5+struct.unpack("<i",raw[1:])[0])
        if not matches:return None
        for selector,t in matches:
            src=[];dst=[]
            for row in t.get("rows",[]):
                c=selector_flag_contract(row)
                if not c or c["av_pack"]!=4:continue
                dims=(row.get("width"),row.get("height"))
                if dims==tuple(source) and row["mode"] in (0x88070701,0x88080801):src.append(c["required_flags"])
                if dims==tuple(target) and row["mode"]==0x880b0a02:dst.append(c["required_flags"])
            if original not in src or not dst or len(set(dst))!=1 or dst[0] not in (0x40,0x50):return None
            answers.append({"selector_va":selector,"table_va":t["start_va"],"flags":dst[0]})
    if not answers or len({v["flags"] for v in answers})!=1:return None
    return {"flags":answers[0]["flags"],"contracts":answers,"runtime_verified":False}

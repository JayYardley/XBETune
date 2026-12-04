"""Narrow reviewed HD backbuffer/SD viewport experiment.

Only a known progressive depthless 640x480 setup with independently
located viewport stores. No engine resolution or aspect inference.
The HD backbuffer still consumes HD-sized storage.
"""
import struct
from .patch import PatchError
from .research_patch import _checked_immediate
from .internal_resolution import pair
from .runtime_graphics import u32,_rel32
from .display_compatibility import COLOR

SD=(640,480)
HD=(1280,720)
FIELDS={"BackBufferCount":1,"SwapEffect":1,"MultiSampleType":0x11,"EnableAutoDepthStencil":0,"Flags":0x40}
STATUS,TOTAL,RECT,VIEWPORT,DESC=0,4,8,24,48
PRIVATE_DESC=76
INPUT_VIEWPORT=104
SIZE=128
RESULTS={0:"not_attempted",1:"output_identity_mismatch",2:"output_layout_mismatch",
         3:"output_busy_before_copy",4:"output_copy_returned_busy",5:"output_copy_returned_nonbusy"}

def contract(x,res,cfg):
    if res.xbe.sha256()!=x.sha256():raise PatchError("Analysis identity differs")
    if tuple(cfg["dimensions"])!=SD or cfg["depth_format"] is not None:
        raise PatchError("HD region path requires depthless 640x480")
    displays=[f for f in res.findings if f.category=="resolution_setup" and f.data.get("linked")]
    if len(displays)!=1:raise PatchError("Require unique linked display setup")
    f=displays[0];d=f.data;fields=d.get("fields",{})
    if (d.get("linked")!="Direct3D_CreateDevice" or d.get("branch_group") is not None
        or d.get("guard") or not pair(x,f) or (d.get("width"),d.get("height"))!=SD
        or any(fields.get(k)!=v for k,v in FIELDS.items()) or fields.get("BackBufferFormat")!=cfg["color_format"]
        or fields.get("FullScreen_RefreshRateInHz") not in (0,60)
        or any(g.category=="widescreen_path" for g in res.findings)):
        raise PatchError("Require explicit progressive linear single-buffer SD setup, no known widescreen branch")
    vp=[g for g in res.findings if g.category=="viewport_setup" and g.data.get("linked")]
    if len(vp)!=1 or vp[0].data.get("origin")!=[0,0] or (vp[0].data.get("width"),vp[0].data.get("height"))!=SD or not pair(x,vp[0]):
        raise PatchError("Require independent exact origin-zero SD viewport setup")
    rows=[]
    for finding,rolemap in ((f,{"width":1280,"height":720,**FIELDS,"BackBufferFormat":cfg["color_format"],
                              "FullScreen_RefreshRateInHz":fields["FullScreen_RefreshRateInHz"]}),
                            (vp[0],{"width":640,"height":480})):
        for role,new in rolemap.items():
            matches=[s for s in finding.data["sites"] if s.get("role")==role]
            if len(matches)!=1 or not _checked_immediate(x,matches[0]):raise PatchError("Unproved mode or viewport immediate: "+role)
            s=matches[0];va=s["imm_va"];sec=x.section_of_va(va)
            if not sec or not sec.executable or not sec.flags&2 or va+4>sec.vaddr+min(sec.vsize,sec.raw_size):
                raise PatchError("Mode immediate is not preloaded executable data")
            old=s["imm"]
            expected=(SD[0] if role=="width" else SD[1] if role=="height" else fields[role])
            if old!=expected:raise PatchError("Mode immediate differs")
            rows.append({"scope":"display" if finding is f else "viewport","role":role,"insn_va":s["insn_va"],
                         "insn_len":s["insn_len"],"imm_va":va,"old":old,"new":new})
    validate_rows(rows,cfg)
    return rows

def validate_rows(rows,cfg):
    expected={("display","width"):(640,1280),("display","height"):(480,720),
              ("viewport","width"):(640,640),("viewport","height"):(480,480),
              **{("display",k):(v,v) for k,v in FIELDS.items()},
              ("display","BackBufferFormat"):(cfg["color_format"],cfg["color_format"])}
    if not isinstance(rows,list) or len(rows)!=len(expected)+1:raise PatchError("Invalid mode site list")
    seen=set();spans=[]
    for r in rows:
        key=(r["scope"],r["role"]);a=r["insn_va"];n=r["insn_len"];v=r["imm_va"]
        if key in seen or any(type(q)!=int for q in (a,n,v,r["old"],r["new"])) or not 5<=n<=15 or not 0x10000<=a<=v<=a+n-4<0x80000000:
            raise PatchError("Invalid mode site")
        seen.add(key)
        if key==("display","FullScreen_RefreshRateInHz"):
            if r["old"] not in (0,60) or r["new"]!=r["old"]:raise PatchError("Invalid refresh")
        elif expected.get(key)!=(r["old"],r["new"]):raise PatchError("Invalid mode site value")
        if any(a<b+m and b<a+n for b,m in spans):raise PatchError("Overlapping mode instructions")
        spans.append((a,n))
    if seen!=set(expected)|{("display","FullScreen_RefreshRateInHz")}:raise PatchError("Incomplete mode sites")

def verify(x,cfg,*,patched):
    rows=cfg["hd_mode_sites"];validate_rows(rows,cfg)
    for r in rows:
        s={**r,"imm":r["new" if patched else "old"]}
        sec=x.section_of_va(r["insn_va"])
        if not sec or not sec.executable or not sec.flags&2 or r["insn_va"]+r["insn_len"]>sec.vaddr+min(sec.vsize,sec.raw_size) or not _checked_immediate(x,s):
            raise PatchError("Mode/viewport instruction differs")

def emit(c,state,apis,cfg,source):
    """Final full HD copy from private composite into real backbuffer.
    Executed only after the original target/viewport restoration matches.
    Source is an absolute private pointer slot. No output clear or draw.
    """
    def a(k):return u32(state+k)
    def put(k,v):c.emit(b"\xc7\x05"+a(k)+u32(v))
    def push(v):c.emit(b"\x68"+u32(v))
    def call(k):c.emit(b"\xe8"+_rel32(c.va+len(c.data),apis[k]))
    def je(k):c.jump(b"\x0f\x84",k)
    def jne(k):c.jump(b"\x0f\x85",k)
    def cmp(k,v):c.emit(b"\x81\x3d"+a(k)+u32(v))
    put(STATUS,1)
    for k in range(VIEWPORT,INPUT_VIEWPORT,4):put(k,0)
    push(0);call("backbuffer");c.emit(b"\x89\xc6")
    call("get_target");c.emit(b"\x89\xc7\x31\xdb\x85\xf6");je("hd_target_release")
    c.emit(b"\x39\xfe");jne("hd_target_release")
    c.emit(b"\x3b\x35"+u32(source));je("hd_target_release")
    c.emit(b"\x83\x3d"+u32(source)+b"\x00");je("hd_target_release")
    c.emit(b"\xbb\x01\x00\x00\x00")
    c.label("hd_target_release")
    c.emit(b"\x85\xff");je("hd_target_done");c.emit(b"\x57");call("release")
    c.label("hd_target_done")
    c.emit(b"\x85\xdb");je("hd_release")
    put(STATUS,2)
    for k in range(VIEWPORT,SIZE,4):put(k,0xffffffff)
    push(state+VIEWPORT);call("get_viewport")
    push(state+DESC);c.emit(b"\x56");call("describe")
    for i,v in enumerate((0,0,640,480,0,0x3f800000)):
        cmp(VIEWPORT+4*i,v);jne("hd_release")
    for i,v in ((0,cfg["color_format"]),(1,1),(4,0x11),(5,1280),(6,720)):
        cmp(DESC+4*i,v);jne("hd_release")
    cmp(DESC+12,1280*720*COLOR[cfg["color_format"]]);c.jump(b"\x0f\x82","hd_release")
    cmp(DESC+12,16*1024*1024);c.jump(b"\x0f\x87","hd_release")
    push(state+PRIVATE_DESC);c.emit(b"\xff\x35"+u32(source));call("describe")
    for i,v in ((0,cfg["color_format"]),(1,1),(4,0x11),(5,1280),(6,720)):
        cmp(PRIVATE_DESC+4*i,v);jne("hd_release")
    cmp(PRIVATE_DESC+12,1280*720*COLOR[cfg["color_format"]]);c.jump(b"\x0f\x82","hd_release")
    cmp(PRIVATE_DESC+12,16*1024*1024);c.jump(b"\x0f\x87","hd_release")
    put(STATUS,3);call("idle");call("busy");c.emit(b"\x84\xc0");jne("hd_end")
    push(0);c.emit(b"\x56");push(0);push(0);c.emit(b"\xff\x35"+u32(source));call("copy")
    c.emit(b"\xff\x05"+a(TOTAL));put(STATUS,4)
    call("idle");call("busy");c.emit(b"\x84\xc0");jne("hd_end")
    put(STATUS,5)
    c.label("hd_release");c.emit(b"\x85\xf6");je("hd_end");c.emit(b"\x56");call("release")
    c.label("hd_end")

def summarize(raw,cfg):
    if len(raw)!=SIZE:raise PatchError("Incomplete HD output evidence")
    status,total=struct.unpack_from("<2I",raw)
    rect=struct.unpack_from("<4I",raw,RECT)
    vp=struct.unpack_from("<6I",raw,VIEWPORT);d=struct.unpack_from("<7I",raw,DESC)
    private=struct.unpack_from("<7I",raw,PRIVATE_DESC)
    good=private[0]==cfg["color_format"] and private[1]==1 and 1280*720*COLOR[cfg["color_format"]]<=private[3]<=16*1024*1024 and private[4:]==(0x11,1280,720) and vp==(0,0,640,480,0,0x3f800000) and d[0]==cfg["color_format"] and d[1]==1 and 1280*720*COLOR[cfg["color_format"]]<=d[3]<=16*1024*1024 and d[4:]==(0x11,1280,720)
    if (status not in RESULTS or total>3 or rect not in ((0,0,0,0),(0,0,640,480))
        or (status in (0,1) and (any(vp) or any(d) or any(private))) or (status==2 and good)
        or (status in (3,4,5) and not good) or (status in (4,5) and not total)):
        raise PatchError("Inconsistent HD backbuffer observation")
    return {"hd_backbuffer_copy_status":RESULTS[status],"hd_backbuffer_copy_calls_returned":total,
            "hd_backbuffer_layout_matched":status in (3,4,5),
            "output_dimensions_requested":[1280,720],"sd_viewport_required":[640,480],
            "physical_scanout_verified":False,"output_pixels_verified":False}

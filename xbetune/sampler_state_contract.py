"""Read-only sampler state cache leads and explicit compositor state requirements.

An identified indexed store is not a callable ABI contract. No mutation,
GPU register writes, or automatic compositor authorization occurs here.
"""
import struct
from .deferred_render_state import span
from .patch import PatchError

NAME="D3DDevice_SetTextureState_Deferred"
# Cxbx TextureStates.cpp: old ordering verified 3944, new 4039.
# Only two explicit library builds here; never derive from signature build.
BUILDS=(3911,5933)
# canonical late index, name, requested compositor value
FIELDS=((0,"address_u",3),(1,"address_v",3),(2,"address_w",3),
        (3,"mag_filter",2),(4,"min_filter",2),(5,"mip_filter",0),
        (6,"mip_lod_bias",0),(7,"max_mip_level",0),(8,"max_anisotropy",1),
        (9,"color_key_op",0),(10,"color_sign",0),(11,"alpha_kill",0),
        (12,"color_op",2),(16,"alpha_op",2),(21,"texture_transform_flags",0))
# Values are intended SDK-level requirements. ARG1 texture selection
# and additional state must still be established; do not assume defaults.
UNRESOLVED=("color_arg1_texture","alpha_arg1_texture","result_arg",
            "texcoord_index","blend_disable","alpha_test_disable","depth_test_disable",
            "depth_write_disable","stencil_disable","cull_none","fill_solid",
            "color_write_mask","scissor","screen_space_offset","other_texture_stages")

def index(build,canonical):
    if build not in BUILDS or not 0<=canonical<=21:raise PatchError("Unsupported sampler build/index")
    if build==3911:return canonical+10 if canonical<=11 else canonical-12
    return canonical

def requirements(build):
    return [{"name":name,"canonical_index":i,"sdk_index":index(build,i),"desired_value":v}
            for i,name,v in FIELDS]

def inventory(x,res):
    base={"schema":"xbetune-sampler-contract-v1","build":None,"requirements":[],"cache_leads":[],
          "unresolved_requirements":list(UNRESOLVED),"setter_invocation_authorized":False,
          "gpu_state_verified":False,"draw_authorized":False}
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():raise PatchError("Analysis identity differs")
    libs=[l for l in getattr(x,"libs",()) if l.name.upper()=="D3D8"]
    if len(libs)!=1 or libs[0].debug_build or libs[0].build not in BUILDS:
        return {**base,"reason":"Unsupported or ambiguous D3D8 library build"}
    build=libs[0].build;base["build"]=build;base["requirements"]=requirements(build)
    matches=[]
    for va,s in getattr(res,"symbols",{}).items():
        if s.base!=NAME or s.ltcg:continue
        f=getattr(res,"funcs",{}).get(va)
        if not f or not 41<=f.size<=128:continue
        raw=x.read_va(va,f.size)
        sec=x.section_of_va(va)
        if not raw or len(raw)!=f.size or not sec or not sec.executable or not sec.flags&2:continue
        # Legacy signature is only a store provenance lead. Verify each
        # observed opcode position and stack cleanup, not a generic xref.
        if (raw[:3]!=b"\x8b\x04\x95" or raw[14:17]!=b"\xc1\xe1\x05"
            or raw[19:25]!=b"\x03\xca\x8b\x54\x24\x08" or raw[31:34]!=b"\x89\x14\x8d"
            or raw[-3:]!=b"\xc2\x04\x00"):continue
        table=struct.unpack_from("<I",raw,34)[0];mask=struct.unpack_from("<I",raw,3)[0]
        try:
            t=span(x,table,4*32*4,write=True);m=span(x,mask,22*4,write=False)
            if t[0]<m[1] and m[0]<t[1]:continue
        except PatchError:continue
        matches.append({"setter_va":va,"cache_base":table,"dirty_mask_base":mask,
                        "stage_stride_bytes":128,"stage_count":4,
                        "stage_zero_slots":[{"name":q["name"],"va":table+4*q["sdk_index"]} for q in base["requirements"]],
                        "whole_setter_semantics_verified":False})
        if len(matches)>1:break
    if len(matches)==1:base["cache_leads"]=matches
    base["reason"]="Indexed texture-state cache lead; invocation and GPU semantics unresolved" if len(matches)==1 else "No unique supported texture-state cache lead"
    return base

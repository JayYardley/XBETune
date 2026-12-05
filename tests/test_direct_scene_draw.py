import struct
import pytest
from xbetune import direct_scene_probe as D,direct_scene_draw as G,direct_composite_geometry as V
from xbetune.patch import PatchError
from xbetune import direct_scene_pixels as P,normalized_scene_state as N
from xbetune import deferred_render_state as R,deferred_sampler_state as T,persistent_scene_probe as L,frame_color_copy as F,hd_region_composite as H

@pytest.mark.parametrize("mode,scenario",[(m,s) for m in ("draw","pixels","normalized","normalized_pixels") for s in ("ok","dest_failure","dest_alias","bind_ignored","pixel_shader","draw_busy","state_fail","restore_fail")]+[("normalized",s) for s in ("sampler_skip","sampler_restore","late_cache_change")]+[("retained",s) for s in ("ok","dest_failure","dest_alias","bind_ignored","pixel_shader","draw_busy","state_fail","restore_fail","reset","late_busy")]+[("game",s) for s in ("ok","wrong_backbuffer","bad_args","reset","late_busy")]+[("framecopy",s) for s in ("ok","wrong_backbuffer","bad_format","bad_msaa","copy_busy","source_busy","reset","depth")]+[("hdregion",s) for s in ("ok","wrong_backbuffer","bad_format","bad_msaa","wrong_viewport","bad_output","output_busy","reset")])
def test_offscreen_textured_draw_never_draws_on_original(scenario,mode):
    pixel_mode=mode in ("pixels","normalized_pixels");normalized=mode in ("normalized","normalized_pixels")
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x50000)
    cave,target,state,sp,stop=0x11000,0x21000,0x24000,0x58000,0x59000
    cfg={"dimensions":[640,480],"color_format":0x12,"depth_format":None,"nominal_pixel_bytes":640*480*4}
    names={**D.APIS,**G.APIS,**(P.APIS if pixel_mode else {})};apis={k:0x21100+i*0x100 for i,k in enumerate(names)}
    game=mode=="game";hd=mode=="hdregion";copy=mode in ("framecopy","hdregion");retained=mode in ("retained","game","framecopy","hdregion");draw_base=state+L.DRAW_BASE if retained else state
    if retained:cfg["reuse_draw"]=True
    if game:
        cfg["capture_game_draw"]=True
        names["backbuffer"]=("D3DDevice_GetBackBuffer2",1);apis["backbuffer"]=0x22f00
        target=apis["draw"]
    if copy:
        cfg["copy_game_frame"]=True
        if hd:cfg["hd_region"]=True
        for i,(k,v) in enumerate(F.APIS.items()):names[k]=v;apis[k]=0x22c00+i*0x100
        if scenario=="depth":cfg.update(depth_format=0x2e,nominal_pixel_bytes=640*480*8)
    originals={};setter_calls=0
    if normalized:
        for key,M,base,fields in (("render",R,0x30000,R.FIELDS),("sampler",T,0x34000,T.FIELDS)):
            setter=base;mask=base+0x1000;dirty=base+0x2000;cache=base+0x3000
            if key=="render":
                body=b"\x8b\x04\x8d"+struct.pack("<I",mask)+b"\x09\x05"+struct.pack("<I",dirty)+b"\x89\x14\x8d"+struct.pack("<I",cache)+b"\xc3"
            else:
                body=b"\x8b\x04\x95"+struct.pack("<I",mask)+b"\x09\x05"+struct.pack("<I",dirty)+b"\xc1\xe1\x05\x03\xca\x8b\x54\x24\x04\x89\x14\x8d"+struct.pack("<I",cache)+b"\xc2\x04\x00"
            rows=[]
            for i,f in enumerate(fields):
                idx=82+f[1] if key=="render" else T.C.index(3911,f[0]);slot=cache+4*idx
                original=1 if key=="render" and i!=2 else 0x1010 if key=="render" else f[3][0]
                if key=="sampler" and i==0 and scenario=="sampler_skip":original=0xffffffff
                row={"index":idx,"slot":slot,"mask":1<<i,"name":f[0] if key=="render" else f[1]}
                if key=="sampler":row["desired"]=f[2]
                rows.append(row);originals[slot]=original
                em.mem_write(mask+4*idx,struct.pack("<I",1<<i));em.mem_write(slot,struct.pack("<I",original))
            cfg[key+"_contract"]={"build":3911,"setter":setter,"mask_base":mask,"dirty":dirty,"cache_base":cache,"fields":rows,"body":body.hex()}
            apis[key+"_deferred"]=setter;em.mem_write(setter,body)
    if normalized:
        from xbetune.xploder_adapter import shared_plan
        assert N.protected(cfg)
        overlap={**cfg,"sampler_contract":{**cfg["sampler_contract"],"cache_base":cfg["render_contract"]["cache_base"]+4*82}}
        with pytest.raises(PatchError,match="overlap"):N.protected(overlap)
    if retained:
        rows=[[0x10010,0x23000,"Direct3D_CreateDevice"],[0x10020,0x23100,"D3DDevice_Reset"]]
        payload,hooks=L.payloads(cave,state,cfg,0x10000,target,apis,4 if game else 1,rows)
        from xbetune.xploder_adapter import shared_plan
        assert shared_plan([("reuse-code","code",len(payload)),("reuse-state","data",L.storage_size(cfg))])["capacity_bytes"]==32768
        em.mem_write(0x23000,b"\xc2\x18\x00");em.mem_write(0x23100,b"\xc2\x04\x00")
    else:payload=D.blob(cave,target,state,apis,cfg,binding=mode)
    if normalized:assert shared_plan([("scene-code","code",len(payload)),("scene-state","data",D.storage_size(mode))])["capacity_bytes"]==32768
    assert len(payload)<0x10000
    em.mem_write(cave,payload);em.mem_write(target,b"\xc2\x10\x00" if game else b"\xc2\x04\x00")
    for k,va in apis.items():
        if k not in names:continue
        n=names[k][1];em.mem_write(va,b"\xc2"+struct.pack("<H",4*n) if n else b"\xc3")
    tex,view,dest,original,t0,stream=0x61000,0x62000,0x63000,0x64000,0x65000,0x66000
    original_depth,new_depth=0x67000,0x68000
    current=original;depth=original_depth if copy and scenario=="depth" else 0;vp=(0,0,1280 if hd and scenario=="wrong_viewport" else 640,720 if hd and scenario=="wrong_viewport" else 480,0,0x3f800000)
    textures=[t0,0,0,0];fvf=2;refs=dict.fromkeys((tex,view,dest,original,t0,stream,original_depth,new_depth),0)
    captured=None;draws=[];clears=[];binds=[];original_calls=[];sets=0;allocations=[];replays=[];copies=[];output_copies=[]
    game_args=(5,3,0x40000,12) if scenario!="bad_args" else (5,3,0x40001,12)
    def acquire(v):
        if v:refs[v]+=1
        return v
    def hook(m,va,size,user):
        nonlocal current,depth,vp,textures,fvf,captured,sets,setter_calls
        top=m.reg_read(U.UC_X86_REG_ESP)
        if va==target and not game:
            original_calls.append(m.reg_read(U.UC_X86_REG_EAX));return
        k=next((k for k,v in apis.items() if va==v),None)
        if k is None:return
        if k=="render_deferred":return
        if k=="sampler_deferred":
            setter_calls+=1
            if scenario=="sampler_restore" and setter_calls>T.N:m.mem_write(top+4,bytes(4))
            return
        n=names[k][1];args=struct.unpack("<"+"I"*n,bytes(m.mem_read(top+4,n*4))) if n else ()
        result=0
        if k=="texture":
            assert args==(640,480,1,1,0x12,0,state+(L.TEX if retained else D.TEX))
            allocations.append("texture")
            m.mem_write(args[-1],struct.pack("<I",acquire(tex)))
        elif k=="view":
            assert args==(tex,0);result=acquire(view)
        elif k=="depth":
            if copy and scenario=="depth" and args==(640,480,0x2e,state+L.DEPTH_PTR):
                allocations.append("depth");m.mem_write(args[-1],struct.pack("<I",acquire(new_depth)));m.reg_write(U.UC_X86_REG_EAX,0);return
            assert args==(1280,720,0x12,draw_base+G.DEST)
            allocations.append("destination")
            if scenario=="dest_failure":result=0x80004005
            elif scenario=="dest_alias":m.mem_write(args[-1],struct.pack("<I",original))
            else:m.mem_write(args[-1],struct.pack("<I",acquire(dest)))
        elif k=="get_target":result=acquire(current)
        elif k=="backbuffer":
            assert args==(0,);result=acquire(t0 if scenario=="wrong_backbuffer" else original)
        elif k=="get_depth":result=acquire(depth)
        elif k=="get_viewport":m.mem_write(args[0],struct.pack("<6I",*vp))
        elif k=="set_target":
            binds.append(args)
            if not (scenario=="bind_ignored" and args[0]==dest or scenario=="restore_fail" and args[0]==original):current,depth=args
            if normalized and scenario=="late_cache_change" and args[0]==original:
                m.mem_write(cfg["render_contract"]["fields"][0]["slot"],bytes(4))
        elif k=="set_viewport":vp=struct.unpack("<6I",bytes(m.mem_read(args[0],24)))
        elif k=="clear":
            assert current in ((dest,) if copy else (view,dest)) and current!=original
            assert args[:3]==(0,0,0xf0)
            clears.append(current)
        elif k=="idle":pass
        elif k=="busy":result=int(scenario=="draw_busy" and bool(draws) or scenario=="late_busy" and len(draws)>=2 or copy and (scenario=="source_busy" or scenario=="copy_busy" and bool(copies)) or hd and scenario=="output_busy" and bool(output_copies))
        elif k=="get_pixel":
            assert args[0]==0;m.mem_write(args[1],struct.pack("<I",1 if scenario=="pixel_shader" else 0))
        elif k=="get_texture":result=acquire(textures[args[0]])
        elif k=="get_vertex":m.mem_write(args[0],struct.pack("<I",fvf))
        elif k=="get_stream":
            assert args[0]==0;m.mem_write(args[1],struct.pack("<I",32));result=acquire(stream)
        elif k=="block_create":
            assert args[0]==1;m.mem_write(args[1],struct.pack("<I",0x1234))
        elif k=="block_capture":captured=(textures.copy(),fvf)
        elif k=="set_texture":
            assert args[0]==0;sets+=1
            if not (scenario=="state_fail" and sets>1):textures[0]=args[1]
        elif k=="set_vertex":
            if not (scenario=="state_fail" and sets>1):fvf=args[0]
        elif k=="block_apply":
            if scenario!="state_fail":textures,fvf=captured
        elif k=="block_delete":pass
        elif k=="draw":
            if game and args==game_args:
                if current==view:replays.append(args)
                else:
                    assert current==original;original_calls.append(args)
                m.reg_write(U.UC_X86_REG_EAX,0);return
            assert current==dest and depth==0 and vp==(0,0,1280,720,0,0x3f800000)
            assert textures==[tex,0,0,0] and fvf==0x104
            assert args==(6,4,draw_base+G.VERTICES,24)
            assert bytes(m.mem_read(args[2],96))==V.geometry((640,480),0x12,"4:3")[0]
            if normalized:
                for key in ("render","sampler"):
                    for row in cfg[key+"_contract"]["fields"]:
                        assert struct.unpack("<I",bytes(m.mem_read(row["slot"],4)))[0]==row.get("desired",0)
            draws.append(current)
        elif k=="copy":
            assert current==original and depth==(original_depth if scenario=="depth" else 0)
            if hd and args[0]==dest:
                assert args==(dest,0,0,original,0);output_copies.append(args)
            else:
                assert args==(original,state+L.HD_BASE+H.RECT,1,view,state+L.HD_BASE+H.INPUT_VIEWPORT) if hd else args==(original,0,0,view,0)
                if hd:
                    assert struct.unpack("<4I",bytes(m.mem_read(args[1],16)))==(0,0,640,480)
                    assert struct.unpack("<2i",bytes(m.mem_read(args[4],8)))==(0,0)
                copies.append(args)
        elif k=="describe":
            if copy:
                assert current==original and args[0] in (original,view,dest)
                fmt=0x11 if scenario=="bad_format" and args[0]==original or scenario=="bad_output" and args[0]==dest else 0x12
                ms=0x1021 if scenario=="bad_msaa" and args[0]==original else 0x11
                w,h=(1280,720) if hd and args[0] in (original,dest) else (640,480)
                m.mem_write(args[1],struct.pack("<7I",fmt,1,0,w*h*4,ms,w,h));m.reg_write(U.UC_X86_REG_EAX,0);return
            assert current==original and args==(dest,state+P.DESC)
            m.mem_write(args[1],struct.pack("<7I",0x12,1,0,1280*720*4,0x11,1280,720))
        elif k=="lock":
            assert current==original and args==(dest,state+P.PITCH,0,0x80)
            m.mem_write(args[1],struct.pack("<2I",5120,0x1000000))
        elif k=="release":
            assert refs[args[0]]>0;refs[args[0]]-=1;result=refs[args[0]]
        m.reg_write(U.UC_X86_REG_EAX,result);m.reg_write(U.UC_X86_REG_ECX,0xdead)
        m.reg_write(U.UC_X86_REG_EFLAGS,0x246)
    em.hook_add(u.UC_HOOK_CODE,hook)
    for i in range(5 if retained else 2):
        if retained and scenario=="reset" and i==1:
            a,b=hooks[2];entry=a+5+struct.unpack_from("<i",b,1)[0]
            em.mem_write(sp,struct.pack("<2I",stop,0));em.reg_write(U.UC_X86_REG_ESP,sp)
            em.emu_start(entry,stop,count=5000)
            assert em.reg_read(U.UC_X86_REG_ESP)==sp+8
        em.mem_write(sp,struct.pack("<5I",stop,*game_args) if game else struct.pack("<2I",stop,0));em.reg_write(U.UC_X86_REG_ESP,sp)
        em.reg_write(U.UC_X86_REG_EAX,0x12345678);em.reg_write(U.UC_X86_REG_EFLAGS,0x203)
        em.emu_start(cave,stop,count=25000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+(20 if game else 8)
    if hd:
        summary=L.summarize(bytes(em.mem_read(state,L.storage_size(cfg))),cfg)
        assert summary["status"]=={"ok":"completed","wrong_backbuffer":"stopped","bad_format":"stopped","bad_msaa":"stopped","wrong_viewport":"stopped","bad_output":"stopped","output_busy":"quarantined","reset":"quarantined"}[scenario]
        n=3 if scenario=="ok" else 1 if scenario in ("bad_output","output_busy","reset") else 0
        out=3 if scenario=="ok" else 1 if scenario in ("output_busy","reset") else 0
        assert len(copies)==len(draws)==n and len(output_copies)==out
        assert summary["hd_region_output"]["hd_backbuffer_copy_calls_returned"]==out
        assert not summary["hd_region_output"]["physical_scanout_verified"]
        assert original_calls==[0x12345678]*5 and clears==[dest]*n
        assert current==original and depth==0
        if summary["status"] in ("completed","stopped"):assert all(v==0 for v in refs.values())
        return
    if copy:
        summary=L.summarize(bytes(em.mem_read(state,L.storage_size(cfg))),cfg)
        expected={"ok":"completed","depth":"completed","wrong_backbuffer":"stopped","bad_format":"stopped","bad_msaa":"stopped","copy_busy":"quarantined","source_busy":"quarantined","reset":"quarantined"}[scenario]
        assert summary["status"]==expected
        n=3 if scenario in ("ok","depth") else 1 if scenario in ("reset","copy_busy") else 0
        assert len(copies)==n and len(draws)==(0 if scenario=="copy_busy" else n)
        assert clears==[dest]*len(draws) and not replays
        assert original_calls==[0x12345678]*5
        assert summary["frame_copy"]["full_surface_copy_calls_returned"]==n
        assert not summary["frame_copy"]["full_frame_pixels_verified"] and not summary["hd_output_verified"]
        assert current==original and depth==(original_depth if scenario=="depth" else 0)
        if expected in ("completed","stopped"):assert all(v==0 for v in refs.values())
        if scenario in ("copy_busy","source_busy"):assert refs[original]==1
        return
    if game:
        summary=L.summarize(bytes(em.mem_read(state,L.storage_size(cfg))),cfg)
        assert summary["status"]=={"ok":"completed","wrong_backbuffer":"stopped","bad_args":"not_reached","reset":"quarantined","late_busy":"quarantined"}[scenario]
        assert original_calls==[game_args]*5
        n={"ok":3,"wrong_backbuffer":0,"bad_args":0,"reset":1,"late_busy":2}[scenario]
        assert replays==[game_args]*n and draws==[dest]*n
        assert summary["original_game_draw_replays_returned"]==n
        assert summary["original_backbuffer_identity_mismatch"]==(scenario=="wrong_backbuffer")
        assert allocations==([] if scenario=="bad_args" else ["texture"] if scenario=="wrong_backbuffer" else ["texture","destination"])
        assert not summary["complete_game_scene_captured"] and not summary["hd_output_verified"]
        if scenario in ("ok","wrong_backbuffer","bad_args"):assert all(v==0 for v in refs.values())
        return
    if retained:
        raw=bytes(em.mem_read(state,L.storage_size(cfg)));summary=L.summarize(raw,cfg)
        expected={"ok":"completed","dest_failure":"stopped","dest_alias":"quarantined","bind_ignored":"stopped","pixel_shader":"stopped","draw_busy":"quarantined","state_fail":"quarantined","restore_fail":"quarantined","reset":"quarantined","late_busy":"quarantined"}[scenario]
        assert summary["status"]==expected
        assert allocations==["texture","destination"]
        assert original_calls==[0x12345678]*5
        assert draws==[dest]*({"ok":3,"draw_busy":1,"state_fail":1,"restore_fail":1,"reset":1,"late_busy":2}.get(scenario,0))
        assert summary["matched_offscreen_draw_entries"]==({"ok":3,"reset":1,"late_busy":1}.get(scenario,0))
        assert summary["private_destination_reused"]==(scenario=="ok")
        assert not summary["pixels_verified"] and not summary["hd_output_verified"]
        if expected in ("completed","stopped"):assert all(v==0 for v in refs.values())
        else:assert refs[tex]==refs[view]==1
        assert struct.unpack_from("<I",raw,L.DEST)==(0,)
        assert struct.unpack_from("<3I",raw,L.TEX)==(0,0,0)
        return
    raw=bytes(em.mem_read(state,D.storage_size(mode)));summary=D.summarize(raw,cfg,binding=mode)
    expected={"ok":8,"dest_failure":1,"dest_alias":3,"bind_ignored":5,"pixel_shader":7,"draw_busy":9,"state_fail":10,"restore_fail":11,"sampler_skip":7,"sampler_restore":10,"late_cache_change":10}[scenario]
    assert summary["offscreen_composite_status"]==G.RESULTS[expected]
    assert not summary["pixels_verified"] and not summary["hd_output_verified"]
    assert original_calls==[0x12345678]*2
    assert draws==([dest] if expected in (8,9,10,11) else [])
    if normalized:
        assert not summary["blend_depth_programmed"]
        if scenario=="ok":assert summary["selected_cache_restored"]
        if scenario=="sampler_skip":assert summary["sampler_normalization"]=="original_values_unsupported"
        if scenario=="late_cache_change":assert summary["selected_cache_restore_mismatch_mask"]==1
        if expected not in (9,10,11):
            assert all(struct.unpack("<I",bytes(em.mem_read(slot,4)))[0]==old for slot,old in originals.items())
    assert summary["resources_quarantined"]==(expected in (9,10,11))
    if expected not in (9,10,11):
        assert current==original and vp==(0,0,640,480,0,0x3f800000)
        assert textures==[t0,0,0,0] and fvf==2
        assert all(v==int(pixel_mode and scenario=="ok" and k==dest) for k,v in refs.items())
    assert not summary["gpu_completion_verified"]
    assert summary["offscreen_output_dimensions"]==[1280,720]
    assert summary["nominal_destination_pixel_bytes"]==1280*720*4
    assert struct.unpack_from("<I",raw,G.DEST)==(0,)
    assert struct.unpack_from("<3I",raw,D.TEX)==(0,0,0)
    bad=bytearray(raw);struct.pack_into("<I",bad,G.DEST,0x1234)
    with pytest.raises(PatchError):D.summarize(bad,cfg,binding=mode)
    if pixel_mode:
        assert summary["private_destination_retained"]==(scenario=="ok")
        if scenario=="ok":
            assert P.layout(raw[:P.SIZE],cfg)==(0x1000000,5120,1280*720*4,4)
            assert summary["restart_recommended"]
            def read(va,n):
                if va==state:return raw
                y,offset=divmod(va-0x1000000,5120);x=offset//4
                assert n==4 and (x,y) in P.POINTS
                return struct.pack("<I",0xff4080c0 if (x,y) in P.INSIDE else 0xff000000)
            result=D.capture(read,state,cfg,binding=mode)
            assert result["sampled_pattern_matched"] and result["sample_count"]==29
            assert not result["pixels_verified"]


def test_real_symbol_discovery_retains_borrowed_apis():
    from xbetune.symbols import Symbol,SIGS
    for name,_ in {**G.APIS,**P.APIS,**F.APIS}.values():
        assert name in SIGS
        symbol=Symbol(name,name,"D3D8",5849,0x11000,False)
        assert symbol.relevant,name

def test_offscreen_draw_workspace_fits():
    from xbetune.xploder_adapter import shared_plan
    cfg={"dimensions":[720,576],"color_format":0x12,"depth_format":0x2e,"nominal_pixel_bytes":720*576*8}
    apis={k:0x40000+i*0x100 for i,k in enumerate({**D.APIS,**G.APIS})}
    payload=D.blob(0x11000,0x21000,0x31000,apis,cfg,presentation_argc=4,binding="draw")
    plan=shared_plan([("scene-code","code",len(payload)),("scene-state","data",G.SIZE)])
    assert plan["capacity_bytes"]==32768
    assert len(payload)<24576 and D.storage_size("draw")==496

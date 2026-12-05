from xbetune import compact_overlay as C

def test_compact_geometry_bounds_no_overlapping_metrics():
    x,y,s=C.COMPACT_GEOMETRY
    assert (x,y,s)==(40,36,1)
    for mode in ("basic","advanced"):
        labels=C.labels(x,y,s,mode)
        rects=labels+C.heartbeat_rects(x,y,s)
        for row,source in enumerate(C.mode_sources(mode)):
            if source==C.CPU:continue
            for col in range(3):
                ox,oy=C.origin(x,y,s,row,col)
                rects.extend((ox+a,oy+b,ox+c,oy+d) for a,b,c,d in C.compact_digit_rects(8))
        assert all(x<=a<c<=x+96 and y<=b<d<=y+92 for a,b,c,d in rects)
        for i,(a,b,c,d) in enumerate(rects):
            assert not any(a<g and e<c and b<h and f<d for e,f,g,h in rects[i+1:])
        initial=C.initial_state(x,y,s,mode,heartbeat=True,observability=True)
        code,_=C.blob(0x11000,0x18000,0x19000,None,None,None,0x20000,x,y,s,mode=mode,heartbeat=True,observability=True)
        C.check_budget(mode,len(code),len(initial))
        assert C.observation_offset(x,y,s,mode,True)==len(initial)-12

def test_compact_live_payload_preserves_legacy_geometry_and_budget():
    x,y,s=C.COMPACT_GEOMETRY
    args=(0x11000,0x18000,0x19000,0x1a000,0x1a004,0x1a008,0x20000)
    compact,_=C.blob(*args,x,y,s,mode="advanced",heartbeat=True,observability=True,live_default=2,draw_after=120,preserve_fp=True)
    old,_=C.blob(*args,16,16,2,mode="advanced",heartbeat=True,observability=True,live_default=2,draw_after=120,preserve_fp=True)
    assert compact!=old
    state=C.initial_state(x,y,s,"advanced",heartbeat=True,observability=True,live_default=2)
    assert C.live_offset(x,y,s,"advanced",True)==len(state)-12
    C.check_budget("advanced",len(compact),len(state))
    assert C.origin(16,16,2,0,0)==(84,32)

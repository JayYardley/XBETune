import struct
from types import SimpleNamespace
from xbetune import video_table as V
from xbetune.avmodes import VIDEO_FLAGS
from xbetune.xbe import Xbe
from tests.synth import build,RDATA

def test_raw_video_flags():
    assert (VIDEO_FLAGS["720p"],VIDEO_FLAGS["1080i"],VIDEO_FLAGS["480p"])==(0x20000,0x40000,0x80000)

def test_packed_tables_separate_from_plain_pairs_and_protect_edits():
    raw=bytearray(build())
    for base in (0x2400,0x2600):
        for i,mode in enumerate((0x88070701,0x88080801,0x880B0A02,0x880E0C03)):
            w,h,_=V.WORDS[mode]
            struct.pack_into("<6I",raw,base+i*24,mode,w,h,60,0x100,0)
    x=Xbe(raw);res=SimpleNamespace(stats={},xrefs={},findings=[])
    scan=V.inventory(x,res);res.stats["packed_video_tables"]=scan
    assert len(scan["tables"])==2
    assert all(t["has_720p"] and not t["active_row_verified"] for t in scan["tables"])
    assert V.protected_edits(res,[SimpleNamespace(va=RDATA+0x404,new=b"1234")])
    assert not V.protected_edits(res,[SimpleNamespace(va=RDATA+0x100,new=b"1234")])
    assert V.overlaps_dimension_table(res,RDATA+0x404,8)
    assert not V.inventory(Xbe(build(modes=True)),res)["tables"]


def test_observed_mode_is_not_proof_of_table_selection():
    res=SimpleNamespace(stats={"packed_video_tables":{"tables":[{"rows":[{"mode":0x880B0A02}],"active_row_verified":False}]}},findings=[])
    s={"native_continuation":{"observations":[{"kind":"display_mode_observation","running_disk_identity_verified":True,"live_hook_and_payload_verified":True,"last_completed_request":{"mode":0x880B0A02,"pitch":5120}}]}}
    report=V.report(res,s)
    assert report["observations"][0]["matching_rows"]==1
    assert not report["native_raster_verified"]
    assert not report["tables"][0]["active_row_verified"]


def test_packed_selector_table_in_executable_library_section():
    from tests.synth import TEXT
    raw=bytearray(build())
    # Synthetic records, not game data. Real layouts can contain other
    # mode identifiers and repeated rows between known anchors.
    start=0x1d00
    modes=[(640,480,0xc0060601),(800,600,0xc0030303),(640,480,0x88070701),(640,240,0x0801010d),(720,480,0x88080801),(1280,720,0x880b0a02),(1920,540,0x880e0c03),(640,288,0x48050516)]
    for i,(w,h,mode) in enumerate(modes):
        struct.pack_into("<III",raw,start+i*12,0x00400104+i*0x10000,w|(h<<16),mode)
    struct.pack_into("<III",raw,start+len(modes)*12,0xffffffff,0,0)
    res=SimpleNamespace(stats={},xrefs={},findings=[])
    scan=V.inventory(Xbe(raw),res);res.stats["packed_video_tables"]=scan
    table=next(t for t in scan["tables"] if t.get("layout")=="selector_packed_dimensions_av")
    assert table["section_executable"] and table["terminated"]
    assert table["start_va"]==TEXT+0xd00 and len(table["rows"])==8
    assert table["end_va"]==TEXT+0xd00+9*12 and table["has_720p"]
    assert V.protected_edits(res,[SimpleNamespace(va=table["end_va"]-4,new=b"1234")])

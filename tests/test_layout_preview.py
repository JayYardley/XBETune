from types import SimpleNamespace as N
import pytest
from xbetune import layout_preview as M
from xbetune.plan import PlanRow
from tests.test_widescreen import finding

def fixture():
    res=N(findings=[finding("resolution_setup","bb",{"linked":True,"width":640,"height":480}),
        finding("viewport_setup","v",{"linked":True,"width":576,"height":448,"origin":[32,16]}),
        finding("viewport_setup","unknown",{"linked":True,"width":576,"height":448}),
        finding("screen_constant","float",{"value":320})])
    def row(id,kind,current,proposed):
        return PlanRow(id,kind,id,current,proposed,True,"probable","display-mode","",0,lambda text:[],finding_id=id)
    rows=[row("bb","backbuffer","640x480","1280x720"),row("v","viewport","576x448","1200x680")]
    return res,rows

def test_actual_plan_values_and_known_origin_only():
    res,rows=fixture();items=M.collect(res,rows)
    assert len(items)==1 and items[0].rect==(32,16,576,448)
    assert M.target(items[0],rows)==((1280,720),(32,16,1200,680))
    M.stage_size(items[0],rows,(1100,650))
    assert rows[1].proposed=="1100x650"
    with pytest.raises(ValueError):M.stage_size(items[0],rows,(1280,720))
    assert rows[1].proposed=="1100x650"
    rows[1].include=False
    with pytest.raises(ValueError):M.stage_size(items[0],rows,(900,600))

def test_split_layouts_are_read_only():
    res,rows=fixture()
    res.findings.append(finding("viewport_layout_table","split",{"canvas":[640,480],"layouts":[{"viewports":[[0,0,320,480],[320,0,320,480]]}]}))
    items=M.collect(res,rows)
    assert len(items)==3 and all(i.row_id is None for i in items[1:])
    with pytest.raises(ValueError):M.stage_size(items[1],rows,(200,200))

def test_dialog_cancel_and_apply(monkeypatch):
    from PySide6 import QtWidgets as W
    from xbetune.layout_preview_ui import LayoutDialog
    from xbetune.plan import PlanOptions
    app=W.QApplication.instance() or W.QApplication([])
    res,rows=fixture()
    changes=[]
    planner=N(res=res,rows=rows,options=lambda:PlanOptions(aspect_to=16/9),
              fill=lambda:changes.append("fill"),changed=N(emit=lambda:changes.append("changed")))
    d=LayoutDialog(planner)
    d.w.setValue(1100)
    assert rows[1].proposed=="1200x680"
    d.reject()
    assert not changes and rows[1].proposed=="1200x680"
    d=LayoutDialog(planner)
    d.w.setValue(1280)
    assert not d.apply.isEnabled()
    d.w.setValue(1100);d.h.setValue(650)
    assert d.apply.isEnabled()
    d.commit()
    assert rows[1].proposed=="1100x650" and changes==["fill","changed"]

def test_float_record_preview_remains_read_only():
    res,rows=fixture()
    res.findings.append(finding("float_layout_table","floats",{"canvas":[640,480],"records":[
        {"record_va":0x13700,"geometry":{"xywh":[20.,40.,120.,60.],"ltrb":[20.,40.,100.,20.]}},
        {"record_va":0x13720,"geometry":{"xywh":[20.5,40.,120.,60.]}},
        {"record_va":0x13740,"geometry":{"xywh":[-10.,40.,120.,60.]}}]}))
    items=M.collect(res,rows)
    assert len(items)==3
    assert all(v.row_id is None and "hypothesis" in v.label for v in items[1:])
    assert items[1].canvas==(640,480)
    with pytest.raises(ValueError):M.stage_size(items[1],rows,(200,100))

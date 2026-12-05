import json
import pytest
from xbetune import workspace_reuse as W,xploder_adapter as X,overlay_status as S
from xbetune.xbe import Xbe
from xbetune.patch import PatchError
from tests.test_xploder_adapter import fixture,fake

def test_verified_existing_reservation(tmp_path):
    p=tmp_path/"input.xbe";p.write_bytes(fixture())
    helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    out=tmp_path/"storage.xbe";X.export(p,out,helper,runner=fake)
    x=Xbe.load(str(out));a,b=W.reservation(x)
    assert (a.raw_size,b.raw_size)==(32768,32768)
    original,j=W.verified_parent(out,x)
    assert bytes(original.data)==p.read_bytes()
    Path=type(out)
    Path(str(out)+".xbetune-patch.json").unlink()
    with pytest.raises(PatchError,match="journal"):W.verified_parent(out,x)
    data=bytearray(x.data);data[a.raw_addr]=1
    with pytest.raises(PatchError,match="occupied"):W.reservation(Xbe(data))

@pytest.mark.parametrize("counts,result",[((0,0,0),"no_hook_execution_observed"),((100,0,0),"hook_observed_no_drawing"),((125,1,0),"draw_entered_no_return_observed"),((126,2,2),"clear_return_observed_visibility_unverified")])
def test_observation_does_not_claim_pixels(counts,result):
    assert S.execution_assessment(dict(zip(("hook_entries","draw_attempts","draw_returns"),counts)))==result

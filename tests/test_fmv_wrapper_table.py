import pytest
from xbetune import fmv_wrapper_table as T
from tests.test_fmv_wrapper_creation import fixture

@pytest.mark.parametrize("selector,fmt,conversion",[(0,0x1e,3),(3,0x11,10)])
def test_bounded_table_and_same_caller(selector,fmt,conversion):
    x,res=fixture(selector=selector,shape="table")
    r=T.inspect(x,res)
    assert len(r["leads"])==len(r["same_caller_links"])==1 and not r["truncated"]
    v=r["same_caller_links"][0]
    assert (v["selected_native_format"],v["selected_decoder_conversion"],v["selected_stored_mode"])==(fmt,conversion,selector)
    assert v["conversion_table_values"]==[3,1,2,10]
    assert not v["patch_eligible"] and not r["physical_savings_verified"]

def test_split_initialization_and_playback_link_is_conditional():
    x,res=fixture(shape="split")
    r=T.inspect(x,res)
    assert len(r["leads"])==1 and not r["same_caller_links"] and len(r["separate_slot_links"])==1
    v=r["separate_slot_links"][0]
    assert v["object_pointer_slot_va"]==0x13300
    assert v["conditional_shared_slot_origin"] and not v["same_runtime_generation_verified"]
    assert not v["patch_eligible"]
    x,res=fixture("slot",shape="split")
    assert not T.inspect(x,res)["separate_slot_links"]

@pytest.mark.parametrize("bad",["writable","mapping","signed","join"])
def test_refuse_unbounded_or_untrusted_table(bad):
    x,res=fixture(bad,shape="table")
    assert not T.inspect(x,res)["leads"]

@pytest.mark.parametrize("bad",["object","field","height","intervening","abi"])
def test_unrelated_initializer_not_linked(bad):
    x,res=fixture(bad,shape="table")
    assert not T.inspect(x,res)["same_caller_links"]

def test_cancellation_and_budget(monkeypatch):
    x,res=fixture(shape="table")
    assert T.inspect(x,res,stopped=lambda:True)["truncated"]
    monkeypatch.setattr(T,"MAX_BYTES",1)
    assert T.inspect(x,res)["truncated"]

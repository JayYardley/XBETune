from xbetune.display_compatibility import evaluate

def codes(before,after,target=(1280,720)):
    return {v.code:v.level for v in evaluate(before,after,target)}

def test_combination_checks_and_baseline_preservation():
    base={"width":640,"height":480,"Flags":0x121,"MultiSampleType":0x1022,
          "SwapEffect":3,"BackBufferCount":2,"BackBufferFormat":6,
          "EnableAutoDepthStencil":1,"AutoDepthStencilFormat":0x2a}
    assert not codes(base,base)
    hd={**base,"width":1280,"height":720}
    r=codes(base,hd)
    assert all(r[k]=="warning" for k in ("hd_interlace","sd_pixel_aspect","lockable_aa","swap_aa","swap_count"))
    assert codes(base,{**hd,"Flags":0x60})["scan_flags"]=="block"
    assert codes(base,{**hd,"AutoDepthStencilFormat":0x2c})["stencil_loss"]=="block"
    assert codes(base,{**hd,"AutoDepthStencilFormat":0x2b})["depth_representation"]=="block"
    assert codes(base,{**hd,"EnableAutoDepthStencil":0})["depth_disable"]=="block"
    assert codes(base,{**hd,"BackBufferFormat":0x11})["alpha_loss"]=="block"
    assert "stencil_loss" not in codes(base,{**hd,"MultiSampleType":0x11})
    assert "swap_aa" not in codes(base,{**hd,"MultiSampleType":0x11})

def test_unknown_fields_do_not_invent_constraints():
    assert not codes({"width":640},{"width":1280})
    base={"width":640,"height":480,"MultiSampleType":0x1233,"BackBufferCount":3,"BackBufferFormat":6}
    assert codes(base,{**base,"width":1280,"height":720})["stock_ram_pressure"]=="warning"

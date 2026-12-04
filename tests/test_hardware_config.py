import pytest
from xbetune import patch_config as C,hardware_config as H

def rows():
    return [C.single_row(p,{"source_sha256":"a"*64,"patched_sha256":"b"*64,"patch_ids":["resolution"]}) for p in ("default.xbe","Engine/game.xbe")]

def test_defaults_and_per_xbe_revision(tmp_path):
    items=rows()
    d=C.write(tmp_path,items,hardware={"cpu_mhz":1400,"ram_mb":128})
    assert d["runtime_contract"]==2
    data=C.verify(tmp_path,d,items)
    a,b=[H.section_for(r["path"],r["source_sha256"],d["name"]) for r in items]
    assert a!=b
    assert H.read_values(data,a)=={"cpu_hz":1400000000,"ram_mb":128,"gpu_hz":233000000,"timing_mode":1}
    new=H.revised_copy(tmp_path,d,items,tmp_path/"variant",{b:{"cpu_hz":925000000,"ram_mb":64,"gpu_hz":0,"timing_mode":2}})
    edited=C.verify(tmp_path/"variant",new,items)
    assert H.read_values(edited,a)==H.read_values(data,a)
    assert H.read_values(edited,b)["cpu_hz"]==925000000
    assert H.read_values(edited,b)["timing_mode"]==2
    assert C.verify(tmp_path,d,items)==data
    assert new["sha256"]!=d["sha256"]
    assert b"runtime_consumer = not_installed" in edited
    assert b"runtime_reader = false" in edited
    with pytest.raises(C.ConfigError):H.revised_copy(tmp_path,d,items,tmp_path/"bad",{"other":H.defaults({})})
    with pytest.raises(C.ConfigError):H.revised_copy(tmp_path,d,items,tmp_path/"bad2",{b:{"cpu_hz":0,"ram_mb":64,"gpu_hz":0,"timing_mode":1}})
    with pytest.raises(C.ConfigError):H.read_values(data,"not-present")
    (tmp_path/d["name"]).write_bytes(edited)
    with pytest.raises(C.ConfigError):C.verify(tmp_path,d,items)

def test_stock_unknown_and_firmware_policy():
    assert H.defaults({"cpu_mhz":733,"ram_mb":64})["cpu_hz"]==733333333
    assert H.defaults({})==H.stock()=={"cpu_hz":733333333,"ram_mb":64,"gpu_hz":233000000,"timing_mode":0}
    for values in ({"cpu_hz":True,"ram_mb":64,"gpu_hz":0,"timing_mode":0},
                   {"cpu_hz":1400000000,"ram_mb":96,"gpu_hz":0,"timing_mode":1},
                   {"cpu_hz":1400000000,"ram_mb":64,"gpu_hz":0,"timing_mode":3}):
        with pytest.raises(C.ConfigError):H.validate(values)


def test_runtime_fallback_and_legacy_zero_declarations(tmp_path):
    section="runtime:hardware"
    legacy=b"[runtime:hardware]\ncpu_hz=0\nram_mb=0\ngpu_hz=0\ntiming_mode=0\n"
    assert H.resolve(legacy,section)=={"values":H.stock(),"source":"ini"}
    for raw in (b"",legacy.replace(b"timing_mode=0",b"timing_mode=1"),
                legacy.replace(b"ram_mb=0",b"ram_mb=96"),legacy.replace(b"gpu_hz=0\n",b""),legacy+b"cpu_hz=1400000000\n"):
        assert H.resolve(raw,section)=={"values":H.stock(),"source":"stock_fallback"}
    assert H.resolve(legacy,"runtime:other")["source"]=="stock_fallback"
    assert H.defaults({"cpu_mhz":1400,"ram_mb":128})["timing_mode"]==1
    assert H.defaults({"gpu_hz":250000000})["gpu_hz"]==250000000

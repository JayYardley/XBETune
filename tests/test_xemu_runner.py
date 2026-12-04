import json,os,sys,tomllib
import pytest
from xbetune import xemu_runner as R

def test_config_isolated_paths():
    data=tomllib.loads(R.config_text('a"b','c','d','e'))
    assert data["sys"]["files"]["bootrom_path"]=='a"b'
    assert data["sys"]["files"]["eeprom_path"]=="e"

@pytest.mark.skipif(os.name!="posix",reason="POSIX process isolation")
def test_fake_emulator_reports_only_observations(tmp_path):
    p=tmp_path/"fake-xemu"
    p.write_text("#!"+sys.executable+"\nimport sys,time\nassert '-snapshot' in sys.argv\nassert '-config_path' in sys.argv\nprint('Target: [color @ 0x123] clip:x=0,w=1280,y=0,h=720',flush=True)\ntime.sleep(10)\n")
    p.chmod(0o755)
    for name in ("mcpx","bios","hdd","game.iso"):(tmp_path/name).write_bytes(b"fixture")
    r=R.run(xemu=p,mcpx=tmp_path/"mcpx",bios=tmp_path/"bios",hdd=tmp_path/"hdd",iso=tmp_path/"game.iso",seconds=1,display="none")
    assert r["sample_window_reached"] and not r["boot_verified"] and not r["native_720p_verified"]
    assert r["state"]=="target_sized_surface_observed"
    assert str(tmp_path) not in json.dumps(r)

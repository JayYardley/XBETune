import json,os,sys,tomllib
import pytest
from xbetune import xemu_runner as R

def test_config_isolated_paths():
    data=tomllib.loads(R.config_text('a"b','c','d','e'))
    assert data["sys"]["files"]["bootrom_path"]=='a"b'
    assert data["sys"]["files"]["eeprom_path"]=="e"
    assert data["general"]["show_welcome"] is False
    assert data["general"]["updates"]["check"] is False
    assert data["sys"]["mem_limit"]=="64"
    assert data["sys"]["avpack"]=="hdtv"
    assert data["display"]["quality"]["surface_scale"]==1
    data=tomllib.loads(R.config_text("a","b","c","d","game.iso",128))
    assert data["sys"]["files"]["dvd_path"]=="game.iso"
    assert data["sys"]["mem_limit"]=="128"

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


@pytest.mark.skipif(os.name!="posix",reason="Unix QMP socket")
def test_qmp_read_only_status(tmp_path):
    import socket,threading
    endpoint=tmp_path/"qmp.sock"
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(endpoint));server.listen(1)
        def respond():
            conn,_=server.accept()
            with conn,conn.makefile("rwb") as f:
                f.write(b'{"QMP":{}}\n');f.flush()
                assert json.loads(f.readline())["execute"]=="qmp_capabilities"
                f.write(b'{"return":{}}\n');f.flush()
                assert json.loads(f.readline())["execute"]=="query-status"
                f.write(b'{"event":"RESUME"}\n{"return":{"running":true,"status":"running"}}\n');f.flush()
        worker=threading.Thread(target=respond);worker.start()
        assert R.query_status(endpoint)=={"status":"running","running":True}
        worker.join(2)
        assert not worker.is_alive()

def test_screenshot_rejects_no_display(tmp_path):
    with pytest.raises(R.RunnerError,match="Screenshot" if os.name=="posix" else "Linux/POSIX"):
        R.run(xemu="x",mcpx="m",bios="b",hdd="h",iso="i",display="none",screenshot=tmp_path/"shot.png")

"""NV2A signals are observations, not a proof of an upscaled or native scene."""
from pathlib import Path
from types import SimpleNamespace
import json
import subprocess
import pytest
from xbetune import xemu_telemetry as t


def test_color_surface_trace_has_dimensions_but_not_native_proof():
    trace='''[xemu] nv2a_pgraph_surface_target Target: [Color @ 0x11112222] (linear) aa:0 clip:x=0,w=1280,y=0,h=720
[xemu] nv2a_pgraph_surface_render_to_texture Rendering surface 0x11112222 to texture (1280x720)
'''
    got=t.interpret_trace(trace)
    assert got['state']=='target_sized_surface_observed'
    assert got['clip_targets'][0]['width']==1280
    assert got['render_to_texture'][0]['height']==720
    assert not got['native_720p_verified']


def test_below_target_no_events_and_bad_values():
    trace='nv2a_pgraph_surface_target Target: [Color @ 0x11112222] (tiled) aa:0 clip:x=0,w=640,y=0,h=480\n'
    got=t.interpret_trace(trace)
    assert got['state']=='only_smaller_surfaces_observed'
    assert got['native_720p_verified'] is False
    assert t.interpret_trace('')['state']=='no_nv2a_surface_events'
    assert t.interpret_trace('Target: [Color @ 0x1] clip:x=0,w=99999,y=0,h=99999')['state']=='no_nv2a_surface_events'


def test_unattended_launch_uses_snapshot_and_trace_and_inconclusive_on_early_exit(monkeypatch,tmp_path):
    binary=tmp_path/'xemu';binary.write_bytes(b'fake')
    iso=tmp_path/'test.iso';iso.write_bytes(b'iso')
    calls=[]
    class Fake:
        returncode=2
        def __init__(self,args,**kw):calls.append(args)
        def wait(self,timeout):return 2
    from xbetune import media_dependencies as md
    monkeypatch.setattr(md,'require_image',lambda *args:{'ready':True})
    monkeypatch.setattr(t.subprocess,'Popen',Fake)
    got=t.run_unattended_xemu(binary,iso,seconds=1,output_dir=tmp_path)
    assert got['state']=='emulator_exited_before_sampling_window'
    assert got['boot_verified'] is False and got['native_720p_verified'] is False
    assert got['exited_before_timeout']
    assert '-snapshot' in calls[0] and '-display' in calls[0]
    assert any('events=' in arg for arg in calls[0])
    assert Path(got['report_path']).exists()


def test_unattended_timeout_terminates_properly(monkeypatch,tmp_path):
    binary=tmp_path/'xemu';binary.write_bytes(b'fake')
    disc=tmp_path/'x.iso';disc.write_bytes(b'iso')
    calls=[]
    class Fake:
        returncode=-15
        def __init__(self,args,**kwargs):calls.append(args)
        def wait(self,timeout):
            if not hasattr(self,'killed'):
                raise subprocess.TimeoutExpired('xemu',timeout)
            return -15
        def terminate(self): self.killed=True
    from xbetune import media_dependencies as md
    monkeypatch.setattr(md,'require_image',lambda *args:{'ready':True})
    monkeypatch.setattr(t.subprocess,'Popen',Fake)
    got=t.run_unattended_xemu(binary,disc,seconds=1,headless=False)
    assert not got['exited_before_timeout']
    assert '-display' not in calls[0]
    assert not got['native_720p_verified']


def test_unattended_invalid_arguments(tmp_path):
    binary=tmp_path/'xemu';binary.write_bytes(b'fake')
    iso=tmp_path/'x.iso';iso.write_bytes(b'fake')
    with pytest.raises(t.XemuTraceError,match='duration'):
        t.run_unattended_xemu(binary,iso,seconds=0)
    with pytest.raises(t.XemuTraceError,match='disc|ISO|XISO'):
        t.run_unattended_xemu(binary,tmp_path/'anything.cci')


def test_missing_media_never_launches(monkeypatch,tmp_path):
    from xbetune import media_dependencies as md
    binary=tmp_path/"xemu";binary.write_bytes(b"fake")
    image=tmp_path/"test.iso";image.write_bytes(b"fake")
    def refuse(*args):raise md.DependencyError("Missing media")
    monkeypatch.setattr(md,"require_image",refuse)
    monkeypatch.setattr(t.subprocess,"Popen",lambda *a,**k:pytest.fail("Emulator must not launch"))
    with pytest.raises(t.XemuTraceError,match="Missing media"):t.run_unattended_xemu(binary,image)

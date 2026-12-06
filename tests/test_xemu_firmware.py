import tempfile
from pathlib import Path
import unittest
from xbetune.xemu_firmware import Firmware, private_config


class FirmwareTests(unittest.TestCase):
    def test_missing_and_size(self):
        with self.assertRaises(ValueError):
            Firmware().validated()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = [root/"boot.bin", root/"flash.bin", root/"disk.qcow2"]
            for path, count in zip(paths, (511, 256*1024, 32)):
                path.write_bytes(b"x"*count)
            profile = Firmware(*(str(p) for p in paths))
            with self.assertRaises(ValueError):
                profile.validated()
            paths[0].write_bytes(b"x"*512)
            self.assertEqual(profile.validated().mcpx, str(paths[0].resolve()))

    def test_private_config_and_cleanup(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = [root/"boot.bin", root/"flash.bin", root/"disk.qcow2", root/"eeprom.bin"]
            for path, count in zip(paths, (512, 256*1024, 32, 256)):
                path.write_bytes(b"x"*count)
            profile = Firmware(*(str(p) for p in paths))
            before = [p.read_bytes() for p in paths]
            with private_config(profile, root/"test.iso", 128) as config:
                data = config.read_text()
                self.assertIn('mem_limit = "128"', data)
                self.assertIn('enable = false', data)
                self.assertNotIn(str(paths[0]), data)
                self.assertEqual((config.parent/"mcpx.bin").read_bytes(), before[0])
                self.assertEqual((config.parent/"eeprom.bin").read_bytes(), before[3])
                self.assertIn("hdd_path", data)
            self.assertFalse(config.exists())
            self.assertEqual([p.read_bytes() for p in paths], before)


if __name__ == "__main__":
    unittest.main()


def test_private_hd_eeprom_copy(tmp_path):
    import struct
    from xbetune.xemu_eeprom import checksum,video_profile
    raw=bytearray(256)
    raw[:48]=bytes(range(48))
    struct.pack_into("<I",raw,0x58,0x00400100)
    struct.pack_into("<I",raw,0x94,0x00040001)
    struct.pack_into("<I",raw,0x30,checksum(raw[0x34:0x60]))
    struct.pack_into("<I",raw,0x60,checksum(raw[0x64:0xc0]))
    paths=[tmp_path/n for n in ("boot","flash","hdd","eeprom")]
    for p,size in zip(paths,(512,262144,32)):p.write_bytes(bytes(size))
    paths[3].write_bytes(raw)
    with private_config(Firmware(*(str(p) for p in paths)),tmp_path/"test.iso",64,hd_profile=True) as cfg:
        out=(cfg.parent/"eeprom.bin").read_bytes()
        profile=video_profile(out)
        assert profile["720p"] and profile["480p"] and not profile["1080i"]
        assert out[:0x60]==raw[:0x60] and out[0x98:]==raw[0x98:]
        assert struct.unpack_from("<I",out,0x94)[0]==0x000a0001
    assert paths[3].read_bytes()==raw

def test_eeprom_invalid_and_pal_rejected():
    import struct,pytest
    from xbetune.xemu_eeprom import checksum,enable_hd
    raw=bytearray(256)
    with pytest.raises(ValueError,match="checksum"):enable_hd(raw)
    struct.pack_into("<I",raw,0x58,0x00800300)
    struct.pack_into("<I",raw,0x30,checksum(raw[0x34:0x60]))
    struct.pack_into("<I",raw,0x60,checksum(raw[0x64:0xc0]))
    with pytest.raises(ValueError,match="NTSC"):enable_hd(raw)

def test_auto_eeprom_generation_precedes_configuration(tmp_path,monkeypatch):
    import struct
    from xbetune import xemu_eeprom as E
    ee=tmp_path/"eeprom.bin";cfg=tmp_path/"xemu.toml";cfg.touch()
    raw=bytearray(256)
    struct.pack_into("<I",raw,0x58,0x00400100)
    struct.pack_into("<I",raw,0x30,E.checksum(raw[0x34:0x60]))
    struct.pack_into("<I",raw,0x60,E.checksum(raw[0x64:0xc0]))
    class Fake:
        returncode=None
        def __init__(self,args,**kw):
            assert "-S" in args and "-snapshot" in args and "-nic" in args
            ee.write_bytes(raw)
        def poll(self):return self.returncode
        def terminate(self):self.returncode=0
        def wait(self,timeout):return self.returncode
    monkeypatch.setattr(E.subprocess,"Popen",Fake)
    profile=E.prepare_private(ee,cfg,tmp_path/"xemu.exe")
    assert profile["source"]=="xemu_generated" and profile["720p"]
    assert E.video_profile(ee.read_bytes())["720p"]

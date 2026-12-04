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

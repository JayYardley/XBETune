import io
import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from xbetune import xemu_hdd as h


class Response(io.BytesIO):
    def __init__(self, data, url):
        super().__init__(data)
        self.url = url

    def geturl(self):
        return self.url


class HDDTests(unittest.TestCase):
    def test_provision_and_cache(self):
        disk = struct.pack(">4sIQIIQ", b"QFI\xfb", 3, 0, 0, 16, 8*1024**3) + bytes(40)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr(h.NAME, disk)
        archive = buf.getvalue()
        import hashlib
        metadata = {"tag_name": "1.0", "assets": [{"name": h.ASSET, "size": len(archive),
                    "digest": "sha256:" + hashlib.sha256(archive).hexdigest(), "browser_download_url": h.SOURCE}]}
        def opener(request, timeout):
            url = request.full_url
            return Response(json.dumps(metadata).encode() if url == h.METADATA else archive, url)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(h.ensure(temp, opener=opener))
            self.assertEqual(path.read_bytes(), disk)
            self.assertEqual(h.ensure(temp, opener=lambda *_a, **_k: self.fail("cache should work")), str(path))
            path.write_bytes(b"corrupt")
            self.assertEqual(h.cached(temp), "")
            self.assertEqual(Path(h.ensure(temp, opener=opener)).read_bytes(), disk)
            metadata["assets"][0]["digest"] = "sha256:" + "0"*64
            path.unlink()
            with self.assertRaises(ValueError):
                h.ensure(temp, opener=opener)

    def test_reject_backing_disk(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / h.NAME
            path.write_bytes(struct.pack(">4sIQIIQ", b"QFI\xfb", 3, 72, 4, 16, 8*1024**3) + bytes(40))
            with self.assertRaises(ValueError):
                h.check_disk(path)


if __name__ == "__main__":
    unittest.main()

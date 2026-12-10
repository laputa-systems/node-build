import struct
import unittest

from buildsys.temporal_data import zoneinfo64


class TemporalDataTest(unittest.TestCase):
    def test_extracts_resource_without_package_padding(self):
        resource = struct.pack("<H2s8x4s8x6I", 24, b"\xda\x27", b"ResB", 0, 4, 0, 0, 6, 0)
        header = struct.pack("<H2s8x4s8x", 24, b"\xda\x27", b"CmnD")
        name = b"icudt78l/zoneinfo64.res\0"
        package = header + struct.pack("<III", 1, 12, 12 + len(name)) + name + resource + b"\xaa" * 12
        self.assertEqual(zoneinfo64(package), resource)
        with self.assertRaisesRegex(ValueError, "invalid ICU zoneinfo64 resource size"):
            zoneinfo64(package[:-13])
        with self.assertRaisesRegex(ValueError, "does not contain zoneinfo64"):
            zoneinfo64(package.replace(b"zoneinfo64.res", b"notzoneinf.res"))

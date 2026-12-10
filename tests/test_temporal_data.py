import bz2
import struct
import tempfile
import unittest
from pathlib import Path

from buildsys.temporal_data import stage, zoneinfo64


def fixture() -> tuple[bytes, bytes]:
    resource = struct.pack("<H2s8x4s8x6I", 24, b"\xda\x27", b"ResB", 0, 4, 0, 0, 6, 0)
    header = struct.pack("<H2s8x4s8x", 24, b"\xda\x27", b"CmnD")
    name = b"icudt78l/zoneinfo64.res\0"
    package = header + struct.pack("<III", 1, 12, 12 + len(name)) + name + resource + b"\xaa" * 12
    return package, resource


class TemporalDataTest(unittest.TestCase):
    def test_extracts_resource_without_package_padding(self):
        package, resource = fixture()
        self.assertEqual(zoneinfo64(package), resource)
        with self.assertRaisesRegex(ValueError, "invalid ICU zoneinfo64 resource size"):
            zoneinfo64(package[:-13])
        with self.assertRaisesRegex(ValueError, "does not contain zoneinfo64"):
            zoneinfo64(package.replace(b"zoneinfo64.res", b"notzoneinf.res"))

    def test_stage_replaces_symlink_without_writing_its_target(self):
        package, resource = fixture()
        with tempfile.TemporaryDirectory() as scratch:
            source = Path(scratch)
            inputs = source / "deps/icu-small/source/data/in"
            inputs.mkdir(parents=True)
            (inputs / "icudt78l.dat.bz2").write_bytes(bz2.compress(package))
            original = source / "original.res"
            original.write_bytes(b"unchanged")
            dest = source / "node-build-icu4x/zoneinfo64.res"
            dest.parent.mkdir()
            dest.symlink_to(original)
            stage(source)
            self.assertFalse(dest.is_symlink())
            self.assertEqual(dest.read_bytes(), resource)
            self.assertEqual(original.read_bytes(), b"unchanged")

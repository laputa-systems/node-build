import bz2
import struct
import tempfile
from pathlib import Path


def zoneinfo64(package: bytes) -> bytes:
    if len(package) < 28 or package[2:4] != b"\xda\x27" or package[8:9] != b"\0" or package[12:16] != b"CmnD":
        raise ValueError("expected little-endian ICU common data")
    table = struct.unpack_from("<H", package)[0]
    if not 24 <= table <= len(package) - 4:
        raise ValueError("invalid ICU common data header size")
    count = struct.unpack_from("<I", package, table)[0]
    toc_end = table + 4 + count * 8
    if toc_end > len(package):
        raise ValueError("invalid ICU common data table size")
    for name_offset, data_offset in struct.iter_unpack("<II", package[table + 4:toc_end]):
        name, start = table + name_offset, table + data_offset
        if not toc_end <= name < start <= len(package):
            raise ValueError("invalid ICU common data entry")
        end = package.find(b"\0", name, start)
        if end < 0:
            raise ValueError("unterminated ICU common data entry name")
        if not package[name:end].endswith(b"/zoneinfo64.res"):
            continue
        if package[start + 2:start + 4] != b"\xda\x27" or package[start + 12:start + 16] != b"ResB":
            raise ValueError("expected ICU zoneinfo64 resource")
        header = struct.unpack_from("<H", package, start)[0]
        body = start + header
        if header < 24 or header % 4 or body + 20 > len(package):
            raise ValueError("invalid ICU zoneinfo64 header size")
        indexes = struct.unpack_from("<I", package, body + 4)[0] & 0xff
        words = struct.unpack_from("<I", package, body + 16)[0]
        limit = body + words * 4
        if indexes < 4 or words <= indexes or limit > len(package):
            raise ValueError("invalid ICU zoneinfo64 resource size")
        return package[start:limit]
    raise ValueError("ICU common data does not contain zoneinfo64.res")


def stage(source: Path) -> None:
    data_dir = source / "deps/icu-small/source/data/in"
    bundles = sorted(data_dir.glob("icudt*l.dat.bz2"))
    if len(bundles) != 1:
        raise ValueError(f"expected one compressed ICU data package in {data_dir}")
    data = zoneinfo64(bz2.decompress(bundles[0].read_bytes()))
    dest = source / "node-build-icu4x/zoneinfo64.res"
    if not dest.is_symlink() and dest.is_file() and dest.read_bytes() == data:
        return
    with tempfile.TemporaryDirectory(prefix=".zoneinfo-", dir=dest.parent) as scratch:
        staged = Path(scratch) / dest.name
        staged.write_bytes(data)
        staged.replace(dest)

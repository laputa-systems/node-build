import hashlib
import json
import sys
import tarfile
import tempfile
from pathlib import Path

import node_patches

root = Path.cwd()
archive = root.parent / 'full-cold/build/cache/node-26.14.0.tar.gz'
assert hashlib.sha256(archive.read_bytes()).hexdigest() in (root / 'sources.lock.json').read_text()[:600]
with tempfile.TemporaryDirectory(dir=root.parents[1] / 'tmp') as folder:
    tmp = Path(folder)
    patches = tmp / 'repo/patches/node'
    patches.mkdir(parents=True)
    paths = set()
    for patch in sorted((root / 'patches/node').glob('*.patch')):
        if int(patch.name[:4]) <= int(sys.argv[1]):
            (patches / patch.name).symlink_to(patch)
            paths.update(f.path for f in node_patches.parse_patch(patch.read_text()))
    manifest = root / 'overlays/node.json'
    if manifest.exists():
        (tmp / 'repo/overlays').symlink_to(manifest.parent)
        paths.update(json.loads(manifest.read_text()))
    with tarfile.open(archive, 'r|gz') as tar:
        for item in tar:
            path = item.name.partition('/')[2]
            if path in paths:
                dest = tmp / 'source' / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(tar.extractfile(item).read())
    for expected in ('Node patch series: applied', 'Node patch series: already applied'):
        result = node_patches.apply_series(tmp / 'repo', tmp / 'source', RuntimeError)
        assert result == expected, result
        print(len(paths), result, flush=True)

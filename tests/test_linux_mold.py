import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from buildsys import bootstrap, recipes

REPO_ROOT = Path(__file__).resolve().parents[1]
TRIPLES = ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")


class MoldTest(unittest.TestCase):
    def test_linux_recipe_selects_mold_for_both_architectures(self):
        for triple in TRIPLES:
            with self.subTest(triple=triple):
                self.assertIn("-fuse-ld=mold", recipes.recipe_for_triple(triple)["ldflags"])

    def test_stages_only_the_verified_mold_executable(self):
        with tempfile.TemporaryDirectory(dir=REPO_ROOT / ".work/tmp") as scratch:
            root = Path(scratch)
            triple = TRIPLES[0]
            archive = root / "build/cache" / f"mold-{triple}-3.0.0.tar.gz"
            archive.parent.mkdir(parents=True)
            with tarfile.open(archive, "w:gz") as tar:
                member = tarfile.TarInfo("mold-3.0.0-x86_64-linux-musl/bin/mold")
                member.mode = 0o755
                member.size = len(b"fixture mold")
                tar.addfile(member, io.BytesIO(b"fixture mold"))
            content = archive.read_bytes()
            entry = {"name": f"mold-{triple}", "version": "3.0.0", "role": "toolchain", "target": triple,
                     "url": "https://example.test/mold.tar.gz", "sha256": hashlib.sha256(content).hexdigest(),
                     "size": len(content)}
            (root / "sources.lock.json").write_text(json.dumps({"schema_version": 1, "inputs": [entry]}))
            binary = bootstrap.prepare_mold(root, triple)
            self.assertEqual(binary.name, "ld.mold")
            self.assertEqual(binary.read_bytes(), b"fixture mold")
            self.assertTrue(binary.stat().st_mode & 0o111)
            self.assertEqual(bootstrap.prepare_mold(root, triple), binary)
            binary.write_bytes(b"tampered")
            with self.assertRaisesRegex(bootstrap.BootstrapError, "mold binary"):
                bootstrap.prepare_mold(root, triple)
            binary.unlink()
            archive.write_bytes(content + b"tampered")
            with self.assertRaises(bootstrap.BootstrapError):
                bootstrap.prepare_mold(root, triple)

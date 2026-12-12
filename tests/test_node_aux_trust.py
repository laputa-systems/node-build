import base64
import os
import shutil
import subprocess
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

from tests.test_node_x509_native import tlv

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/tls"
SERVER_AUTH = tlv(0x06, bytes.fromhex("2b06010505070301"))


@dataclass(frozen=True)
class Variant:
    product: str
    stock: str
    alias: str | None = None
    trust: bool = False
    reject: bool = False


VARIANTS = {
    "alias": Variant(product="ok", stock="ok", alias="ordinary alias"),
    "alias-trust": Variant(product="restricted", stock="ok", alias="with trust", trust=True),
    "alias-reject": Variant(product="restricted", stock="rejected", alias="with reject", reject=True),
    "trust": Variant(product="restricted", stock="ok", trust=True),
    "reject": Variant(product="restricted", stock="rejected", reject=True),
}


def trusted_certificate(pem: bytes, *, alias: str | None = None, trust: bool = False,
                        reject: bool = False) -> bytes:
    lines = pem.strip().splitlines()
    if lines[0] != b"-----BEGIN CERTIFICATE-----" or lines[-1] != b"-----END CERTIFICATE-----":
        raise ValueError("expected one PEM certificate")
    certificate = base64.b64decode(b"".join(lines[1:-1]), validate=True)
    aux = (tlv(0x30, SERVER_AUTH) if trust else b"") + (tlv(0xA0, SERVER_AUTH) if reject else b"")
    if alias is not None:
        aux += tlv(0x0C, alias.encode())
    body = base64.b64encode(certificate + tlv(0x30, aux))
    wrapped = b"\n".join(body[start:start + 64] for start in range(0, len(body), 64))
    return b"-----BEGIN TRUSTED CERTIFICATE-----\n" + wrapped + b"\n-----END TRUSTED CERTIFICATE-----\n"


def write_variants(root: Path) -> dict[str, Path]:
    plain = (FIXTURES / "ca.pem").read_bytes()
    paths = {}
    for name, variant in VARIANTS.items():
        paths[name] = root / f"{name}.pem"
        paths[name].write_bytes(trusted_certificate(plain, alias=variant.alias, trust=variant.trust,
                                                    reject=variant.reject))
    return paths


def clean_env() -> dict[str, str]:
    env = os.environ.copy()
    for key in ("NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "NODE_USE_SYSTEM_CA"):
        env.pop(key, None)
    return env


class AuxiliaryTrustTest(unittest.TestCase):
    def test_generated_auxiliary_trust_has_openssl_meaning_in_stock_node(self):
        reference = os.environ.get("NODE_REFERENCE")
        if not reference:
            self.skipTest("stock NODE_REFERENCE is required")
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temp:
            for name, path in write_variants(Path(temp)).items():
                with self.subTest(case=name):
                    subprocess.run([reference, str(FIXTURES / "node-aux-trust.cjs"), str(FIXTURES), "explicit",
                                    str(path), VARIANTS[name].stock], env=clean_env(), check=True, timeout=30)

    def test_auxiliary_restrictions_preserve_each_certificate_source(self):
        binary = Path(os.environ.get("NODE_BUILD_TEST_BINARY", ROOT / "build/src/node-v26.14.0/out/Release/node"))
        if not binary.is_file():
            self.skipTest("native Node artifact is required")
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temp:
            root = Path(temp)
            plain = FIXTURES / "ca.pem"
            cases = {"plain": (plain, "ok")}
            for name, path in write_variants(root).items():
                cases[name] = (path, VARIANTS[name].product)
            duplicate = root / "duplicate.pem"
            duplicate.write_bytes(plain.read_bytes() + cases["reject"][0].read_bytes())
            cases["duplicate"] = (duplicate, "restricted")
            for name, (ca, expected) in cases.items():
                for mode in ("explicit", "file", "directory"):
                    with self.subTest(case=name, mode=mode):
                        env = clean_env()
                        env["SSL_CERT_FILE"] = str(ca) if mode == "file" else ""
                        directory = root / f"{name}-dir"
                        directory.mkdir(exist_ok=True)
                        if mode == "directory":
                            shutil.copyfile(ca, directory / "528011b8.0")
                        env["SSL_CERT_DIR"] = str(directory) if mode == "directory" else ""
                        args = [str(binary)]
                        if mode != "explicit":
                            args.append("--use-openssl-ca")
                        args.extend([str(FIXTURES / "node-aux-trust.cjs"), str(FIXTURES), mode, str(ca), expected])
                        subprocess.run(args, env=env, check=True, timeout=30)
            for initial, replacement, expected in (
                (cases["plain"][0], cases["reject"][0], "ok"),
                (cases["reject"][0], cases["plain"][0], "restricted"),
            ):
                snapshot = root / "snapshot.pem"
                shutil.copyfile(initial, snapshot)
                env = clean_env()
                env.update(SSL_CERT_FILE=str(snapshot), SSL_CERT_DIR="")
                subprocess.run([str(binary), "--use-openssl-ca", str(FIXTURES / "node-aux-trust.cjs"),
                                str(FIXTURES), "snapshot", str(snapshot), expected, str(replacement)],
                               env=env, check=True, timeout=30)

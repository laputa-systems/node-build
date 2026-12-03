from pathlib import Path
import subprocess
import sys
root = Path.cwd()
sys.path.insert(0, str(root))
from buildsys import crypto_shim as c
vendor = c.vendor_dir(root)
crate = root / 'rust'
c.check_vendor(vendor, (crate / 'Cargo.lock').read_text())
env = c._cargo_env(root, use_kache=True)
env['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join([
    f'--remap-path-prefix={vendor}=/vendor',
    f'--remap-path-prefix={crate}=/rust',
    f'--remap-path-prefix={c.rustls.work_dir(root)}=/rustls',
    *c.patch_rustflags(root),
])
target = 'aarch64-apple-darwin'
env['MACOSX_DEPLOYMENT_TARGET'] = c.recipes.recipe_for_triple(target)['deployment_target']
subprocess.run(['cargo', 'test', '--manifest-path', 'rust/Cargo.toml', '--offline', '--frozen',
                *c._source_replacement(vendor), '--release', '--target', target, '--lib'], env=env, check=True)

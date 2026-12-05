"""Point DEVELOPER_DIR at the Xcode that bootstrap.lock.json pins.

GitHub's xcode-27-arm64 image installs several Xcodes and its default can differ
from the locked one; doctor fails closed on that mismatch.
"""

import json
import os
from pathlib import Path

xcode = json.loads(Path("bootstrap.lock.json").read_text())["toolchain"]["xcode"]
developer_dir = Path(f"/Applications/Xcode_{xcode}.app/Contents/Developer")
if not developer_dir.is_dir():
    raise SystemExit(f"locked Xcode {xcode} is not installed at {developer_dir}")
with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as env:
    env.write(f"DEVELOPER_DIR={developer_dir}\n")
print(f"DEVELOPER_DIR={developer_dir}")

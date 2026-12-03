import hashlib, json, sys
from pathlib import Path
repo = Path(sys.argv[1])
sys.path.insert(0,str(repo))
from buildsys import ratchets
raw = Path('.work/node-suite/aarch64-unknown-linux-musl-gb5midfo')
stdout=(raw/'stdout.tap').read_bytes()
stderr=(raw/'stderr.txt').read_text()
original=json.loads((repo/'result.json').read_text())
assert hashlib.sha256(stdout).hexdigest()==original['stdout_sha256']
binary=repo/'node/bin/node'
sha=ratchets._sha256(binary)
assert sha==original['packaged_executable_sha256']
failed=ratchets.parse_tap(stdout.decode()+'\n'+stderr)
assert failed==set(original['raw_failures'])
s=ratchets.SuiteResult(failed,stdout.decode(),stderr,binary,sha)
proved,report=ratchets.reviewed_retirements(Path('build/src/node-v26.14.0').resolve(),repo,s)
print(json.dumps(dict(qualification_revision=sys.argv[2],product_revision=original['revision'],target=original['target'],packaged_executable_sha256=sha,stdout_sha256=original['stdout_sha256'],cases=original['cases'],raw_failures=len(failed),reviewed=sorted(proved),details=report),indent=2))

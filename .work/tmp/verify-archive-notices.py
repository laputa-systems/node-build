from pathlib import Path
import hashlib,json,sys,tarfile
repo=Path.cwd()
sys.path.insert(0,str(repo))
from buildsys import notices
rev,target=sys.argv[1:]
qualified=repo.parents[2]/'build/qualification'/rev/target
receipt=json.loads((qualified/'build-receipt.json').read_bytes())
expected=notices.expected(repo,target,receipt)
archive=next(qualified.glob('*.tar.xz'))
with archive.open('rb') as stream:
 digest=hashlib.file_digest(stream,'sha256').hexdigest()
assert digest==json.loads((qualified/'qualify-record.json').read_bytes())['sha256']
seen=set()
prefix='node/licenses/crypto/'
with tarfile.open(archive,'r|xz') as tar:
 for entry in tar:
  name=entry.name.removeprefix('./')
  if entry.isdir() or not name.startswith(prefix): continue
  relative=name[len(prefix):]
  assert entry.isfile() and relative not in seen and relative in expected, relative
  assert tar.extractfile(entry).read()==expected[relative], relative
  seen.add(relative)
assert seen==set(expected), set(expected)-seen
print(json.dumps({'archive_sha256':digest,'target':target,'revision':rev,'matched_notice_files':len(seen),'closure_entries':len(receipt['crypto_shim']['dependency_closure'])}))

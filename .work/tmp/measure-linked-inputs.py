from pathlib import Path
import json
import shlex
import subprocess
import sys
from buildsys.ratchets import nm_symbols
root=Path.cwd()
base=(root.parent/'tls-server-integrated/build/src/node-v26.14.0').resolve()
original=(root.parent/'full-cold/build/src/node-v26.14.0').resolve()
out=base/'out/Release'
dep=next((out/'.deps').rglob('node.d'))
command=shlex.split(dep.read_text().splitlines()[0].split(' := ',1)[1])
sources={Path(arg.replace(str(original),str(base))) for arg in command if not arg.startswith('-') and Path(arg).name in {'node_main.o','libnode.a','libnode_base.a','libncrypto.a','libncrypto_engine.a'}}
assert len(sources)==5,sources
def symbols(path, undefined):
 run=subprocess.run(['nm','-g',str(path)],capture_output=True,text=True,check=True)
 return nm_symbols(run.stdout,undefined=undefined)
openssl=symbols(out/'libopenssl.a',False)
foundation=set(json.loads((root/'baselines/openssl-census-aarch64-apple-darwin.json').read_text()))
for name in sys.argv[1:]:
 dest=root.parents[1]/'tmp'/name
 resolved=[dest/p.name if p.name in ('libnode_base.a','libncrypto.a') else p for p in sources]
 observed=set.union(*(symbols(p,True) for p in resolved)) & openssl
 (dest/'census.json').write_text(json.dumps(sorted(observed)))
 print(name,len(observed),'additions',sorted(observed-foundation),flush=True)

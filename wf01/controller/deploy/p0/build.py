"""Rebuild in DEV only. Paths relative to checkout."""
from pathlib import Path
import hashlib, shutil, subprocess, sys
p=Path('deploy/p0')
home=Path('/home/operator/.hermes')
py=home/'tools/python-3.14.9+20261021-linux-x64'
deps=home/'installs/e27e92e614075c6a/environments/ab5e9d1228a247cea8df912680b7a2ca/venv/lib/python3.14/site-packages'
rev='2e0157dd930767521e3f9ed1a7f61a7b59a0576d'
out=Path('.build/runtime')
out.mkdir(parents=True)
def put(src,dest):
    assert src.is_file() and not src.is_symlink(),src
    dest.parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(src,dest)
    dest.chmod(0o755 if dest.parent==out/'bin' else 0o644)
stdlib=py/'lib/python3.14'
(out/"lib/python3.14/lib-dynload").mkdir(parents=True,exist_ok=True)
for f in stdlib.rglob('*.py'):
    if not set(f.relative_to(stdlib).parts)&set('site-packages test tests idlelib turtledemo ensurepip tkinter __pycache__'.split()):
        put(f,out/f.relative_to(py))
put(py/'bin/python3.14',out/'bin/python3.14')
names=(p/'stock.files').read_text().splitlines()
(out/'stock').mkdir(exist_ok=True)
subprocess.run(['tar','-x','-C',out/'stock'],input=subprocess.check_output(
    ['git','-C',home/'hermes-agent','archive',rev,'--',*names]),check=True)
for name in (p/'deps.files').read_text().splitlines():
    put(deps/name,out/'stock'/name)
for name in ['hermes','sz-handoff','entry.py']:
    put(p/name,out/'bin'/name)
gh=Path('../../window-p0-01/packages/gh/usr/bin/gh')
assert hashlib.sha256(gh.read_bytes()).hexdigest()=='2fd925d68889746976958342fb749bf102bc7dc8bcba3abfa533a80ad7791673'
put(gh,out/'bin/gh')
subprocess.run(['tar','--sort=name','--owner=0','--group=0','--mtime=@0','--mode=u+rwX,go+rX,go-w','-czf',p/'transport.tar.gz','-C',out,'bin','lib','stock'],check=True)

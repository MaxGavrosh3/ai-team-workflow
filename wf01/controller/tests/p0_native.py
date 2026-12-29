"""Private initialize only. No account or model RPC, no operator home."""
import hashlib,json,os,subprocess,sys,tempfile
from pathlib import Path
from wf01 import appserver
from deploy.p0.rpc_observe import exact_config_error
kit=Path('../../devkit-01773/kit').resolve()
for name,digest in json.load(open('deploy/p0/kit.json')).items():
    assert hashlib.file_digest((kit/name).open('rb'),'sha256').hexdigest()==digest
for path in [Path('/opt/sz-wf01/bin/codex-0.177.3'),kit/'bin/codex']:
    assert hashlib.file_digest(path.open('rb'),'sha256').hexdigest()=='09896056e5ecc23fa753f5bc300cdde6bf0226f5d09aa2fe9f3e7271bfc72d5e'
    for mode in (0,0o444):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            home=root/'.codex'
            home.mkdir()
            cfg=home/'config.toml'
            cfg.touch()
            cfg.chmod(mode)
            ws=root/'workspace'
            ws.mkdir()
            env=dict(PATH='/usr/bin:/bin',HOME=t,CODEX_HOME=str(home),LANG='C.UTF-8',TMPDIR=t)
            msg=dict(id=1,method='initialize',params=dict(clientInfo=dict(name='wf01',version='1'),capabilities=dict(experimentalApi=True)))
            with subprocess.Popen(appserver.argv({'path':str(path)},str(ws)),cwd=ws,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,umask=0o027) as res:
                res.stdin.write(json.dumps(msg).encode()+b'\n')
                res.stdin.flush()
                line=res.stdout.readline()
                tail,errors=res.communicate(timeout=20)
            exact=exact_config_error(errors.replace(str(cfg).encode(),b'/var/lib/sz-wf01/home-client/.codex/config.toml'))
            init=any(json.loads(l).get('result',{}).get('codexHome')==str(home) for l in (line+tail).splitlines())
            print(path.name,oct(mode),'exit',res.returncode,'config-EACCES',exact,'initialize',init,flush=True)
            assert (res.returncode,exact,init)==((1,True,False) if not mode else (0,False,True))

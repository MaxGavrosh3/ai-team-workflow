"""Credential-free ctl namespace checks. Live mode performs metadata checks only."""
import fcntl, json, os, pwd, shutil, sqlite3, subprocess, sys, tempfile
from pathlib import Path

root=Path('/opt/sz-wf01/transport')
board=root/'kanban/boards/example'
task='t_b9bf3cbb'
db=board/'kanban.db'
dest=board/'attachments'/task


def main():
    mode,identity,release,state_id=sys.argv[1:]
    sys.path.insert(0,release)
    from wf01 import adapters
    assert os.geteuid()==pwd.getpwnam('sz-wf01-ctl').pw_uid
    assert not os.access('/home/operator',os.X_OK)
    assert f'{board.stat().st_dev}:{board.stat().st_ino}'==identity
    assert (root/'board.identity').read_text()==identity
    assert bool(os.statvfs(board).f_flag & os.ST_RDONLY)==(mode=='ro')
    env=adapters.minimal_env()
    for name in ('gh','hermes','sz-handoff','jq'):
        assert shutil.which(name,path=env['PATH'])==str((Path('/usr/bin') if name=='jq' else root/'bin')/name)
    for args,code in ((['gh','--version'],0),(['jq','--version'],0),(['sz-handoff','invalid'],64)):
        assert subprocess.run(args,capture_output=True,env=env).returncode==code
    for p in (db,board/'kanban.db.init.lock',board/'board.json',board,board/'attachments',dest):
        assert os.access(p,os.R_OK | (os.X_OK if p.is_dir() else 0))
    with (board/'kanban.db.init.lock').open('rb') as guard:
        fcntl.flock(guard,fcntl.LOCK_SH|fcntl.LOCK_NB)
    if mode!='ro':
        for p in (board,db,dest):
            assert os.access(p,os.W_OK)
    for name in ('kanban.db-wal','kanban.db-shm'):
        p=board/name
        if p.exists():
            assert os.access(p,os.R_OK | (0 if mode=='ro' else os.W_OK))
        else:
            assert mode!='ro'
    if mode=='live':
        # No SQLite opens, handler calls or test writes on the owner board.
        return
    assert (board/'.fixture').read_text()=='offline'
    assert adapters.kanban_task(task)['title']=='committed'
    assert adapters.kanban_search('tag')==[task]
    if mode=='rw':
        st=Path('/var/lib/sz-wf01/state').stat()
        assert f'{st.st_dev}:{st.st_ino}'==state_id
        body=json.dumps(dict(protocol='sz-status-v1',task_id=task,type='status_update',message_id='UPDATE-'+'A'*24))
        adapters.kanban_attach(task,body,state_dir='/var/lib/sz-wf01/state')
        assert (dest/'status.json').read_text()==body


if __name__=='__main__':
    main()

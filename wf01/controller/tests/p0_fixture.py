"""Run only against an extracted disposable runtime, never the installed board."""
import fcntl, json, os, shutil, sqlite3, subprocess, sys
from pathlib import Path
root=Path(sys.argv[1]).resolve()
assert root.is_relative_to(Path(__file__).resolve().parents[1]/'.build') and not any((root/'kanban').rglob('kanban.db*'))
sys.path[:0]=[str(root/'stock'),str(Path(__file__).resolve().parents[1])]
os.environ.update(PATH=str(root/'bin')+':/usr/bin:/bin',HOME=str(root),HERMES_HOME=str(root))
from hermes_cli import kanban_db as kb
from wf01 import adapters
assert sys.version_info[:3]==(3,14,9) and sys.prefix==sys.exec_prefix==str(root)
assert all(Path(p).is_relative_to(root) for p in sys.path[2:])
import jiter, _ruamel_yaml
print(sys.version.split()[0],sys.implementation.cache_tag,sqlite3.sqlite_version,'isolated prefix and extension imports')
task='t_b9bf3cbb'
board=root/'kanban/boards/example'
dest=board/'attachments'/task
dest.mkdir(parents=True)
state=root/'state'
state.mkdir()
(board/'board.json').write_text('{"slug":"example"}')
lock=board/'kanban.db.init.lock'
lock.touch()
db=board/'kanban.db'
c=sqlite3.connect(db,isolation_level=None)
c.execute('pragma journal_mode=wal')
c.executescript(kb.SCHEMA_SQL)
c.execute('insert into tasks(id,title,status,created_at,body) values(?,?,?,?,?)',(task,'offline','todo',1,'tag'))
c.execute('pragma wal_checkpoint(truncate)')
c.execute("update tasks set title='committed'")
c.execute('begin immediate')
c.execute("update tasks set title='hidden'")
def call(*args):
    return subprocess.run(['hermes','kanban','--board','example',*args],capture_output=True,env=adapters.minimal_env())
show=('show',task,'--json')
def read(title):
    result=call(*show)
    assert result.returncode==0,result.stderr
    assert adapters.kanban_task(task)['title']==title
    assert adapters.kanban_search('tag')==[task]
# DEV DAC negative. The root fixture checks kernel mount flags separately.
files=[db,Path(str(db)+'-wal'),Path(str(db)+'-shm'),lock]
for p in files: p.chmod(0o444)
board.chmod(0o555)
try:
    read('committed')
finally:
    board.chmod(0o700)
    for p in files: p.chmod(0o600)
c.rollback()
assert c.execute('select status from tasks').fetchone()==('todo',)
print('stock show/list committed WAL with concurrent writer, no promotion')
for args in (['create'],['show','other','--json'],['list','--json'],['attach',task,'/etc/passwd','--content-type','application/json','--author','wf01']):
    assert call(*args).returncode==64
with lock.open() as fd:
    fcntl.flock(fd,fcntl.LOCK_EX)
    assert call(*show).returncode==64
c.close()
assert not Path(str(db)+'-wal').exists()
read('committed')
print('missing sidecars reopened, scope and lock negatives')
body=json.dumps(dict(protocol='sz-status-v1',task_id=task,type='status_update',message_id='UPDATE-'+'A'*24))
c=sqlite3.connect(db,isolation_level=None)
c.execute('begin')
assert c.execute('select count(*) from task_attachments').fetchone()==(0,)
for invalid in ('{}',body.replace(task,'other'),body.replace('UPDATE-','other')):
    try:
        adapters.kanban_attach(task,invalid,state_dir=state)
    except adapters.Blocked:
        pass
    else:
        raise AssertionError('invalid status')
adapters.kanban_attach(task,body,state_dir=state)
assert c.execute('select count(*) from task_attachments').fetchone()==(0,)
c.rollback()
assert c.execute('select stored_path from task_attachments').fetchone()==('/home/operator/.hermes/kanban/boards/example/attachments/'+task+'/status.json',)
assert (dest/'status.json').read_text()==body
assert c.execute("select kind from task_events").fetchall()==[('attached',)]
c.close()
print('stock attach, cross-reader snapshot, owner path and event')
for cmd in (['gh','--version'],['jq','--version'],['sz-handoff','invalid']):
    r=subprocess.run(cmd,capture_output=True,env=adapters.minimal_env())
    assert r.returncode==(64 if cmd[0]=='sz-handoff' else 0)
    print(cmd[0],r.returncode,r.stdout.splitlines()[:1])

"""Disposable writer. Started with dropped privileges and fixed paths by window."""
import os, sqlite3, sys
from pathlib import Path
base=Path(sys.argv[1])
assert base.parent.name.startswith('.wf01-p0-') and base.name=='fixture'
sys.path.insert(0,str(base.parent/'runtime/stock'))
from hermes_cli import kanban_db as kb
task='t_b9bf3cbb'
db=base/'kanban.db'
if sys.argv[2]=='init':
    (base/'board.json').write_text('{"slug":"example"}')
    (base/'kanban.db.init.lock').touch()
    (base/'.fixture').write_text('offline')
    (base/'attachments'/task).mkdir(parents=True,mode=0o700)
    c=sqlite3.connect(db,isolation_level=None)
    c.execute('pragma journal_mode=wal')
    c.executescript(kb.SCHEMA_SQL)
    c.execute('insert into tasks(id,title,status,created_at,body) values(?,?,?,?,?)',(task,'offline','todo',1,'tag'))
    c.close()
elif sys.argv[2]=='writer':
    c=sqlite3.connect(db.as_uri()+'?mode=rw',uri=True,isolation_level=None)
    # Force a real committed WAL frame even on the second generation.
    c.execute("update tasks set title='offline'")
    assert c.execute('pragma wal_checkpoint(truncate)').fetchone()==(0,0,0)
    c.execute("update tasks set title='committed'")
    c.execute('begin immediate')
    c.execute("update tasks set title='hidden'")
    assert (base/'kanban.db-wal').stat().st_size>32
    print('ready',flush=True)
    sys.stdin.readline()
    c.rollback()
    c.close()
else:
    c=sqlite3.connect(db.as_uri()+'?mode=ro',uri=True)
    assert c.execute('select count(*) from task_attachments').fetchone()==(1,)
    assert (base/'attachments'/task/'status.json').read_bytes()
    c.close()

"""One fixed board. Use existing connections, never Hermes auto-init or repair."""
import argparse, contextlib, fcntl, io, json, os, re, sqlite3, stat, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BOARD = ROOT/'kanban/boards/example'
HOST = Path('/home/operator/.hermes/kanban/boards/example')
TASK = 't_b9bf3cbb'
DB = BOARD/'kanban.db'


def require(ok):
    if not ok:
        raise ValueError('scope')


def regular(p):
    s = p.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1)


def status(p):
    require(p == Path.cwd()/'status.json' and p.parent.parent == (Path('/var/lib/sz-wf01/state') if ROOT == Path('/opt/sz-wf01/transport') else ROOT/'state'))
    regular(p)
    require(p.stat().st_uid == os.getuid() and p.stat().st_size <= 6000)
    d = json.loads(p.read_bytes())
    require(d['protocol']=='sz-status-v1' and d['type']=='status_update' and d['task_id']==TASK
            and re.fullmatch('UPDATE-[0-9A-F]{24}',d['message_id']))


def main(args):
    require(args[:3] == ['kanban','--board','example'])
    tail = args[3:]
    write = len(tail)==7 and tail[:2]==['attach',TASK] and tail[3:]==[
        '--content-type','application/json','--author','wf01']
    require(write or tail in (['show',TASK,'--json'],['list','--archived','--json']))
    if write:
        status(Path(tail[2]))
    require(BOARD.resolve(strict=True)==BOARD)
    if ROOT == Path('/opt/sz-wf01/transport'):
        import pwd
        require(os.geteuid()==pwd.getpwnam('sz-wf01-ctl').pw_uid)
        st=BOARD.stat()
        pin=ROOT/'board.identity'
        regular(pin)
        require(pin.stat().st_uid==0 and not pin.stat().st_mode & 0o222)
        require(pin.read_text()==f'{st.st_dev}:{st.st_ino}')
        require(any(line.split()[4]==str(BOARD) for line in Path('/proc/self/mountinfo').read_text().splitlines()))
    lock = BOARD/'kanban.db.init.lock'
    for p in (DB,lock,BOARD/'board.json'):
        regular(p)
    require(DB.stat().st_size>0)
    for suffix in ('-wal','-shm'):
        p = BOARD/(DB.name+suffix)
        if os.path.lexists(p):
            regular(p)
    os.environ.update(HERMES_KANBAN_HOME=str(ROOT), HERMES_HOME='/nonexistent')
    sys.path.insert(0,str(ROOT/'stock'))
    from hermes_cli.sqlite_safe_read import connect_tracked
    from hermes_cli import kanban as cli, kanban_db as kb, kanban_db_connect as kbc
    parser = argparse.ArgumentParser()
    cli.build_parser(parser.add_subparsers())
    opts = parser.parse_args(args)
    with lock.open('rb') as guard, kb.scoped_current_board('example'):
        fcntl.flock(guard,fcntl.LOCK_SH|fcntl.LOCK_NB)
        require(kb.board_exists('example'))
        uri = DB.as_uri()+('?mode=rw' if write else '?mode=ro')
        with contextlib.closing(connect_tracked(uri,tracking_path=DB,uri=True,isolation_level=None)) as c:
            c.row_factory = sqlite3.Row
            c.execute('PRAGMA trusted_schema=OFF')
            if not write:
                c.execute('PRAGMA query_only=ON')
                c.execute('BEGIN')
            require(c.execute('PRAGMA journal_mode').fetchone()[0]=='wal')
            require(kb.get_task(c,TASK) is not None)
            # Inject only the transaction. Stock connect() may repair or migrate.
            kbc.connect_closing = lambda: contextlib.nullcontext(c)
            if write:
                dest = kb.task_attachments_dir(TASK)
                require(dest.resolve(strict=True)==dest==BOARD/'attachments'/TASK)
                require(not c.execute("SELECT 1 FROM sqlite_schema WHERE type='trigger' AND tbl_name IN ('task_events','task_attachments')").fetchone())
                def allow(op, table, column, db, trigger):
                    if trigger or op not in (sqlite3.SQLITE_READ,sqlite3.SQLITE_SELECT,
                            sqlite3.SQLITE_TRANSACTION,sqlite3.SQLITE_INSERT,sqlite3.SQLITE_PRAGMA):
                        return sqlite3.SQLITE_DENY
                    if op==sqlite3.SQLITE_INSERT and table not in ('task_attachments','task_events'):
                        return sqlite3.SQLITE_DENY
                    return sqlite3.SQLITE_OK
                c.set_authorizer(allow)
                add = kb.add_attachment
                def mapped(conn,task_id,*,stored_path,**kw):
                    blob = Path(stored_path)
                    require(task_id==TASK and blob.parent==dest)
                    regular(blob)
                    return add(conn,TASK,stored_path=str(HOST/blob.relative_to(BOARD)),**kw)
                kb.add_attachment = mapped
                # Stock uses Path.write_bytes. Make creation exclusive even
                # if a dangling symlink or another writer wins the name race.
                class ExclusivePath(type(dest)):
                    def write_bytes(self,data):
                        with self.open('xb') as f:
                            return f.write(data)
                kb.task_attachments_dir = lambda task_id,board=None: ExclusivePath(dest)
                return cli._cmd_attach(opts)
            if opts.kanban_action=='show':
                return cli._cmd_show(opts)
            # _cmd_list promotes tasks. Use its stock query and serializer only.
            rows = kb.list_tasks(c,include_archived=True)
            cli._json_out(opts,[cli._task_to_dict(t) for t in rows if t.id==TASK])
            return 0


if __name__=='__main__':
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            sys.exit(main(sys.argv[1:]))
    except Exception as e:
        print('blocked',type(e).__name__,getattr(e,'sqlite_errorname',''),file=sys.stderr)
        sys.exit(64)

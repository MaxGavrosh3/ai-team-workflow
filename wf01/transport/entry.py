"""One fixed board. Use existing connections, never Hermes auto-init or repair."""
import argparse, contextlib, fcntl, io, json, os, re, sqlite3, stat, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BOARD = ROOT/'kanban/boards/example'
HOST = Path('/var/lib/sz-wf01/kanban/boards/example')
TASK = 't_b9bf3cbb'  # legacy card, still allowed exactly as before
DB = BOARD/'kanban.db'
ID = re.compile(r't_[0-9a-f]{8}')
TAG = re.compile(r'sz-wf01:[A-Za-z0-9_-]{1,64}')


def require(ok):
    if not ok:
        raise ValueError('scope')


def regular(p):
    s = p.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1)


def registered(title, body, key=None):
    """A WF01 card: title and body are both one valid unique tag, or the controller's tag survives as the
    idempotency key after a triage rewrote title and body (t_f38b8291)."""
    if isinstance(key, str) and TAG.fullmatch(key) is not None:
        return True
    return isinstance(body, str) and TAG.fullmatch(body) is not None and title == body


def parse(tail):
    """Exact argv shapes only. Returns (action, task_id_or_tag)."""
    if tail == ['list', '--archived', '--json']:
        return 'list', None
    if len(tail) == 3 and tail[0] == 'show' and tail[2] == '--json' and ID.fullmatch(tail[1]):
        return 'show', tail[1]
    if (len(tail) == 10 and tail[0] == 'create' and TAG.fullmatch(tail[1])
            and tail[2:] == ['--body', tail[1], '--idempotency-key', tail[1], '--triage',
                             '--workspace', 'scratch', '--json']):
        return 'create', tail[1]
    if (len(tail) == 7 and tail[0] == 'attach' and ID.fullmatch(tail[1])
            and tail[3:] == ['--content-type', 'application/json', '--author', 'wf01']):
        return 'attach', tail[1]
    raise ValueError('scope')


def status(p, task):
    require(p.parent == Path.cwd() and p.parent.parent == (Path('/var/lib/sz-wf01/state') if ROOT == Path('/opt/sz-wf01/transport') else ROOT/'state'))
    regular(p)
    require(p.stat().st_uid == os.getuid() and p.stat().st_size <= 6000)
    d = json.loads(p.read_bytes())
    require(d['protocol']=='sz-status-v1' and d['type']=='status_update' and d['task_id']==task
            and re.fullmatch('UPDATE-[0-9A-F]{24}',d['message_id']))
    require(p.name in ('status.json', d['message_id'] + '.json'))
    return d['message_id']


def main(args):
    require(args[:3] == ['kanban','--board','example'])
    tail = args[3:]
    action, target = parse(tail)
    write = action in ('attach', 'create')
    mid = None
    if action == 'attach':
        mid = status(Path(tail[2]), target)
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
            def wf01_card(task_id):
                t = kb.get_task(c, task_id)
                require(t is not None and (t.id == TASK or registered(t.title, t.body, t.idempotency_key)))
                return t
            if action == 'create':
                # Only a tag that nothing else carries, or one live card already
                # holding it as its idempotency key (stock then returns it, no write).
                rows = c.execute('SELECT status, idempotency_key FROM tasks WHERE body=? OR title=? OR idempotency_key=?',
                                 (target, target, target)).fetchall()
                require(not rows or (len(rows) == 1 and rows[0]['idempotency_key'] == target
                                     and rows[0]['status'] != 'archived'))
            elif action == 'show' or action == 'attach':
                wf01_card(target)
            # Inject only the transaction. Stock connect() may repair or migrate.
            kbc.connect_closing = lambda: contextlib.nullcontext(c)
            if write:
                require(not c.execute("SELECT 1 FROM sqlite_schema WHERE type='trigger' AND tbl_name IN ('tasks','task_events','task_attachments')").fetchone())
                inserts = ('tasks','task_events') if action == 'create' else ('task_attachments','task_events')
                def allow(op, table, column, db, trigger):
                    if trigger or op not in (sqlite3.SQLITE_READ,sqlite3.SQLITE_SELECT,
                            sqlite3.SQLITE_TRANSACTION,sqlite3.SQLITE_INSERT,sqlite3.SQLITE_PRAGMA):
                        return sqlite3.SQLITE_DENY
                    if op==sqlite3.SQLITE_INSERT and table not in inserts:
                        return sqlite3.SQLITE_DENY
                    return sqlite3.SQLITE_OK
                if action == 'create':
                    c.set_authorizer(allow)
                    return cli._cmd_create(opts)
                # Same message ID already stored: the earlier attempt succeeded and its reply was lost.
                # Confirmed only if the stored blob is a regular file under this card's directory and
                # its bytes equal the status being delivered; a missing or different blob is a conflict.
                rows = c.execute("SELECT stored_path FROM task_attachments WHERE task_id=? AND uploaded_by='wf01' AND (filename=? OR filename LIKE ?)",
                                 (target, mid + '.json', mid + ' (%).json')).fetchall()
                if rows:
                    want = Path(tail[2]).read_bytes()
                    for row in rows:
                        stored = Path(row['stored_path'])
                        require(stored.parent == HOST/'attachments'/target)
                        blob = BOARD/'attachments'/target/stored.name
                        regular(blob)
                        require(blob.read_bytes() == want)
                    return 0
                dest = kb.task_attachments_dir(target)
                root = BOARD/'attachments'
                require(dest == root/target and stat.S_ISDIR(root.lstat().st_mode))
                created = False
                try:
                    os.mkdir(dest, 0o750)   # no parents, no symlink following; only for a verified WF01 card
                    created = True
                except FileExistsError:
                    pass
                require(stat.S_ISDIR(dest.lstat().st_mode))
                require(dest.resolve(strict=True)==dest==BOARD/'attachments'/target)
                c.set_authorizer(allow)
                add = kb.add_attachment
                def mapped(conn,task_id,*,stored_path,**kw):
                    blob = Path(stored_path)
                    require(task_id==target and blob.parent==dest)
                    regular(blob)
                    return add(conn,target,stored_path=str(HOST/blob.relative_to(BOARD)),**kw)
                kb.add_attachment = mapped
                # Stock uses Path.write_bytes. Make creation exclusive even
                # if a dangling symlink or another writer wins the name race.
                class ExclusivePath(type(dest)):
                    def write_bytes(self,data):
                        with self.open('xb') as f:
                            return f.write(data)
                kb.task_attachments_dir = lambda task_id,board=None: ExclusivePath(dest)
                try:
                    code = cli._cmd_attach(opts)
                except BaseException:
                    code = None
                    raise
                finally:
                    if created and code != 0:
                        with contextlib.suppress(OSError):
                            dest.rmdir()   # only if still empty
                return code
            if opts.kanban_action=='show':
                return cli._cmd_show(opts)
            # _cmd_list promotes tasks. Use its stock query and serializer only.
            rows = kb.list_tasks(c,include_archived=True)
            cli._json_out(opts,[cli._task_to_dict(t) for t in rows if t.id==TASK or registered(t.title, t.body, t.idempotency_key)])
            return 0


if __name__=='__main__':
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            sys.exit(main(sys.argv[1:]))
    except Exception as e:
        print('blocked',type(e).__name__,getattr(e,'sqlite_errorname',''),file=sys.stderr)
        sys.exit(64)

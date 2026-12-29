"""Probe the stock Kanban handler on a disposable board with OS Python, without its user launcher."""
import argparse
import contextlib
import io
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path


def main():
    source = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory() as temp:
        fixture = Path(temp)
        os.chdir(temp)
        os.environ.clear()
        os.environ.update(HOME=temp, HERMES_HOME=temp, HERMES_KANBAN_HOME=temp,
                          HERMES_DELEGATED_CHILD_CONTEXT=temp, PATH="/usr/bin:/bin", LANG="C.UTF-8")

        def guard(event, args):
            if event.startswith(("socket.", "subprocess.", "os.exec", "os.spawn", "os.system")):
                raise PermissionError("fixture isolation")
            if event == "open" and not isinstance(args[0], int):
                p = Path(os.fsdecode(args[0])).resolve()
                if p.is_relative_to(fixture):
                    return
                if args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
                    raise PermissionError("fixture write")
                if p.is_relative_to(source) and p.suffix in (".py", ".pyc"):
                    return
                if p.is_relative_to(sys.base_prefix) or p.is_relative_to(sys.prefix):
                    return
                raise PermissionError("fixture read")
            if event == "sqlite3.connect" and not str(args[0]).startswith((temp + "/", fixture.as_uri() + "/")):
                raise PermissionError("fixture database")

        sys.addaudithook(guard)
        sys.path.insert(0, str(source))
        from hermes_cli import kanban, kanban_db as kb

        board = fixture / "kanban/boards/example"
        board.mkdir(parents=True)
        (board / "board.json").write_text('{"slug":"example"}')
        db = board / "kanban.db"
        with contextlib.closing(sqlite3.connect(str(db))) as conn:
            conn.executescript(kb.SCHEMA_SQL)
            conn.execute("INSERT INTO tasks(id,title,status,created_at) VALUES(?,?,?,?)",
                         ("t_b9bf3cbb", "offline fixture", "triage", 1))
            conn.commit()
        before = db.read_bytes()
        args = argparse.Namespace(board="example", kanban_action="show", task_id="t_b9bf3cbb", json=True)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            assert kanban.kanban_command(args) == 0
        task = json.loads(out.getvalue())["task"]
        assert (task["id"], task["title"]) == ("t_b9bf3cbb", "offline fixture")
        assert db.read_bytes() == before and not (fixture / "kanban.db").exists()
        print("stock handler: fixture card found, database bytes identical")


if __name__ == "__main__":
    main()

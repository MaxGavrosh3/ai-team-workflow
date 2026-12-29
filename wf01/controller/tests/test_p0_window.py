"""Offline P0 regressions. Real transport, accounts and systemd are never invoked."""
import ast
import copy
import importlib.util
import json
import re
import os
from io import StringIO
from contextlib import redirect_stdout
from pathlib import Path
import subprocess
import tempfile
import unittest

P0 = Path(__file__).resolve().parents[1] / "deploy/p0"


def load(name):
    spec = importlib.util.spec_from_file_location(name, P0 / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


check = load("transport_check")
observer = load("rpc_observe")


class WindowTests(unittest.TestCase):
    def setUp(self):
        # Every third comment has no usable user object: the sender is then null, the page is still accepted.
        self.rest = [dict(id=i, node_id=f"IC_{i}", html_url=check.ISSUE + f"#issuecomment-{i}", body=f"line\n{i}",
                          **({"user": {"id": 1000 + i, "node_id": f"U_{i}", "type": "User"}} if i % 3 else {}))
                     for i in range(1, 202)]
        self.comments = [dict(id=r["node_id"], rest_id=r["id"], url=r["html_url"], body=r["body"],
                              author_id=r["user"]["id"] if "user" in r else None,
                              author_type="User" if "user" in r else None, app_id=None) for r in self.rest]
        self.pages = []
        for pos in range(0, 201, 100):
            nodes = [{k: row[k] for k in ("id", "url", "body")} for row in self.comments[pos:pos + 100]]
            connection = dict(nodes=nodes, totalCount=201, pageInfo=dict(hasNextPage=pos < 200, endCursor=str(pos)))
            self.pages.append({"data": {"repository": {"issue": dict(url=check.ISSUE, comments=connection)}}})

    def test_histories_and_cursor(self):
        history = check.compare(self.comments, self.pages)
        self.assertEqual(check.match_cursor(self.comments, history, "IC_3", "IC_201")["pages"], 3)
        for key in ("id", "url", "body", "rest_id"):
            altered = copy.deepcopy(self.comments)
            altered[20][key] = altered[19][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                check.compare(altered, self.pages)
        for pages, epoch, last in ((self.pages[1:], "IC_3", "IC_201"), (self.pages[:1], "IC_3", "IC_201"),
                                   (self.pages, "IC_0", "IC_201"), (self.pages, "IC_3", "IC_200")):
            with self.assertRaises(ValueError):
                check.match_cursor(self.comments, check.compare(self.comments, pages), epoch, last)
        self.pages[1]["data"]["repository"]["issue"]["comments"]["pageInfo"]["endCursor"] = "0"
        with self.assertRaises(ValueError):
            check.compare(self.comments, self.pages)

    def test_handoff_entrypoint_with_fixture_gh(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            # Replace only the fixed service HOME. Neither executable nor token can resolve to the host transport.
            source = (P0 / "sz-handoff").read_text()
            self.assertEqual(source.count("/var/lib/sz-wf01/transport-home"), 1)
            wrapper = root / "sz-handoff"
            wrapper.write_text(source.replace("/var/lib/sz-wf01/transport-home", folder))
            wrapper.chmod(0o700)
            token = root / ".config/sz-handoff/token"
            token.parent.mkdir(parents=True)
            token.write_text("fixture-only")
            gh = root / "gh"
            gh.write_text("""#!/bin/bash
set -eu
[[ "$GH_TOKEN" == fixture-only ]]
case "$*" in
'api --hostname github.com --paginate repos/example-org/example-repo/issues/413/comments?per_page=100')
    cat "$HOME/pages"
    test ! -f "$HOME/failed-page" ;;
'api --hostname github.com -X POST repos/example-org/example-repo/issues/413/comments --input -')
    cat > "$HOME/body" ;;
*) exit 42 ;;
esac
""")
            gh.chmod(0o700)
            def run(*args):
                return subprocess.run([wrapper, *args], env=dict(PATH="/usr/bin:/bin", HOME=folder),
                                      capture_output=True, text=True)
            pages = root / "pages"
            pages.write_text("\n".join(json.dumps(self.rest[i:i+100]) for i in (0, 100, 200)))
            result = run("comments")
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)["comments"], self.comments)
            self.assertFalse(result.stderr)
            (root / "failed-page").touch()
            partial = run("comments")
            self.assertNotEqual(partial.returncode, 0)
            self.assertEqual(partial.stdout, "")
            (root / "failed-page").unlink()
            for data in ([self.rest[0], self.rest[0]], [dict(self.rest[0], html_url="https://invalid")]):
                pages.write_text(json.dumps(data))
                self.assertNotEqual(run("comments").returncode, 0)
            self.assertEqual(run("reply", "quoted\n--repo=other").returncode, 0)
            self.assertEqual(json.loads((root / "body").read_bytes()), {"body": "quoted\n--repo=other"})
            self.assertNotEqual(run("comments", "--repo=other").returncode, 0)

    def test_diagnostics_disclose_only_classes(self):
        for data, cls in [(b"", "empty"), (b"secret-marker Permission denied", "permission-denied"),
                          (b"private Read-only file system", "filesystem-read-only"),
                          (b"private/path can't open", "unclassified")]:
            self.assertEqual(observer.stderr_class(data), cls)
        msg=b"Failed to read config file /var/lib/sz-wf01/home-client/.codex/config.toml: Permission denied (os error 13)"
        self.assertTrue(observer.exact_config_error(b"Error: "+msg))
        for bad in [msg.replace(b"config.toml",b"sessions"),msg+b"x",b"prefix"+msg,msg.replace(b"13",b"30")]:
            self.assertFalse(observer.exact_config_error(bad))

    def test_stderr_pipe_discards_bytes(self):
        with tempfile.TemporaryFile() as child, tempfile.TemporaryFile() as end:
            child.write(b"arbitrary fixture message: permission denied (os error 13)\n" + b"x" * 100000)
            child.seek(0)
            with redirect_stdout(StringIO()) as result:
                self.assertEqual(observer.drain(child, end.fileno()), "other")
            self.assertEqual(result.getvalue().splitlines(), ["native_stderr=permission-denied", "native_errno=EACCES"])

    def test_pins_and_grammar(self):
        import runpy
        root=runpy.run_path(str(P0/'window'))
        for p in (P0/'window',*P0.glob('*.py')):
            ast.parse(p.read_text())
        for name in ['hermes','sz-handoff']:
            subprocess.run(['bash','-n',P0/name],check=True)
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            f=base/'file'
            f.write_bytes(b'')
            with self.assertRaises(ValueError):
                observer.inspect_config(f,['ro','nodev'],False)
            with self.assertRaises(ValueError):
                observer.inspect_config(f,['ro'],False)
            link=base/'link'
            link.symlink_to(f)
            with self.assertRaises(RuntimeError):
                root['read'](link)
            with self.assertRaises(RuntimeError):
                root['stage'](P0.parents[1],base/'dest','0'*64)
            os.setxattr(base,root['DEFAULT'],root['acl_raw'](0o700,{os.getuid():7}))
            fd=os.open(base,os.O_RDONLY)
            try:
                root['restore_acl'](fd,root['DEFAULT'],0o700)
                self.assertNotIn(root['DEFAULT'],os.listxattr(base))
            finally:
                os.close(fd)

    def test_transaction_rollback(self):
        from unittest.mock import patch
        import runpy
        run=runpy.run_path(str(P0/'window'))['transaction']
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            stage=base/'release'
            units=base/'units'
            runtime=base/'runtime'
            for p in (stage/'systemd',stage/'config',stage/'deploy/p0',units,runtime,base/'releases',base/'backup',base/'etc'):
                p.mkdir(parents=True)
            (stage/'deploy/p0/sz-wf01-empty.conf').write_bytes(b'tmp')
            old=base/'old'
            current=base/'current'
            current.symlink_to(old)
            g=run.__globals__
            pairs=[(units/k,stage/'systemd'/k) for k in (g['CLIENT'],g['CTL'])]
            pairs.append((base/'etc/profiles.json',stage/'config/profiles.json'))
            for p,q in pairs:
                p.write_bytes(b'old')
                q.write_bytes(b'new')
            def fail(phase):
                self.assertEqual(phase,'after')
                self.assertEqual(current.readlink(),base/'releases/fixture')
                raise RuntimeError('probe rejected')
            with patch.dict(g,OPT=base,UNITS=units,ETC=base/'etc',OLD=old,CURRENT=current,
                            EMPTY=base/'empty',TMP=base/'tmpfiles',TRANSPORT=base/'transport',
                            backup=base/'backup',idle=lambda:None,system=lambda *_:None,
                            fixture=lambda *_:None,trusted=lambda p:p,diagnostic=fail):
                with self.assertRaisesRegex(RuntimeError,'probe rejected'):
                    run(stage,runtime,'fixture')
            self.assertEqual(current.readlink(),old)
            self.assertTrue(all(p.read_bytes()==b'old' for p,q in pairs))
            self.assertTrue(stage.exists() and runtime.exists())
            self.assertFalse(any((base/p).exists() for p in ('empty','tmpfiles','transport')))


if __name__ == "__main__":
    unittest.main()

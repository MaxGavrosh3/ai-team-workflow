"""Disposable-board tests for transport entry.py. Never touches /opt, /home/.../kanban or the network.
Run: /opt/sz-wf01/transport/bin/python3.14 -IB -m unittest -v   (from transport-fix/tests, entry path via SZ_ENTRY)"""
import hashlib, json, os, shutil, sqlite3, subprocess, sys, tempfile, unittest
from pathlib import Path

PY = os.environ.get("SZ_PY", "/opt/sz-wf01/transport/bin/python3.14")
INSTALLED_STOCK = Path(os.environ.get("SZ_STOCK", "/opt/sz-wf01/transport/stock"))
OVERLAY = Path(os.environ.get("SZ_OVERLAY", str(Path(__file__).resolve().parents[1] / "stock-add")))
_MERGED = []


def merged_stock():
    """Installed stock + the package's added stock modules (the install step performs the same overlay)."""
    if not _MERGED:
        d = Path(tempfile.mkdtemp(prefix="sz-stock-")) / "stock"
        shutil.copytree(INSTALLED_STOCK, d, symlinks=True)
        for f in OVERLAY.rglob("*.py") if OVERLAY.exists() else []:
            t = d / f.relative_to(OVERLAY); t.parent.mkdir(parents=True, exist_ok=True)
            if t.exists(): os.chmod(t, 0o644)
            shutil.copyfile(f, t)
        _MERGED.append(d)
    return _MERGED[0]


STOCK = merged_stock()
ENTRY = Path(os.environ.get("SZ_ENTRY", str(Path(__file__).resolve().parents[1] / "entry.py")))
WORK = Path(os.environ.get("SZ_WORK", str(Path(__file__).resolve().parents[2] / "work")))
TAG = "sz-wf01:saved-search-cron-silent-except"
LEGACY = "t_b9bf3cbb"
MID = "UPDATE-" + "A" * 24


class Fixture:
    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sz-entry-"))
        self.root = self.tmp / "root"
        (self.root / "bin").mkdir(parents=True)
        shutil.copyfile(ENTRY, self.root / "bin/entry.py")
        (self.root / "stock").symlink_to(STOCK)
        self.board = self.root / "kanban/boards/example"
        (self.board / "attachments" / LEGACY).mkdir(parents=True)
        (self.board / "board.json").write_text('{"slug":"example"}')
        (self.board / "kanban.db.init.lock").write_bytes(b"")
        (self.root / "state").mkdir()
        self.db = self.board / "kanban.db"
        schema = (Path(__file__).resolve().parent / "live-schema.sql").read_text()  # schema of the live board, no data
        boot = ("import sqlite3;c=sqlite3.connect(%r);c.execute('PRAGMA journal_mode=WAL');c.executescript(%r);"
                "c.execute(\"INSERT INTO tasks(id,title,status,created_at) VALUES('%s','legacy','triage',1)\");c.commit()"
                % (str(self.db), schema, LEGACY))
        subprocess.run([PY, "-IBS", "-c", boot], check=True, env={"HERMES_HOME": str(self.tmp)})

    def sql(self, q, *a):
        c = sqlite3.connect(self.db)
        try:
            c.row_factory = sqlite3.Row
            rows = c.execute(q, a).fetchall(); c.commit()
            return rows
        finally:
            c.close()

    def insert(self, tid, title, body, key=None, status="triage"):
        self.sql("INSERT INTO tasks(id,title,body,status,idempotency_key,created_at) VALUES(?,?,?,?,?,1)",
                 tid, title, body, status, key)

    def snapshot(self):
        return (self.sql("SELECT id,title,body,status,idempotency_key FROM tasks ORDER BY id"),
                self.sql("SELECT count(*) n FROM task_events")[0]["n"],
                self.sql("SELECT count(*) n FROM task_attachments")[0]["n"])

    def run(self, *tail, board="example", cwd=None):
        argv = ["kanban", "--board", board, *tail]
        return subprocess.run([PY, "-IBS", str(self.root / "bin/entry.py"), *argv], cwd=cwd or "/", text=True,
                              capture_output=True, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, timeout=60)

    def create(self, tag=TAG, board="example"):
        return self.run("create", tag, "--body", tag, "--idempotency-key", tag, "--triage",
                        "--workspace", "scratch", "--json", board=board)

    def status_file(self, task, mid=MID, extra=0):
        d = self.root / "state" / ("w" + hashlib.sha256(os.urandom(8)).hexdigest()[:8])
        d.mkdir()
        body = json.dumps({"protocol": "sz-status-v1", "type": "status_update", "task_id": task, "message_id": mid,
                           "pad": "x" * extra})
        (d / "status.json").write_text(body)
        return d

    def attach(self, task, d, **kw):
        return self.run("attach", task, str(d / "status.json"), "--content-type", "application/json",
                        "--author", "wf01", cwd=d, **kw)

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.close)

    def blocked(self, r):
        self.assertEqual(r.returncode, 64, (r.stdout, r.stderr))
        self.assertTrue(r.stderr.startswith("blocked"), r.stderr)

    def unchanged(self, fn):
        before = self.f.snapshot()
        fn()
        self.assertEqual(before, self.f.snapshot())

    def make_card(self, tag=TAG):
        r = self.f.create(tag)
        self.assertEqual(r.returncode, 0, r.stderr)
        card = json.loads(r.stdout)
        (self.f.board / "attachments" / card["id"]).mkdir()
        return card


class Create(Base):
    def test_create_contract_and_idempotency(self):
        r = self.f.create()
        self.assertEqual(r.returncode, 0, (r.stdout, r.stderr))
        card = json.loads(r.stdout)
        self.assertEqual((card["body"], card["title"], card["status"]), (TAG, TAG, "triage"))
        self.assertRegex(card["id"], r"^t_[0-9a-f]{8}$")
        row = self.f.sql("SELECT * FROM tasks WHERE id=?", card["id"])[0]
        self.assertEqual((row["idempotency_key"], row["workspace_kind"], row["assignee"]), (TAG, "scratch", None))
        n_before = self.f.snapshot()
        r2 = self.f.create()
        self.assertEqual(r2.returncode, 0)
        self.assertEqual(json.loads(r2.stdout)["id"], card["id"])
        self.assertEqual(self.f.snapshot(), n_before)
        self.assertEqual(len(self.f.sql("SELECT 1 FROM tasks WHERE body=?", TAG)), 1)

    def test_legacy_card_untouched(self):
        before = self.f.sql("SELECT * FROM tasks WHERE id=?", LEGACY)[0]
        self.f.create()
        self.assertEqual(tuple(before), tuple(self.f.sql("SELECT * FROM tasks WHERE id=?", LEGACY)[0]))

    def test_bad_shapes_blocked_without_write(self):
        t = TAG
        base = ["create", t, "--body", t, "--idempotency-key", t, "--triage", "--workspace", "scratch", "--json"]
        cases = {
            "bad chars": ["create", "sz-wf01:a b", "--body", "sz-wf01:a b", "--idempotency-key", "sz-wf01:a b",
                          "--triage", "--workspace", "scratch", "--json"],
            "no prefix": ["create", "x", "--body", "x", "--idempotency-key", "x", "--triage", "--workspace", "scratch", "--json"],
            "too long": ["create"] + ["sz-wf01:" + "a" * 65, "--body", "sz-wf01:" + "a" * 65,
                         "--idempotency-key", "sz-wf01:" + "a" * 65, "--triage", "--workspace", "scratch", "--json"],
            "empty": ["create", "sz-wf01:", "--body", "sz-wf01:", "--idempotency-key", "sz-wf01:", "--triage", "--workspace", "scratch", "--json"],
            "newline": ["create", t + "\n", "--body", t + "\n", "--idempotency-key", t + "\n", "--triage", "--workspace", "scratch", "--json"],
            "body differs": base[:3] + [t + "x"] + base[4:],
            "key differs": base[:5] + [t + "x"] + base[6:],
            "no triage": base[:7] + base[8:],
            "workspace dir": base[:9] + ["dir", "--json"],
            "extra assignee": base + ["--assignee", "developer"],
            "extra parent": base + ["--parent", LEGACY],
            "no json": base[:-1],
            "reordered": ["create", t, "--idempotency-key", t, "--body", t, "--triage", "--workspace", "scratch", "--json"],
            "body-file": ["create", t, "--body-file", "/etc/passwd", "--idempotency-key", t, "--triage", "--workspace", "scratch", "--json"],
            "extra arg": base + ["x"],
        }
        for name, tail in cases.items():
            with self.subTest(name):
                self.unchanged(lambda: self.blocked(self.f.run(*tail)))

    def test_other_board_and_commands(self):
        self.unchanged(lambda: self.blocked(self.f.create(board="other")))
        for tail in (["comment", LEGACY, "x"], ["archive", LEGACY], ["complete", LEGACY], ["edit", LEGACY],
                     ["assign", LEGACY, "x"], ["claim", LEGACY], ["dispatch"], ["init"], ["gc"], ["swarm"], ["repair"]):
            with self.subTest(tail):
                self.unchanged(lambda: self.blocked(self.f.run(*tail)))
        r = subprocess.run([PY, "-IBS", str(self.f.root / "bin/entry.py"), "show", LEGACY, "--json"], capture_output=True, text=True)
        self.blocked(r)

    def test_archived_or_keyless_duplicate_refused(self):
        self.f.insert("t_aaaaaaaa", TAG, TAG, key=TAG, status="archived")
        self.unchanged(lambda: self.blocked(self.f.create()))
        f2 = Fixture(); self.addCleanup(f2.close)
        f2.insert("t_bbbbbbbb", TAG, TAG, key=None)
        before = f2.snapshot(); self.blocked(f2.create()); self.assertEqual(before, f2.snapshot())

    def test_two_existing_matches_refused(self):
        self.f.insert("t_aaaaaaaa", TAG, TAG, key=TAG)
        self.f.insert("t_bbbbbbbb", TAG, TAG, key=None)
        self.unchanged(lambda: self.blocked(self.f.create()))

    def test_only_tasks_and_events_written(self):
        tables = {"events": "SELECT count(*) n FROM task_events", "links": "SELECT count(*) n FROM task_links",
                  "comments": "SELECT count(*) n FROM task_comments", "runs": "SELECT count(*) n FROM task_runs"}
        before = {k: self.f.sql(q)[0]["n"] for k, q in tables.items()}
        self.assertEqual(self.f.create().returncode, 0)
        after = {k: self.f.sql(q)[0]["n"] for k, q in tables.items()}
        self.assertEqual(after["events"], before["events"] + 1)
        for k in ("links", "comments", "runs"):
            self.assertEqual(after[k], before[k])

    def test_trigger_on_tasks_fails_closed(self):
        self.f.sql("CREATE TRIGGER tg AFTER INSERT ON tasks BEGIN SELECT 1; END")
        self.unchanged(lambda: self.blocked(self.f.create()))


class ReadAndAttach(Base):
    def test_list_returns_only_wf01_cards(self):
        self.f.insert("t_cccccccc", "foreign", "foreign body")
        self.f.insert("t_dddddddd", "sz-wf01:x", "different body")
        card = self.make_card()
        r = self.f.run("list", "--archived", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        ids = {c["id"] for c in json.loads(r.stdout)}
        self.assertEqual(ids, {LEGACY, card["id"]})
        self.assertEqual([c["id"] for c in json.loads(r.stdout) if c["body"] == TAG], [card["id"]])

    def test_list_includes_archived_tag_card(self):
        self.f.insert("t_eeeeeeee", TAG, TAG, key=TAG, status="archived")
        ids = [c["id"] for c in json.loads(self.f.run("list", "--archived", "--json").stdout) if c["body"] == TAG]
        self.assertEqual(ids, ["t_eeeeeeee"])

    def test_list_does_not_write(self):
        self.unchanged(lambda: self.f.run("list", "--archived", "--json"))

    def test_show(self):
        card = self.make_card()
        r = self.f.run("show", card["id"], "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["task"]["id"], card["id"])
        self.assertEqual(self.f.run("show", LEGACY, "--json").returncode, 0)
        self.f.insert("t_cccccccc", "foreign", "foreign body")
        for tid in ("t_cccccccc", "t_ffffffff", "t_b9bf3cb", "T_B9BF3CBB", "t_b9bf3cbb0", "../x"):
            with self.subTest(tid):
                self.blocked(self.f.run("show", tid, "--json"))
        self.blocked(self.f.run("show", card["id"]))
        self.blocked(self.f.run("show", card["id"], "--json", "--x"))

    def test_attach_new_card_and_legacy(self):
        card = self.make_card()
        d = self.f.status_file(card["id"])
        r = self.f.attach(card["id"], d)
        self.assertEqual(r.returncode, 0, (r.stdout, r.stderr))
        rows = self.f.sql("SELECT * FROM task_attachments")
        self.assertEqual([(x["task_id"], x["uploaded_by"], x["content_type"]) for x in rows],
                         [(card["id"], "wf01", "application/json")])
        self.assertTrue(rows[0]["stored_path"].startswith("/var/lib/sz-wf01/kanban/boards/example/attachments/" + card["id"] + "/"))
        d2 = self.f.status_file(LEGACY, mid="UPDATE-" + "B" * 24)
        self.assertEqual(self.f.attach(LEGACY, d2).returncode, 0)

    def test_attach_denied_cases(self):
        card = self.make_card()
        self.f.insert("t_cccccccc", "foreign", "foreign body")
        (self.f.board / "attachments/t_cccccccc").mkdir()
        other = self.f.run  # noqa
        cases = {
            "foreign card": lambda: self.f.attach("t_cccccccc", self.f.status_file("t_cccccccc")),
            "task_id mismatch": lambda: self.f.attach(card["id"], self.f.status_file(LEGACY)),
            "task_id mismatch2": lambda: self.f.attach(LEGACY, self.f.status_file(card["id"])),
            "unknown card": lambda: self.f.attach("t_ffffffff", self.f.status_file("t_ffffffff")),
            "bad message id": lambda: self.f.attach(card["id"], self.f.status_file(card["id"], mid="UPDATE-abc")),
            "oversize": lambda: self.f.attach(card["id"], self.f.status_file(card["id"], extra=6000)),
            "other board": lambda: self.f.attach(card["id"], self.f.status_file(card["id"]), board="other"),
        }
        for name, fn in cases.items():
            with self.subTest(name):
                self.unchanged(lambda: self.blocked(fn()))

    def test_attach_requires_format(self):
        # SZ-F98-KANBAN-LAB-20261223-01: the attachments dir is created by entry.py itself (test_f98_kanban).
        r = self.f.create(); card = json.loads(r.stdout)
        d = self.f.status_file(card["id"])
        (d / "status.json").write_text(json.dumps({"protocol": "other"}))
        self.unchanged(lambda: self.blocked(self.f.attach(card["id"], d)))
        d = self.f.status_file(card["id"])
        link = d / "real.json"; (d / "status.json").rename(link); (d / "status.json").symlink_to(link)
        self.unchanged(lambda: self.blocked(self.f.attach(card["id"], d)))
        d = self.f.status_file(card["id"])
        self.unchanged(lambda: self.blocked(self.f.run("attach", card["id"], str(d / "status.json"), "--content-type",
                                                       "text/plain", "--author", "wf01", cwd=d)))
        self.unchanged(lambda: self.blocked(self.f.run("attach", card["id"], str(d / "status.json"), "--content-type",
                                                       "application/json", "--author", "someone", cwd=d)))

    def test_no_arbitrary_status_path(self):
        card = self.make_card()
        d = self.f.status_file(card["id"])
        self.unchanged(lambda: self.blocked(self.f.run("attach", card["id"], "/etc/hostname", "--content-type",
                                                       "application/json", "--author", "wf01", cwd=d)))


class AdapterContract(Base):
    """Real wf01.adapters / bridge calls against entry.py, 'hermes' replaced by the fixture entry."""
    def setUp(self):
        super().setUp()
        sys.path.insert(0, str(WORK)); sys.dont_write_bytecode = True
        from wf01 import adapters
        self.ad = adapters
        f = self.f

        def runner(argv, **kw):
            assert argv[0] == "hermes"
            return subprocess.run([PY, "-IBS", str(f.root / "bin/entry.py"), *argv[1:]], cwd=kw["cwd"], text=True,
                                  capture_output=True, env={"PATH": "/usr/bin:/bin"}, timeout=kw["timeout"])
        self.runner = runner

    def test_create_search_show_attach_roundtrip(self):
        ad = self.ad
        self.assertEqual(ad.kanban_search(TAG, runner=self.runner), [])
        tid = ad.kanban_create(TAG, "triage", runner=self.runner)
        self.assertEqual(ad.kanban_create(TAG, "triage", runner=self.runner), tid)
        self.assertEqual(ad.kanban_search(TAG, runner=self.runner), [tid])
        self.assertEqual(ad.kanban_task(tid, runner=self.runner)["id"], tid)
        (self.f.board / "attachments" / tid).mkdir()
        body = json.dumps({"protocol": "sz-status-v1", "type": "status_update", "task_id": tid, "message_id": MID})
        ad.kanban_attach(tid, body, state_dir=self.f.root / "state", runner=self.runner)
        self.assertEqual(len(self.f.sql("SELECT 1 FROM task_attachments WHERE task_id=?", tid)), 1)
        with self.assertRaises(ad.Blocked):
            ad.kanban_attach(LEGACY, body, state_dir=self.f.root / "state", runner=self.runner)

    def _intake(self, existing, attempted):
        """Drive bridge.poll_issue's create/reconcile branch with real adapters and the fixture board."""
        from wf01 import bridge
        calls = []
        real_create = lambda tag, stage: (calls.append(tag), self.ad.kanban_create(tag, stage, runner=self.runner))[1]
        search = lambda tag: self.ad.kanban_search(tag, runner=self.runner)
        lookup = lambda tid: self.ad.kanban_task(tid, runner=self.runner)
        return bridge, calls, real_create, search, lookup

    def test_reconcile_counts_via_search(self):
        """Pending request that was attempted: 0 -> no match (controlled create is a separate step), 1 -> found, 2 -> two matches (bridge blocks)."""
        ad = self.ad
        self.assertEqual(len(ad.kanban_search(TAG, runner=self.runner)), 0)
        self.f.insert("t_aaaaaaaa", TAG, TAG, key=TAG)
        self.assertEqual(ad.kanban_search(TAG, runner=self.runner), ["t_aaaaaaaa"])
        self.f.insert("t_bbbbbbbb", TAG, TAG, key=None)
        self.assertEqual(sorted(ad.kanban_search(TAG, runner=self.runner)), ["t_aaaaaaaa", "t_bbbbbbbb"])
        self.unchanged(lambda: self.blocked(self.f.create()))


if __name__ == "__main__":
    unittest.main()

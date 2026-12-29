"""SZ-F98-KANBAN-LAB-20261223-01: status delivery to WF01 Kanban cards without manual preparation.
Disposable boards only (same fixture as test_entry). Run from this directory:
  /opt/sz-wf01/transport/bin/python3.14 -IB -m unittest -v test_f98_kanban"""
import json, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_entry import Base, PY, TAG, LEGACY, MID, WORK  # noqa: E402
import subprocess  # noqa: E402


def body_for(tid, mid=MID):
    return json.dumps({"protocol": "sz-status-v1", "type": "status_update", "task_id": tid, "message_id": mid})


class FirstStatus(Base):
    def test_first_status_on_new_card_without_prepared_dir(self):
        """Controller creates the card, then attaches the first status. Nobody prepares attachments/<id>."""
        r = self.f.create()
        self.assertEqual(r.returncode, 0, r.stderr)
        tid = json.loads(r.stdout)["id"]
        self.assertFalse((self.f.board / "attachments" / tid).exists())
        r = self.f.attach(tid, self.f.status_file(tid))
        self.assertEqual(r.returncode, 0, (r.stdout, r.stderr))
        self.assertEqual(len(self.f.sql("SELECT 1 FROM task_attachments WHERE task_id=?", tid)), 1)
        d = self.f.board / "attachments" / tid
        self.assertTrue(d.is_dir() and not d.is_symlink())

    def test_symlinked_attachment_dir_refused(self):
        r = self.f.create(); tid = json.loads(r.stdout)["id"]
        outside = Path(tempfile.mkdtemp(prefix="sz-outside-"))
        (self.f.board / "attachments" / tid).symlink_to(outside)
        self.unchanged(lambda: self.blocked(self.f.attach(tid, self.f.status_file(tid))))
        self.assertEqual(list(outside.iterdir()), [])

    def test_no_dir_left_for_refused_attach(self):
        r = self.f.create(); tid = json.loads(r.stdout)["id"]
        d = self.f.status_file(tid)
        (d / "status.json").write_text(json.dumps({"protocol": "other"}))
        self.unchanged(lambda: self.blocked(self.f.attach(tid, d)))
        self.assertFalse((self.f.board / "attachments" / tid).exists())

    def test_unknown_card_creates_nothing(self):
        self.unchanged(lambda: self.blocked(self.f.attach("t_ffffffff", self.f.status_file("t_ffffffff"))))
        self.assertFalse((self.f.board / "attachments" / "t_ffffffff").exists())


class RewrittenCard(Base):
    def test_card_rewritten_by_triage_still_wf01(self):
        """t_f38b8291: created by the controller with the tag, then Hermes 'specified' title and body.
        The idempotency key keeps the tag; the card must stay visible to the controller."""
        self.f.insert("t_f38b8291", "Confirm the scope", "Locate the source specification", key=TAG, status="ready")
        r = self.f.run("show", "t_f38b8291", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.f.attach("t_f38b8291", self.f.status_file("t_f38b8291"))
        self.assertEqual(r.returncode, 0, (r.stdout, r.stderr))
        ids = [c["id"] for c in json.loads(self.f.run("list", "--archived", "--json").stdout)]
        self.assertIn("t_f38b8291", ids)

    def test_foreign_card_without_tag_key_still_refused(self):
        self.f.insert("t_cccccccc", "foreign", "foreign body", key="other-key")
        self.blocked(self.f.run("show", "t_cccccccc", "--json"))
        self.f.insert("t_dddddddd", "foreign", "foreign body", key=None)
        self.blocked(self.f.run("show", "t_dddddddd", "--json"))


class Idempotent(Base):
    def test_same_status_twice_one_attachment(self):
        r = self.f.create(); tid = json.loads(r.stdout)["id"]
        for _ in range(2):
            d = self.f.status_file(tid)
            (d / "status.json").rename(d / (MID + ".json"))      # adapters name the file by message ID
            r = self.f.run("attach", tid, str(d / (MID + ".json")), "--content-type", "application/json",
                           "--author", "wf01", cwd=d)
            self.assertEqual(r.returncode, 0, (r.stdout, r.stderr))
        self.assertEqual(len(self.f.sql("SELECT 1 FROM task_attachments WHERE task_id=?", tid)), 1)
        r = self.f.attach(tid, self.f.status_file(tid, mid="UPDATE-" + "C" * 24))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.f.sql("SELECT 1 FROM task_attachments WHERE task_id=?", tid)), 2)

    def replay(self, tid, body):
        d = self.f.status_file(tid)
        (d / (MID + ".json")).write_text(body)
        (d / "status.json").unlink()
        return self.f.run("attach", tid, str(d / (MID + ".json")), "--content-type", "application/json",
                          "--author", "wf01", cwd=d)

    def first(self):
        r = self.f.create(); tid = json.loads(r.stdout)["id"]
        d = self.f.status_file(tid)
        body = (d / "status.json").read_text()
        r = self.replay(tid, body)
        self.assertEqual(r.returncode, 0, r.stderr)
        stored = self.f.sql("SELECT stored_path FROM task_attachments WHERE task_id=?", tid)
        return tid, body, self.f.board / "attachments" / tid / Path(stored[0][0]).name

    def test_replay_with_different_content_is_not_confirmed(self):
        tid, body, _ = self.first()
        other = json.loads(body)
        other["stage"] = "changed"
        self.blocked(self.replay(tid, json.dumps(other)))
        self.assertEqual(len(self.f.sql("SELECT 1 FROM task_attachments WHERE task_id=?", tid)), 1)

    def test_replay_with_missing_or_changed_blob_is_not_confirmed(self):
        tid, body, blob = self.first()
        blob.write_text(body + " ")
        self.blocked(self.replay(tid, body))
        blob.unlink()
        self.blocked(self.replay(tid, body))
        self.assertEqual(len(self.f.sql("SELECT 1 FROM task_attachments WHERE task_id=?", tid)), 1)


class Delivery(Base):
    """Real wf01.bridge.flush_kanban + adapters against the fixture entry."""
    def setUp(self):
        super().setUp()
        sys.path.insert(0, str(WORK)); sys.dont_write_bytecode = True
        for m in [m for m in sys.modules if m == "wf01" or m.startswith("wf01.")]:
            del sys.modules[m]
        from wf01 import adapters, bridge
        from wf01.core import StateStore
        self.ad, self.bridge, self.Store = adapters, bridge, StateStore
        f = self.f

        def runner(argv, **kw):
            assert argv[0] == "hermes"
            return subprocess.run([PY, "-IBS", str(f.root / "bin/entry.py"), *argv[1:]], cwd=kw["cwd"], text=True,
                                  capture_output=True, env={"PATH": "/usr/bin:/bin"}, timeout=kw["timeout"])
        self.runner = runner
        self.state_dir = self.f.root / "state"   # as on DEV: the temporary status dir lies directly in the state dir
        store = self.Store(self.state_dir)
        with store.locked() as state:
            state.setdefault("outbox", {})
        self.store = store

    def queue(self, tid, mid=MID, key="kanban:x"):
        with self.store.locked() as state:
            state["outbox"][key] = {"kind": "kanban_status", "body": body_for(tid, mid), "status": "pending",
                                    "attempts": 0, "task_id": tid}

    def attach(self, tid, body):
        return self.ad.kanban_attach(tid, body, state_dir=self.state_dir, runner=self.runner)

    def event(self, key="kanban:x"):
        with self.store.locked() as state:
            return dict(state["outbox"][key])

    def test_create_and_first_status_end_to_end(self):
        tid = self.ad.kanban_create(TAG, "triage", runner=self.runner)
        self.queue(tid)
        self.assertEqual(self.bridge.flush_kanban(self.state_dir, attach=self.attach), "kanban:x")
        self.assertEqual(self.event()["status"], "sent")
        self.assertEqual(len(self.f.sql("SELECT 1 FROM task_attachments WHERE task_id=?", tid)), 1)

    def test_failed_delivery_is_retried_without_duplicate(self):
        tid = self.ad.kanban_create(TAG, "triage", runner=self.runner)
        self.queue(tid)
        calls = []

        def lost_reply(t, b):
            """The write happened, the answer was lost (timeout after insert)."""
            calls.append(t)
            self.attach(t, b)
            raise TimeoutError("reply lost")
        self.assertIsNone(self.bridge.flush_kanban(self.state_dir, attach=lost_reply))
        e = self.event()
        self.assertNotEqual(e["status"], "sent")
        self.assertIn("reply lost", e["last_error"])
        self.assertTrue(self.bridge.status_body is not None)
        # the next tick (after the back-off) delivers it again; entry recognises the message ID
        self.assertEqual(self.bridge.flush_kanban(self.state_dir, attach=self.attach, now=e.get("retry_at", 0) + 1), "kanban:x")
        e = self.event()
        self.assertEqual(e["status"], "sent")
        self.assertNotIn("last_error", e)
        self.assertEqual(len(self.f.sql("SELECT 1 FROM task_attachments WHERE task_id=?", tid)), 1)

    def test_back_off_and_other_events_not_starved(self):
        tid = self.ad.kanban_create(TAG, "triage", runner=self.runner)
        self.queue(tid, key="kanban:a")
        self.queue(tid, mid="UPDATE-" + "D" * 24, key="kanban:b")
        boom = lambda t, b: (_ for _ in ()).throw(OSError("down"))
        self.assertIsNone(self.bridge.flush_kanban(self.state_dir, attach=boom, now=1000))
        # a is waiting for its back-off; b goes now
        self.assertEqual(self.bridge.flush_kanban(self.state_dir, attach=self.attach, now=1001), "kanban:b")
        self.assertIsNone(self.bridge.flush_kanban(self.state_dir, attach=self.attach, now=1002))
        self.assertEqual(self.bridge.flush_kanban(self.state_dir, attach=self.attach, now=10**10), "kanban:a")

    def test_old_stuck_sending_event_recovered(self):
        """Events left in 'sending' by the unchanged release (state as on DEV) are delivered once."""
        tid = self.ad.kanban_create(TAG, "triage", runner=self.runner)
        self.queue(tid)
        with self.store.locked() as state:
            state["outbox"]["kanban:x"].update(status="sending", attempts=1, last_error="Blocked: Kanban attach failed",
                                               error_at=1)
        self.assertEqual(self.bridge.flush_kanban(self.state_dir, attach=self.attach, now=10**10), "kanban:x")
        self.assertEqual(self.event()["status"], "sent")
        self.assertEqual(len(self.f.sql("SELECT 1 FROM task_attachments WHERE task_id=?", tid)), 1)


if __name__ == "__main__":
    unittest.main()

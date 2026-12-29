"""sz-lab-v1 controller side: admission, intake, limits, dispatch, results, replay after restart.

Signatures use a real Ed25519 key made by openssl in a temp dir (same verifier as production).
"""
import base64
import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from wf01 import labx
from wf01.core import Blocked, StateStore, canonical, digest

T0 = datetime(2026, 12, 24, 9, 0, tzinfo=timezone.utc)
OWNER = 4242          # GitHub account ID allowed by the admission (author_id from the API)


class Keys:
    def __init__(self, root):
        self.key = root / "owner.key"
        self.pub = root / "owner.pub"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(self.key)], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(self.key), "-pubout", "-out", str(self.pub)], check=True, capture_output=True)
        self.root = root

    def sign(self, doc):
        msg = self.root / "msg"
        msg.write_bytes(canonical({k: v for k, v in doc.items() if k != "signature"}))
        sig = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(self.key), "-rawin", "-in", str(msg)],
                             check=True, capture_output=True).stdout
        return dict(doc, signature=base64.b64encode(sig).decode())


def admission(**over):
    doc = {"protocol": labx.ADMISSION, "admission_id": "lab-2026-12", "issued_at": T0.isoformat(),
           "expires_at": (T0 + timedelta(days=30)).isoformat(), "nonce": "nonce-admission-0001",
           "executors": ["claude"], "max_requests": 5, "max_per_day": 3, "max_concurrent": 1,
           "max_runtime_minutes": 60, "work_key_prefix": "lab-", "requesters": [OWNER]}
    doc.update(over)
    return doc


def request(mid, text, *, work_key="lab-slug", parent=None, part=(1, 1), full=None, executor="claude"):
    return {"protocol": labx.REQUEST, "type": "lab_request", "message_id": mid, "work_key": work_key,
            "executor": executor, "parent_message_id": parent, "part": list(part),
            "spec_sha256": digest((full if full is not None else text).encode()), "text": text}


def posted(state, kind=None):
    out = []
    for key, ev in sorted(state["outbox"].items()):
        if ev["kind"] == "issue_lab":
            body = json.loads(ev["body"])
            if kind is None or body.get("type") == kind:
                out.append(body)
    return out


def stages(state, rid):
    return [b["stage"] for b in posted(state, "lab_status") if b["request_id"] == rid]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.keys = Keys(self.root)
        self.ex = self.root / "exchange"
        (self.ex / "inbox").mkdir(parents=True)
        (self.ex / "outbox").mkdir()
        self.cfg = {"owner_pub": str(self.keys.pub), "lab_exchange": str(self.ex)}
        self.store = StateStore(self.root / "state")

    def tearDown(self):
        self.tmp.cleanup()

    def owner(self, doc, now=T0):
        with self.store.locked() as s:
            labx.owner_document(s, doc, self.cfg, now=now)

    def admit(self, **over):
        self.owner(self.keys.sign(admission(**over)))

    def ingest(self, msg, now=T0, author=OWNER):
        with self.store.locked() as s:
            labx.ingest(s, msg, author=author, now=now)

    def step(self, now=T0):
        with self.store.locked() as s:
            labx.step(s, self.cfg, now=now)

    def state(self):
        with self.store.locked() as s:
            return s

    def rec(self, rid):
        return self.state()["lab"]["requests"][rid]


class Admission(Base):
    def test_signed_admission_installs_and_status_is_posted(self):
        self.admit()
        s = self.state()
        self.assertEqual(s["lab"]["admission"]["admission_id"], "lab-2026-12")
        self.assertEqual([b["stage"] for b in posted(s, "lab_status")], ["admission_installed"])

    def test_bad_signature_wrong_key_and_tamper_rejected(self):
        doc = self.keys.sign(admission())
        doc["max_requests"] = 500                       # tampered after signing
        self.owner(doc)
        other = Keys(Path(tempfile.mkdtemp(dir=self.root)))
        self.owner(other.sign(admission(nonce="nonce-admission-0002")))
        s = self.state()
        self.assertIsNone(s["lab"]["admission"])
        self.assertEqual([b["reason"] for b in posted(s, "lab_status")],
                         ["invalid approval signature", "invalid approval signature"])

    def test_period_and_limits_bounded(self):
        for over in ({"expires_at": (T0 + timedelta(days=32)).isoformat()}, {"max_concurrent": 5},
                     {"max_requests": 0}, {"executors": ["claude", "other"]}, {"work_key_prefix": "../"}):
            self.owner(self.keys.sign(admission(**over)))
        self.assertIsNone(self.state()["lab"]["admission"])

    def test_replayed_nonce_and_older_admission_rejected(self):
        doc = self.keys.sign(admission())
        self.owner(doc)
        self.owner(doc)
        self.owner(self.keys.sign(admission(nonce="nonce-admission-0003", issued_at=(T0 - timedelta(hours=1)).isoformat())))
        self.assertEqual([b["stage"] for b in posted(self.state(), "lab_status")],
                         ["admission_installed", "admission_rejected", "admission_rejected"])

    def test_revocation_blocks_queued_and_tells_executor(self):
        self.admit(max_concurrent=1)
        self.ingest(request("LAB-AAAA-0001", "задача 1"))
        self.ingest(request("LAB-AAAA-0002", "задача 2", work_key="lab-other"))
        self.step()                                      # first dispatched, second waits for a slot
        s = self.state()
        rev = self.keys.sign({"protocol": labx.REVOKE, "admission_id": "lab-2026-12",
                              "admission_sha256": s["lab"]["admission_sha256"], "issued_at": T0.isoformat(),
                              "expires_at": (T0 + timedelta(hours=2)).isoformat(), "nonce": "nonce-revoke-000001"})
        self.owner(rev)
        self.step()
        self.assertEqual(self.rec("LAB-AAAA-0002")["stage"], "blocked")
        self.assertEqual(stages(self.state(), "LAB-AAAA-0002")[-1], "blocked")
        control = json.loads((self.ex / "control.json").read_bytes())
        self.assertTrue(control["revoked"])
        self.ingest(request("LAB-AAAA-0003", "задача 3"))
        self.assertEqual(self.rec("LAB-AAAA-0003")["stage"], "blocked")


class Intake(Base):
    def test_no_admission_blocks_with_reason(self):
        self.ingest(request("LAB-BBBB-0001", "задача"))
        self.assertNotIn("LAB-BBBB-0001", self.state()["lab"]["requests"])
        self.assertEqual(posted(self.state(), "lab_status")[-1]["reason"], "lab admission absent")

    def test_sender_unknown_foreign_or_mixed_never_queues(self):
        self.admit(max_per_day=10)
        self.ingest(request("LAB-SEND-0001", "задача"), author=None)
        self.ingest(request("LAB-SEND-0002", "задача 2"), author=777)
        self.ingest(request("LAB-SEND-0003", "задача 3"), author="4242")        # node_id-like string: not an ID
        s = self.state()
        self.assertEqual(s["lab"]["requests"], {})
        self.assertEqual([b["reason"] for b in posted(s, "lab_status")[-3:]],
                         ["sender unknown", "sender not admitted", "sender unknown"])
        # the real sender can still use the ID that a stranger tried first
        self.ingest(request("LAB-SEND-0002", "задача 2"))
        self.assertEqual(self.rec("LAB-SEND-0002")["stage"], "queued")
        # parts from two admitted accounts
        self.owner(self.keys.sign(admission(requesters=[OWNER, 5555], nonce="nonce-admission-0009", max_per_day=10,
                                            issued_at=(T0 + timedelta(minutes=1)).isoformat())), now=T0 + timedelta(minutes=2))
        full = "x" * 100
        self.ingest(request("LAB-SEND-0004", full[:50], part=(1, 2), full=full), now=T0 + timedelta(minutes=2))
        self.ingest(request("LAB-SEND-0004", full[50:], part=(2, 2), full=full), author=5555, now=T0 + timedelta(minutes=2))
        self.assertEqual(self.rec("LAB-SEND-0004")["stage"], "blocked")
        self.assertEqual(posted(self.state(), "lab_status")[-1]["reason"], "parts from different senders")

    def test_requesters_required_in_admission(self):
        for over in ({"requesters": []}, {"requesters": ["4242"]}, {"requesters": [1, 1]}, {"requesters": [0]}):
            self.owner(self.keys.sign(admission(**over)))
        self.assertIsNone(self.state()["lab"]["admission"])

    def test_parts_assemble_in_any_order_and_wait_is_reported(self):
        self.admit()
        full = "Часть первая. " * 300 + "Часть вторая. " * 300
        half = len(full) // 2
        self.ingest(request("LAB-BBBB-0002", full[half:], part=(2, 2), full=full))
        self.assertEqual(stages(self.state(), "LAB-BBBB-0002"), ["waiting"])
        self.ingest(request("LAB-BBBB-0002", full[:half], part=(1, 2), full=full))
        self.assertEqual(self.rec("LAB-BBBB-0002")["stage"], "queued")
        self.assertEqual(self.rec("LAB-BBBB-0002")["text"], full)

    def test_sha_mismatch_and_part_conflict_block(self):
        self.admit()
        bad = request("LAB-BBBB-0003", "текст")
        bad["spec_sha256"] = "0" * 64
        self.ingest(bad)
        self.assertEqual(self.rec("LAB-BBBB-0003")["stage"], "blocked")
        self.ingest(request("LAB-BBBB-0004", "aaa", part=(1, 2), full="aaabbb"))
        self.ingest(request("LAB-BBBB-0004", "zzz", part=(1, 2), full="aaabbb"))
        self.assertEqual(posted(self.state(), "lab_status")[-1]["reason"], "part text conflict")

    def test_replay_of_same_comment_and_same_content_never_queue_twice(self):
        self.admit()
        msg = request("LAB-BBBB-0005", "задача")
        self.ingest(msg)
        self.ingest(msg)
        self.ingest(request("LAB-BBBB-0006", "задача"))
        s = self.state()
        self.assertEqual(s["lab"]["requests"]["LAB-BBBB-0005"]["stage"], "queued")
        self.assertEqual(s["lab"]["requests"]["LAB-BBBB-0006"]["stage"], "blocked")
        self.assertIn("already accepted", posted(s, "lab_status")[-1]["reason"])
        self.assertEqual(s["lab"]["days"][T0.date().isoformat()], 1)

    def test_limits_scope_and_parent(self):
        self.admit(max_requests=5, max_per_day=2)
        self.ingest(request("LAB-CCCC-0001", "один"))
        self.ingest(request("LAB-CCCC-0002", "два"))
        self.ingest(request("LAB-CCCC-0003", "три"))
        self.assertEqual(posted(self.state(), "lab_status")[-1]["reason"], "daily request limit")
        nxt = T0 + timedelta(days=1)
        self.ingest(request("LAB-CCCC-0004", "четыре", work_key="prod-x"), now=nxt)
        self.ingest(request("LAB-CCCC-0005", "пять", executor="codex"), now=nxt)
        self.ingest(request("LAB-CCCC-0006", "шесть", parent="LAB-ZZZZ-9999"), now=nxt)
        self.ingest(request("LAB-CCCC-0007", "семь", parent="LAB-CCCC-0001", work_key="lab-other"), now=nxt)
        reasons = [b["reason"] for b in posted(self.state(), "lab_status")[-4:]]
        self.assertEqual(reasons, ["work key outside admission", "executor not admitted",
                                   "parent request absent", "parent request absent"])

    def test_total_limit(self):
        self.admit(max_requests=2, max_per_day=10)
        for i in range(3):
            self.ingest(request("LAB-DDDD-000%d" % i, "задача %d" % i))
        self.assertEqual(posted(self.state(), "lab_status")[-1]["reason"], "admission request limit")

    def test_sha_and_inn_pass_but_credentials_do_not(self):
        self.admit()
        self.ingest(request("LAB-EEEE-0001", "Сверь SHA-256 " + "ab" * 32 + " и ИНН 7701234567"))
        self.assertEqual(self.rec("LAB-EEEE-0001")["stage"], "queued")
        self.ingest(request("LAB-EEEE-0002", "token: abcdef"))
        self.assertEqual(posted(self.state(), "lab_status")[-1]["reason"], "sanitizer: credential")

    def test_malformed_request_reports_blocked_once(self):
        msg = request("LAB-EEEE-0003", "x")
        msg["extra"] = 1
        self.ingest(msg)
        self.assertEqual(posted(self.state(), "lab_status")[-1]["reason"], "request schema")
        self.assertNotIn("LAB-EEEE-0003", self.state()["lab"]["requests"])


class Dispatch(Base):
    def test_concurrency_same_key_and_restart_never_redispatch(self):
        self.admit(max_concurrent=2, max_per_day=10)
        self.ingest(request("LAB-FFFF-0001", "a"))
        self.ingest(request("LAB-FFFF-0002", "b"))           # same work key -> waits
        self.ingest(request("LAB-FFFF-0003", "c", work_key="lab-two"))
        self.ingest(request("LAB-FFFF-0004", "d", work_key="lab-three"))
        self.step()
        st = {r: self.rec(r)["stage"] for r in ("LAB-FFFF-0001", "LAB-FFFF-0002", "LAB-FFFF-0003", "LAB-FFFF-0004")}
        self.assertEqual(st, {"LAB-FFFF-0001": "dispatched", "LAB-FFFF-0002": "queued",
                              "LAB-FFFF-0003": "dispatched", "LAB-FFFF-0004": "queued"})
        reasons = {b["request_id"]: b["reason"] for b in posted(self.state(), "lab_status") if b["stage"] == "waiting"}
        self.assertEqual(reasons["LAB-FFFF-0002"], "previous request on the same work key")
        self.assertEqual(reasons["LAB-FFFF-0004"], "executor slots busy (2)")
        inbox = sorted(p.name for p in (self.ex / "inbox").iterdir())
        before = (self.ex / "inbox" / "LAB-FFFF-0001.json").read_bytes()
        # Controller restart: a fresh store object over the same directory.
        self.store = StateStore(self.root / "state")
        self.step()
        self.step()
        self.assertEqual(sorted(p.name for p in (self.ex / "inbox").iterdir()), inbox)
        self.assertEqual((self.ex / "inbox" / "LAB-FFFF-0001.json").read_bytes(), before)
        self.assertEqual(stages(self.state(), "LAB-FFFF-0001").count("dispatched"), 1)
        doc = json.loads(before)
        self.assertEqual(doc["text"], "a")
        self.assertEqual(doc["spec_sha256"], digest(b"a"))
        self.assertNotIn("text", self.rec("LAB-FFFF-0001"))

    def test_crash_between_inbox_write_and_state_save_is_safe(self):
        self.admit()
        self.ingest(request("LAB-FFFF-0005", "a"))
        with self.store.locked() as s:
            snapshot = json.loads(json.dumps(s))
        self.step()
        (self.root / "state" / "state.json").write_text(json.dumps(snapshot))   # state save lost
        self.step()                                                           # identical file accepted
        self.assertEqual(self.rec("LAB-FFFF-0005")["stage"], "dispatched")
        (self.root / "state" / "state.json").write_text(json.dumps(snapshot))
        (self.ex / "inbox" / "LAB-FFFF-0005.json").write_bytes(b"{}")         # someone else's file
        with self.assertRaises(Blocked):
            self.step()

    def test_expired_admission_blocks_queue(self):
        self.admit()
        self.ingest(request("LAB-FFFF-0006", "a"))
        self.step(now=T0 + timedelta(days=31))
        self.assertEqual(self.rec("LAB-FFFF-0006")["stage"], "blocked")
        self.assertEqual(posted(self.state(), "lab_status")[-1]["reason"], "lab admission expired")


class ResultHelpers(Base):
    REQ = {"report.md": b"report", "tests.txt": b"tests ok", "changes.diff": b""}

    def inventory(self, s, rid="LAB-GGGG-0001"):
        """What the reviewer does: rebuild _manifest.json from its parts, check it against the final status."""
        final = [b for b in posted(s, "lab_status") if b["request_id"] == rid and b["stage"] in ("finished", "failed")][-1]
        parts = sorted((p for p in posted(s, "lab_material") if p["request_id"] == rid and p["name"] == labx.MANIFEST),
                       key=lambda p: p["index"])
        text = "".join(p["text"] for p in parts)
        self.assertEqual(len(parts), final["manifest"]["parts"])
        self.assertEqual(digest(text.encode()), final["manifest"]["sha256"])
        return final, json.loads(text)

    def run_one(self, files, outcome="finished", text="задача", required=True):
        files = dict(self.REQ, **files) if required else files
        self.admit()
        self.ingest(request("LAB-GGGG-0001", text))
        self.step()
        out = self.ex / "outbox" / "LAB-GGGG-0001"
        (out / "files").mkdir(parents=True)
        (out / "started.json").write_bytes(canonical({"request_id": "LAB-GGGG-0001"}))
        self.step()
        listed = []
        for name, data in files.items():
            p = out / "files" / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            listed.append({"name": name, "sha256": digest(data)})
        (out / "final.json").write_bytes(canonical({"protocol": labx.RESULT, "request_id": "LAB-GGGG-0001",
                                                    "outcome": outcome, "summary": "готово", "files": listed,
                                                    "reason": ""}))
        self.step()
        return self.state()



class Results(ResultHelpers):
    def test_materials_are_posted_in_verified_parts_under_6000_bytes(self):
        report = ("Отчёт: всё сделано. SHA " + "cd" * 32 + "\n") * 40
        diff = "".join("+строка номер %d с кириллицей и \"кавычками\"\n" % i for i in range(2500))
        s = self.run_one({"report.md": report.encode(), "changes.diff": diff.encode(), "src/app/slug.py": b"def f():\n    return 1\n"})
        final, inv = self.inventory(s)
        self.assertEqual((final["files_count"], len(inv["files"])), (4, 4))
        self.assertEqual(stages(s, "LAB-GGGG-0001"), ["queued", "dispatched", "started", "finished"])
        parts = posted(s, "lab_material")
        for ev in s["outbox"].values():
            if ev["kind"] == "issue_lab":
                self.assertLessEqual(len(ev["body"].encode()), labx.COMMENT_LIMIT)
        rebuilt = {}
        for p in sorted(parts, key=lambda p: (p["name"], p["index"])):
            self.assertEqual(digest(p["text"].encode()), p["part_sha256"])
            rebuilt[p["name"]] = rebuilt.get(p["name"], "") + p["text"]
        self.assertEqual(rebuilt["changes.diff"], diff)
        self.assertEqual(rebuilt["report.md"], report)
        manifest = {m["name"]: m for m in inv["files"]}
        self.assertEqual(manifest["changes.diff"]["sha256"], digest(diff.encode()))
        self.assertGreater(manifest["changes.diff"]["parts"], 10)
        self.assertEqual(digest(rebuilt["changes.diff"].encode()), manifest["changes.diff"]["sha256"])

    def test_file_with_credential_is_withheld_not_posted(self):
        s = self.run_one({"report.md": b"ok", "src/config.py": b"password = 'x'\n"})
        final, inv = self.inventory(s)
        self.assertEqual(final["stage"], "failed")           # all changed sources are required
        self.assertEqual([w["name"] for w in inv["withheld"]], ["src/config.py"])
        self.assertEqual(final["withheld_count"], 1)
        self.assertNotIn("src/config.py", {p["name"] for p in posted(s, "lab_material")})

    def test_required_material_missing_or_withheld_fails(self):
        s = self.run_one({"report.md": b"ok", "changes.diff": b""}, required=False)
        final, _ = self.inventory(s)
        self.assertEqual((final["stage"], final["reason"]), ("failed", "required material missing or withheld: tests.txt"))

    def test_required_material_withheld_fails(self):
        s = self.run_one({"report.md": b"token: abc"})
        final, inv = self.inventory(s)
        self.assertEqual(final["stage"], "failed")
        self.assertIn("report.md", final["reason"])
        self.assertNotIn("abc", json.dumps(posted(s), ensure_ascii=False))

    def test_secret_in_file_name_not_published(self):
        s = self.run_one({"src/password=hunter2.txt": b"x"})
        _, inv = self.inventory(s)
        self.assertNotIn("hunter2", json.dumps(posted(s), ensure_ascii=False))
        self.assertEqual(inv["withheld"][0]["name"].startswith("withheld-name-"), True)

    def test_omitted_files_make_the_result_failed_and_listed(self):
        self.admit()
        self.ingest(request("LAB-GGGG-0005", "z"))
        self.step()
        out = self.ex / "outbox" / "LAB-GGGG-0005"
        (out / "files").mkdir(parents=True)
        listed = []
        for name, data in self.REQ.items():
            (out / "files" / name).write_bytes(data)
            listed.append({"name": name, "sha256": digest(data)})
        (out / "final.json").write_bytes(canonical({"protocol": labx.RESULT, "request_id": "LAB-GGGG-0005",
                                                    "outcome": "finished", "summary": "", "reason": "", "files": listed,
                                                    "omitted": [{"name": "src/big.txt", "bytes": 300000, "reason": "file over 200000 bytes"}]}))
        self.step()
        final, inv = self.inventory(self.state(), "LAB-GGGG-0005")
        self.assertEqual(final["stage"], "failed")
        self.assertEqual(inv["omitted"][0]["name"], "src/big.txt")
        self.assertEqual(final["omitted_count"], 1)

    def test_timeout_writes_closed_marker(self):
        self.admit(max_runtime_minutes=10)
        self.ingest(request("LAB-GGGG-0006", "z"))
        self.step()
        self.step(now=T0 + timedelta(minutes=41))
        self.assertTrue((self.ex / "inbox" / "LAB-GGGG-0006.closed").exists())
        doc = json.loads((self.ex / "inbox" / "LAB-GGGG-0006.json").read_bytes())
        self.assertEqual(doc["admission_sha256"], self.state()["lab"]["admission_sha256"])
        self.assertEqual(datetime.fromisoformat(doc["start_by"]), T0 + labx.START_WINDOW)

    def test_control_file_freshness(self):
        self.admit()
        self.step()
        c1 = json.loads((self.ex / "control.json").read_bytes())
        self.assertEqual(datetime.fromisoformat(c1["fresh_until"]), T0 + labx.CONTROL_FRESH)
        self.step(now=T0 + timedelta(minutes=2))                      # still fresh enough: not rewritten
        self.assertEqual(json.loads((self.ex / "control.json").read_bytes()), c1)
        self.step(now=T0 + timedelta(minutes=6))
        c2 = json.loads((self.ex / "control.json").read_bytes())
        self.assertEqual(datetime.fromisoformat(c2["fresh_until"]), T0 + timedelta(minutes=16))

    def test_tampered_or_oversized_result_fails_with_reason(self):
        self.admit()
        self.ingest(request("LAB-GGGG-0002", "z"))
        self.step()
        out = self.ex / "outbox" / "LAB-GGGG-0002"
        (out / "files").mkdir(parents=True)
        (out / "files" / "report.md").write_bytes(b"real")
        (out / "final.json").write_bytes(canonical({"protocol": labx.RESULT, "request_id": "LAB-GGGG-0002",
                                                    "outcome": "finished", "summary": "", "reason": "",
                                                    "files": [{"name": "report.md", "sha256": digest(b"other")}]}))
        self.step()
        self.assertEqual(self.rec("LAB-GGGG-0002")["stage"], "failed")
        self.assertEqual(posted(self.state(), "lab_status")[-1]["reason"], "result rejected: lab result file mismatch")

    def test_path_escape_in_result_rejected(self):
        self.admit()
        self.ingest(request("LAB-GGGG-0003", "z"))
        self.step()
        out = self.ex / "outbox" / "LAB-GGGG-0003"
        out.mkdir(parents=True)
        (out / "final.json").write_bytes(canonical({"protocol": labx.RESULT, "request_id": "LAB-GGGG-0003",
                                                    "outcome": "finished", "summary": "", "reason": "",
                                                    "files": [{"name": "../../state/state.json", "sha256": "0" * 64}]}))
        self.step()
        self.assertEqual(posted(self.state(), "lab_status")[-1]["reason"], "result rejected: path escapes scope")

    def test_executor_silence_becomes_timeout(self):
        self.admit(max_runtime_minutes=10)
        self.ingest(request("LAB-GGGG-0004", "z"))
        self.step()
        self.step(now=T0 + timedelta(minutes=41))
        self.assertEqual(posted(self.state(), "lab_status")[-1]["reason"], "executor timeout")

    def test_finished_request_is_not_collected_twice_after_restart(self):
        s = self.run_one({"report.md": b"ok"})
        count = len(posted(s, "lab_material"))
        self.store = StateStore(self.root / "state")
        self.step()
        self.step()
        self.assertEqual(len(posted(self.state(), "lab_material")), count)
        self.assertEqual(stages(self.state(), "LAB-GGGG-0001").count("finished"), 1)


if __name__ == "__main__":
    unittest.main()


class Delivery(ResultHelpers):
    """Real bridge.flush_issue over an in-memory Issue. One comment per call, as in the service."""
    BOT = 99

    def setUp(self):
        super().setUp()
        self.issue = []
        self.cfg["lab_publisher_id"] = self.BOT

    def comments(self):
        return [{"id": i + 1, "body": b, "author_id": a} for i, (b, a) in enumerate(self.issue)]

    def flush(self, n, reply, t0=1_800_000_000, dt=360):
        from wf01 import bridge
        for i in range(n):
            bridge.flush_issue(self.root / "state", comments=self.comments(), reply=reply, now=t0 + dt * i, cfg=self.cfg)
            with self.store.locked() as s:
                labx.step(s, self.cfg, now=T0)

    def post(self, body):
        self.issue.append((body, self.BOT))

    def lab_bodies(self, rid=None):
        out = [json.loads(b) for b, a in self.issue if a == self.BOT]
        return [d for d in out if rid is None or d.get("request_id") == rid]

    def two_results(self):
        self.run_one({"src/a.txt": b"a\n"})
        self.ingest(request("LAB-GGGG-0007", "другая", work_key="lab-two"))
        self.step()
        out = self.ex / "outbox" / "LAB-GGGG-0007"
        (out / "files").mkdir(parents=True)
        listed = []
        for name, data in self.REQ.items():
            (out / "files" / name).write_bytes(data)
            listed.append({"name": name, "sha256": digest(data)})
        (out / "final.json").write_bytes(canonical({"protocol": labx.RESULT, "request_id": "LAB-GGGG-0007",
                                                    "outcome": "finished", "summary": "", "reason": "", "files": listed}))
        self.step()

    def finals(self, rid):
        return [d for d in self.lab_bodies(rid) if d.get("stage") in ("finished", "failed")]

    def test_failed_send_is_retried_and_final_waits_for_it(self):
        self.two_results()
        dropped = []

        def reply(body):
            d = json.loads(body)
            if d.get("name") == "report.md" and d.get("request_id") == "LAB-GGGG-0001" and not dropped:
                dropped.append(body)
                raise OSError("send failed")
            self.post(body)
        self.flush(25, reply, dt=1)                      # inside the backoff: report part not yet resent
        self.assertEqual(self.finals("LAB-GGGG-0001"), [])
        self.assertTrue(self.finals("LAB-GGGG-0007"))    # the other request is not held up
        self.flush(60, reply)
        bodies = [b for b, _ in self.issue]
        self.assertIn(dropped[0], bodies)
        self.assertEqual(len(bodies), len(set(bodies)))  # nothing posted twice
        order = [d.get("name") or d.get("stage") for d in self.lab_bodies("LAB-GGGG-0001")]
        self.assertLess(order.index("report.md"), order.index("finished"))

    def test_lost_response_is_confirmed_from_history_not_resent(self):
        self.run_one({})
        lost = []

        def reply(body):
            self.post(body)                              # GitHub stored it...
            if not lost:
                lost.append(body)
                raise TimeoutError("no answer")          # ...but the answer never came
        self.flush(60, reply)
        bodies = [b for b, _ in self.issue]
        self.assertEqual(bodies.count(lost[0]), 1)
        self.assertTrue(self.finals("LAB-GGGG-0001"))

    def test_conflicting_comment_under_same_id_stops_that_request_and_is_reported(self):
        self.two_results()
        with self.store.locked() as s:
            ev = [e for k, e in sorted(s["outbox"].items()) if e["kind"] == "issue_lab"
                  and e.get("lab_request") == "LAB-GGGG-0001" and "lab_material" in e["body"]][0]
        forged = json.loads(ev["body"])
        forged["text"] = "подмена"
        self.post(canonical(forged).decode())            # same message ID, other content, from the publisher
        self.issue.append((ev["body"], 31337))           # the true body from a stranger does not count
        self.flush(60, self.post)
        self.assertEqual(self.finals("LAB-GGGG-0001"), [])
        self.assertEqual([d.get("stage") for d in self.lab_bodies("LAB-GGGG-0001")][-1], "delivery_failed")
        self.assertTrue(self.finals("LAB-GGGG-0007"))
        with self.store.locked() as s:
            self.assertEqual(s["lab"]["requests"]["LAB-GGGG-0001"]["delivery"], "failed")

    def test_retry_limit_gives_up_and_reports(self):
        self.run_one({})

        def reply(body):
            if json.loads(body).get("name") == "report.md":
                raise OSError("always failing")
            self.post(body)
        self.flush(80, reply, dt=4000)
        stages_ = [d.get("stage") for d in self.lab_bodies("LAB-GGGG-0001")]
        self.assertNotIn("finished", stages_)
        self.assertEqual(stages_[-1], "delivery_failed")

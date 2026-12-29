"""Full sz-lab-v1 cycle in the lab.

REAL: wf01 Controller (inputs -> consume_comments -> labx, lab_step, flush_issue), Ed25519 signatures
via openssl, sz_lab_runner.py as a separate process, rootless Docker sandbox (internal network,
allowlisting egress proxy, read-only root, no capabilities), git workspace, chunked materials.
SUBSTITUTE: GitHub Issue #413 (in-memory comment list with numeric IDs), ChatGPT (posts requests,
reassembles materials, posts a remark), the AI executor (tests/substitute_executor.py instead of Claude).
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
RUNNER = HERE.parent / "sz_lab_runner.py"
PROXY = HERE.parent / "egress_proxy.py"
SUBST = HERE / "substitute_executor.py"
WORK = HERE.parents[1] / "work"
sys.path[:0] = [str(WORK), str(WORK / "tests")]

from wf01 import adapters, bridge, labx                      # noqa: E402
from wf01.controller import Controller                        # noqa: E402
from wf01.core import canonical, digest                       # noqa: E402
from test_labx import Keys                                    # noqa: E402

RUN_ID = "%d-%s" % (os.getpid(), os.urandom(3).hex())          # own networks and proxy for every suite run
NET, EGRESS, PROXY_NAME = ("sz-labt-%s-%s" % (kind, RUN_ID) for kind in ("int", "egress", "proxy"))
IMAGE = "sz-lab-exec:1"
OWNER, BOT = 4242, 99        # GitHub account IDs: the owner's account (ChatGPT posts through it) and the App bot
sys.path.insert(0, str(HERE.parent))
from sz_lab_runner import instance_label                    # noqa: E402


def docker(*args, check=True):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=300, check=check)


class Issue:
    """Substitute for GitHub Issue #413: ordered comments with stable numeric IDs."""
    def __init__(self):
        self.items, self.next_id = [], 5000

    def comments(self):
        return [dict(c) for c in self.items]

    def post(self, body, author):
        self.next_id += 1
        self.items.append({"id": self.next_id, "body": body, "author_id": author})


class ChatGPT:
    """Substitute reviewer: talks to the controller only through the Issue."""
    def __init__(self, issue):
        self.issue = issue
        self.inventories = {}

    def request(self, mid, text, work_key, parent=None, parts=1):
        size = -(-len(text) // parts)
        pieces = [text[i:i + size] for i in range(0, len(text), size)]
        for i, piece in enumerate(pieces, 1):
            body = canonical({"protocol": "sz-lab-v1", "type": "lab_request", "message_id": mid, "work_key": work_key,
                              "executor": "claude", "parent_message_id": parent, "part": [i, len(pieces)],
                              "spec_sha256": digest(text.encode()), "text": piece}).decode()
            assert len(body.encode()) <= 6000
            self.issue.post(body, OWNER)

    def lab_comments(self):
        out = []
        for c in self.issue.items:
            if c.get("author_id") != BOT:          # only the controller's App may publish statuses and materials
                continue
            doc = json.loads(c["body"])
            if doc.get("protocol") in (labx.STATUS, labx.PART):
                out.append(doc)
        return out

    def stages(self, rid):
        return [d["stage"] for d in self.lab_comments() if d.get("type") == "lab_status" and d["request_id"] == rid]

    def final(self, rid):
        done = [d for d in self.lab_comments() if d.get("type") == "lab_status" and d["request_id"] == rid
                and d["stage"] in ("finished", "failed")]
        return done[-1] if done else None

    def materials(self, rid):
        """Rebuild the inventory (_manifest.json) from its parts, check it against the final status, then
        rebuild every listed file and check parts, size and SHA-256. Returns the files (without the inventory)."""
        final = self.final(rid)
        parts = {}
        for d in self.lab_comments():
            if d.get("type") == "lab_material" and d["request_id"] == rid:
                assert digest(d["text"].encode()) == d["part_sha256"], "part integrity"
                parts.setdefault(d["name"], {})[d["index"]] = d

        def rebuild(name, count, sha, size):
            got = parts[name]
            assert sorted(got) == list(range(1, count + 1)), "parts missing: " + name
            text = "".join(got[i]["text"] for i in sorted(got))
            assert digest(text.encode()) == sha and len(text.encode()) == size, "file integrity: " + name
            return text
        m = final["manifest"]
        inventory = json.loads(rebuild(labx.MANIFEST, m["parts"], m["sha256"], m["bytes"]))
        assert len(inventory["files"]) == final["files_count"], "inventory count"
        self.inventories[rid] = inventory
        return {i["name"]: rebuild(i["name"], i["parts"], i["sha256"], i["bytes"]) for i in inventory["files"]}


class Cycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docker("image", "inspect", IMAGE)
        for net, internal in ((NET, True), (EGRESS, False)):     # fails if the name exists: never share
            docker("network", "create", "--label", "sz-lab-test=" + RUN_ID, *(["--internal"] if internal else []), net)
        docker("run", "-d", "--name", PROXY_NAME, "--label", "sz-lab-test=" + RUN_ID, "--network", EGRESS,
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--pids-limit", "128",
               "--memory", "128m", "-v", "%s:/opt/egress_proxy.py:ro" % PROXY, IMAGE,
               "python3", "-I", "/opt/egress_proxy.py", "3128", "api.anthropic.com")
        docker("network", "connect", "--alias", "sz-lab-proxy", NET, PROXY_NAME)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="sz-labcycle-")
        root = Path(self.tmp.name)
        self.keys = Keys(root)
        self.exchange = root / "exchange"
        (self.exchange / "inbox").mkdir(parents=True)
        (self.exchange / "outbox").mkdir()
        self.runner_state = root / "runner-state"
        self.lab_root = root / "lab"
        self.lab_root.mkdir()
        self.token = root / "claude.env"
        self.token.write_text("CLAUDE_CODE_OAUTH_TOKEN=lab-fake-token-NOT-REAL-0123456789\n")
        os.chmod(self.token, 0o600)
        self.cfg = {"state": str(root / "ctl-state"), "owner_pub": str(self.keys.pub), "lab_exchange": str(self.exchange),
                    "transport_verified": True, "issue_transport_verified": True, "poll_seconds": 0, "tick_seconds": 0,
                    "heartbeat_interval": 15, "output_cap_bytes": 1 << 20, "lab_publisher_id": BOT}
        self.issue = Issue()
        self.chatgpt = ChatGPT(self.issue)
        self.errors = []
        self.ctl = self.controller()
        self.tick()       # first poll sets the Issue cursor (history before installation is never executed)

    def tearDown(self):
        mine = "label=sz-lab.instance=" + instance_label(self.runner_state)   # only this run's containers
        docker("rm", "-f", *[n for n in docker("ps", "-aq", "--filter", mine).stdout.split()] or ["none"], check=False)
        self.tmp.cleanup()

    def controller(self):
        ctl = Controller(self.cfg, comments=self.issue.comments, delivery=(bridge.flush_issue,), clock=time.time)
        ctl.startup()
        return ctl

    def tick(self, n=1):
        def reply(body):
            self.issue.post(body, BOT)
        def no_kanban(*a, **k):
            raise AssertionError("lab traffic must not touch Kanban")
        with patch.object(adapters, "handoff_reply", reply), patch.object(adapters, "kanban_search", no_kanban), \
                patch.object(adapters, "kanban_create", no_kanban), patch.object(adapters, "kanban_task", no_kanban), \
                patch.object(Controller, "attempt", staticmethod(self.attempt)):
            for _ in range(n):
                self.ctl.tick()

    def attempt(self, fn):
        try:
            fn()
        except Exception as exc:                          # recorded and asserted on, never ignored
            self.errors.append("%s: %s" % (type(exc).__name__, exc))

    def drain(self, limit=200):
        """Tick until the controller has nothing left to post (one Issue comment per tick, as in service)."""
        for _ in range(limit):
            self.tick()
            with self.ctl.store.locked() as s:
                pending = [k for k, e in s["outbox"].items() if e["kind"] == "issue_lab"
                           and e["status"] not in ("sent", "cancelled", "abandoned", "conflict")]
            if not pending:
                return
        self.fail("outbox not drained")

    def runner(self, *extra, background=False):
        argv = [sys.executable, "-I", str(RUNNER), "--exchange", str(self.exchange), "--state", str(self.runner_state),
                "--lab-root", str(self.lab_root), "--image", IMAGE, "--network", NET,
                "--proxy", "http://sz-lab-proxy:3128", "--executor-cmd", str(SUBST),
                "--token-file", str(self.token), *extra]
        if background:
            return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        r = subprocess.run(argv, capture_output=True, text=True, timeout=900)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def admit(self, **over):
        now = datetime.now(timezone.utc)
        doc = {"protocol": labx.ADMISSION, "admission_id": "lab-test", "issued_at": (now - timedelta(minutes=1)).isoformat(),
               "expires_at": (now + timedelta(days=7)).isoformat(), "nonce": "nonce-cycle-%d" % time.time_ns(),
               "executors": ["claude"], "max_requests": 20, "max_per_day": 20, "max_concurrent": 2,
               "max_runtime_minutes": 30, "work_key_prefix": "lab-", "requesters": [OWNER]}
        doc.update(over)
        self.issue.post(canonical(self.keys.sign(doc)).decode(), OWNER)
        self.drain()
        return doc

    # ---------------- the acceptance scenario ----------------

    def test_request_result_remark_fix_through_issue(self):
        self.admit()
        task = ("Создай в каталоге модуль slug.py с функцией slugify(text): строчные латинские буквы, цифры и дефисы, "
                "кириллица транслитерируется. Добавь тесты test_slug.py и приложи их вывод. Название задачи для проверки "
                "контрольной суммы: SHA-256 " + "ab" * 32 + ". ") * 8
        self.chatgpt.request("LAB-SLUG-0001", task, "lab-slug", parts=2)
        self.drain()
        self.assertEqual(self.chatgpt.stages("LAB-SLUG-0001"), ["waiting", "queued", "dispatched"])
        inbox = json.loads((self.exchange / "inbox" / "LAB-SLUG-0001.json").read_bytes())
        self.assertEqual(inbox["text"], task)                        # full text reached the executor side

        self.assertEqual(self.runner(), "handled LAB-SLUG-0001")
        self.drain()
        self.assertEqual(self.chatgpt.stages("LAB-SLUG-0001")[-2:], ["started", "finished"])
        files = self.chatgpt.materials("LAB-SLUG-0001")
        self.assertEqual(sorted(files), ["changes.diff", "report.md", "src/slug.py", "src/test_slug.py", "tests.txt"])
        self.assertIn("+def slugify(text):", files["changes.diff"])
        self.assertIn("OK", files["tests.txt"])
        self.assertNotIn("'ё'", files["src/slug.py"])                # the reviewer's finding

        self.chatgpt.request("LAB-SLUG-0002", "Замечание: slugify(\"Ёлочные игрушки\") должна давать "
                             "\"elochnye-igrushki\"; буква ё не обрабатывается. Исправь и добавь тест.",
                             "lab-slug", parent="LAB-SLUG-0001")
        self.drain()
        self.assertEqual(self.runner(), "handled LAB-SLUG-0002")
        self.drain()
        fix = self.chatgpt.materials("LAB-SLUG-0002")
        self.assertEqual(self.chatgpt.stages("LAB-SLUG-0002")[-1], "finished")
        self.assertIn("'ё': 'e'", fix["changes.diff"])
        self.assertIn("test_yo", fix["changes.diff"])
        self.assertNotIn("+def slugify", fix["changes.diff"])          # diff is against the previous result
        self.assertIn("test_yo (test_slug.T", fix["tests.txt"])
        self.assertIn("OK", fix["tests.txt"])

        # Replays: the same comment again, a controller restart, a second runner pass.
        first = self.issue.items[[json.loads(c["body"]).get("message_id") for c in self.issue.items].index("LAB-SLUG-0002")]
        self.issue.post(first["body"], OWNER)
        self.ctl = self.controller()
        self.drain()
        self.assertEqual(self.runner(), "idle")
        self.assertEqual(self.chatgpt.stages("LAB-SLUG-0002").count("dispatched"), 1)
        self.assertEqual(sorted(p.name for p in (self.exchange / "inbox").iterdir()),
                         ["LAB-SLUG-0001.json", "LAB-SLUG-0002.json"])
        self.assertEqual(self.errors, [])
        for c in self.issue.items:
            self.assertLessEqual(len(c["body"].encode()), 6000)
        self.evidence("cycle", files, fix)

    def evidence(self, name, *materials):
        target = os.environ.get("SZ_LAB_EVIDENCE")
        if target:
            Path(target).mkdir(parents=True, exist_ok=True)
            (Path(target) / ("issue-%s.jsonl" % name)).write_text(
                "".join(json.dumps(c, ensure_ascii=False) + "\n" for c in self.issue.items))

    # ---------------- isolation, leaks, revocation, interruption ----------------

    def test_isolation_probe_from_inside_the_executor(self):
        self.admit()
        self.chatgpt.request("LAB-PROBE-0001", "PROBE-ISOLATION: проверь, что видно из песочницы.", "lab-probe")
        self.drain()
        self.runner()
        self.drain()
        seen = self.chatgpt.materials("LAB-PROBE-0001")["tests.txt"]
        for line in seen.splitlines():
            self.assertNotIn("VISIBLE", line)
            self.assertNotIn("CONNECTED", line)
            self.assertNotIn("WROTE", line)
        self.assertIn("credential-like env names: []", seen)
        self.evidence("probe")

    def test_token_in_materials_is_withheld_and_run_fails(self):
        self.admit()
        self.chatgpt.request("LAB-LEAK-0001", "LEAK-TEST: напиши отчёт.", "lab-leak")
        self.drain()
        self.runner("--token-file-check")
        self.drain()
        final = self.chatgpt.final("LAB-LEAK-0001")
        self.assertEqual(final["stage"], "failed")
        self.assertIn("client token found in", final["reason"])
        for c in self.issue.items:
            self.assertNotIn("lab-fake-token-NOT-REAL", c["body"])

    def test_revocation_kills_running_executor_and_stops_new_work(self):
        self.admit()
        self.chatgpt.request("LAB-SLEEP-0001", "SLEEP-TEST: долгая работа.", "lab-sleep")
        self.drain()
        proc = self.runner(background=True)
        deadline = time.time() + 120
        while not (self.exchange / "outbox" / "LAB-SLEEP-0001" / "started.json").exists():
            self.assertLess(time.time(), deadline)
            time.sleep(1)
        with self.ctl.store.locked() as s:
            adm_sha = s["lab"]["admission_sha256"]
        now = datetime.now(timezone.utc)
        rev = {"protocol": labx.REVOKE, "admission_id": "lab-test", "admission_sha256": adm_sha,
               "issued_at": (now - timedelta(minutes=1)).isoformat(), "expires_at": (now + timedelta(hours=1)).isoformat(),
               "nonce": "nonce-revoke-%d" % time.time_ns()}
        self.issue.post(canonical(self.keys.sign(rev)).decode(), OWNER)
        self.tick()                                                   # control.json now says revoked
        out, err = proc.communicate(timeout=180)
        self.assertEqual(proc.returncode, 0, err)
        self.drain()
        final = self.chatgpt.final("LAB-SLEEP-0001")
        self.assertEqual((final["stage"], final["reason"]), ("failed", "admission revoked"))
        self.assertEqual(docker("ps", "-q", "--filter", "name=sz-lab-lab-sleep-0001").stdout.strip(), "")
        self.chatgpt.request("LAB-SLUG-0009", "slugify ещё раз", "lab-slug")
        self.drain()
        self.assertEqual(self.chatgpt.stages("LAB-SLUG-0009")[-1], "blocked")
        self.assertEqual(self.runner(), "idle")

    def test_interrupted_runner_is_reported_once_and_never_rerun(self):
        self.admit()
        self.chatgpt.request("LAB-SLEEP-0002", "SLEEP-TEST: прерывание.", "lab-sleep")
        self.drain()
        proc = self.runner(background=True)
        deadline = time.time() + 120
        while not (self.exchange / "outbox" / "LAB-SLEEP-0002" / "started.json").exists():
            self.assertLess(time.time(), deadline)
            time.sleep(1)
        while not docker("ps", "-q", "--filter", "name=sz-lab-lab-sleep-0002").stdout.strip():
            self.assertLess(time.time(), deadline)                    # container really running
            time.sleep(1)
        os.killpg(proc.pid, signal.SIGKILL)                           # runner dies; container keeps running
        proc.communicate(timeout=60)
        self.assertNotEqual(docker("ps", "-q", "--filter", "name=sz-lab-lab-sleep-0002").stdout.strip(), "")
        self.assertEqual(self.runner(), "idle")
        self.assertEqual(docker("ps", "-q", "--filter", "name=sz-lab-lab-sleep-0002").stdout.strip(), "")
        self.drain()
        final = self.chatgpt.final("LAB-SLEEP-0002")
        self.assertEqual((final["stage"], final["reason"]), ("failed", "executor interrupted"))
        self.assertEqual(self.runner(), "idle")
        self.assertEqual(self.chatgpt.stages("LAB-SLEEP-0002").count("failed"), 1)


def tearDownModule():
    docker("rm", "-f", PROXY_NAME, check=False)
    for net in (NET, EGRESS):
        docker("network", "rm", net, check=False)


if __name__ == "__main__":
    unittest.main()

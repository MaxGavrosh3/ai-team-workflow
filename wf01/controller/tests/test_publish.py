"""Publication: bundle from the frozen snapshot, REST sequence against a fake GitHub, guards, one attempt per task."""
import base64
import os
import copy
import json
import tempfile
import unittest
from pathlib import Path

from wf01 import publish
from wf01.core import Blocked, snapshot

BASE = "a" * 40
POLICY = {"branch_prefix": "wf01/"}


class FakeGitHub:
    """Just enough of the REST Git Data API; every call is recorded."""

    BASE_FILES = {"README.md": ("100644", "blob", "b" * 40), "frontend/nginx.conf": ("100644", "blob", "o" * 40)}

    def __init__(self, *, tree_extra=False, admin=False, protected=True, rules=("pull_request", "deletion", "non_fast_forward"), approvals=1, refs=(), tamper=False, bypass=False, app=False, perms=None):
        self.calls, self.blobs, self.refs, self.tamper = [], {}, set(refs), tamper
        self.admin, self.protected, self.rules, self.bypass, self.app, self.approvals = admin, protected, rules, bypass, app, approvals
        self.perms, self.tree_extra, self.new_files = perms, tree_extra, {}

    def __call__(self, method, path, body=None):
        self.calls.append((method, path))
        repo = "/repos/" + publish.REPO
        if (method, path) == ("GET", repo):
            if self.perms is not None:
                return 200, {"full_name": publish.REPO, "permissions": self.perms}
            return 200, ({"full_name": publish.REPO} if self.app else {"full_name": publish.REPO, "permissions": {"admin": self.admin, "push": True}})
        if path == repo + "/branches/main":
            return 200, {"protected": self.protected}
        if path == repo + "/rules/branches/main":
            return 200, [({"type": t, "parameters": {"required_approving_review_count": self.approvals}} if t == "pull_request" else {"type": t}) for t in self.rules]
        if path == repo + "/git/commits/" + BASE:
            return 200, {"tree": {"sha": "t" * 40}}
        if method == "GET" and path.startswith(repo + "/git/ref/heads/"):
            return (200, {}) if path.rsplit("heads/", 1)[1] in self.refs else (404, None)
        if path == repo + "/git/blobs":
            data = base64.b64decode(body["content"])
            sha = publish.blob_sha(data if not self.tamper else data + b"x")
            self.blobs[sha] = data
            return 201, {"sha": sha}
        if path == repo + "/git/trees":
            assert body["base_tree"] == "t" * 40
            self.new_files = dict(self.BASE_FILES, **{e["path"]: (e["mode"], "blob", e["sha"]) for e in body["tree"]})
            if self.tree_extra:
                self.new_files["scripts/extra.ps1"] = ("100644", "blob", "x" * 40)
            # like GitHub: only the root directory of the new tree, nested files show up as their top directory
            return 201, {"sha": "n" * 40, "tree": [{"path": "frontend", "mode": "040000", "type": "tree", "sha": "f" * 40}]}
        if method == "GET" and path.startswith(repo + "/git/trees/"):
            files = self.BASE_FILES if "/trees/" + "t" * 40 in path else self.new_files
            return 200, {"truncated": False, "tree": [{"path": "frontend", "mode": "040000", "type": "tree", "sha": "f" * 40}] +
                         [{"path": k, "mode": m, "type": ty, "sha": s} for k, (m, ty, s) in files.items()]}
        if path == repo + "/git/commits":
            assert body["parents"] == [BASE] and body["tree"] == "n" * 40
            return 201, {"sha": "c" * 40}
        if path == repo + "/git/refs":
            assert body["ref"].startswith("refs/heads/wf01/")
            return 201, {}
        if path == repo + "/pulls":
            assert body["base"] == "main" and body["head"].startswith("wf01/")
            return 201, {"number": 77, "html_url": f"https://github.com/{publish.REPO}/pull/77"}
        raise AssertionError((method, path))


def accepted_task(root):
    frozen = Path(root, "snap")
    (frozen / "frontend").mkdir(parents=True)
    (frozen / "frontend/nginx.conf").write_text("server {}\n")
    (frozen / "backend.py").write_text("untouched\n")
    sha, _ = snapshot(frozen, ["frontend/nginx.conf"])
    return {"stage": "owner_decision", "owner": {"verdict": "accepted", "reason": "ok"}, "tests": {"status": "PASS"},
            "technical": {"verdict": "PASS"}, "product": {"verdict": "PASS"}, "frozen_path": str(frozen),
            "changed_files": ["frontend/nginx.conf"], "code_sha256": sha, "run_id": "R-1",
            "registration": {"task_id": "t_1", "branch": "wf01/t_1"}}


class Publication(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.task = accepted_task(self.tmp.name)
        self.bundle = publish.make_bundle("t_1", self.task, POLICY, BASE)

    def test_bundle_is_the_frozen_snapshot_and_nothing_else(self):
        self.assertEqual([f["path"] for f in self.bundle["files"]], ["frontend/nginx.conf"])
        self.assertEqual(base64.b64decode(self.bundle["files"][0]["content"]), b"server {}\n")
        self.assertEqual(self.bundle["base_commit"], BASE)
        publish.check_bundle(self.bundle)

    def test_not_ready_tasks_are_refused(self):
        for edit in (lambda t: t.update(stage="product_review"), lambda t: t["owner"].update(verdict="rejected"),
                     lambda t: t["tests"].update(status="FAIL"), lambda t: t.update(product=None),
                     lambda t: t.update(publication={"status": "done"}),
                     lambda t: t["registration"].update(branch="main"), lambda t: t["registration"].update(branch="other/x"),
                     lambda t: t.update(code_sha256="0" * 64)):
            task = copy.deepcopy(self.task)
            edit(task)
            with self.subTest(), self.assertRaises(Blocked):
                publish.make_bundle("t_1", task, POLICY, BASE)
        (Path(self.task["frozen_path"]) / "frontend/nginx.conf").write_text("changed after the tests\n")
        with self.assertRaisesRegex(Blocked, "differs from the verified"):
            publish.make_bundle("t_1", self.task, POLICY, BASE)

    def test_sequence_creates_branch_and_pull_request_and_never_merges(self):
        gh = FakeGitHub()
        result = publish.publish(self.bundle, gh)
        publish.check_result(self.bundle, result)
        self.assertNotIn("PUT", [m for m, _ in gh.calls])                              # no merge call
        self.assertFalse([p for _, p in gh.calls if "/merge" in p])
        self.assertFalse([1 for m, p in gh.calls if p.endswith("/heads/main")])         # main is never touched
        self.assertEqual(sum(m == "POST" and p.endswith("/pulls") for m, p in gh.calls), 1)
        self.assertEqual(result["files"], {"frontend/nginx.conf": self.bundle["files"][0]["blob"]})
        self.assertEqual(gh.calls[0], ("GET", "/repos/example-org/example-repo"))                  # the guard comes first

    def test_guard_refuses_unprotected_main_and_a_token_that_can_bypass(self):
        for gh, text in ((FakeGitHub(protected=False), "not protected"), (FakeGitHub(rules=()), "not protected"),
                         (FakeGitHub(admin=True), "write access only"), (FakeGitHub(approvals=0), "approving review"),
                         (FakeGitHub(rules=("pull_request",)), "forbid deletion")):
            with self.subTest(text=text), self.assertRaisesRegex(Blocked, text):
                publish.publish(self.bundle, gh)
            self.assertFalse([1 for m, p in gh.calls if m != "GET"])                     # nothing was written

    def test_app_installation_has_no_permissions_field_and_still_passes_the_guard(self):
        publish.guard(FakeGitHub(app=True))

    def test_app_token_with_every_flag_false_passes_but_a_role_is_refused(self):
        # The real answer of GitHub to the installation token on 2026-12-16
        publish.guard(FakeGitHub(perms={"admin": False, "maintain": False, "push": False, "triage": False, "pull": False}))
        for flag in ("admin", "maintain"):
            with self.subTest(flag), self.assertRaisesRegex(Blocked, "write access only"):
                publish.guard(FakeGitHub(perms={"admin": False, "maintain": False, "push": True, flag: True}))

    def test_existing_branch_and_altered_bytes_are_refused(self):
        with self.assertRaisesRegex(Blocked, "already exists"):
            publish.publish(self.bundle, FakeGitHub(refs=("wf01/t_1",)))
        with self.assertRaisesRegex(Blocked, "differs from the verified"):
            publish.publish(self.bundle, FakeGitHub(tamper=True))
        with self.assertRaisesRegex(Blocked, "tree differs"):                           # a file that nobody sent
            publish.publish(self.bundle, FakeGitHub(tree_extra=True))

    def test_bundle_schema_and_digests(self):
        for edit in (lambda b: b.update(branch="main"), lambda b: b.update(repo="someone/else"),
                     lambda b: b.update(extra=1), lambda b: b["files"][0].update(sha256="0" * 64),
                     lambda b: b["files"][0].update(path="../x"), lambda b: b.update(files=[]),
                     lambda b: b.update(base_commit="main")):
            bundle = copy.deepcopy(self.bundle)
            edit(bundle)
            with self.subTest(), self.assertRaises(Blocked):
                publish.check_bundle(bundle)

    def test_result_must_match_the_bundle(self):
        result = publish.publish(self.bundle, FakeGitHub())
        for edit in (lambda r: r["files"].update({"frontend/nginx.conf": "1" * 40}),
                     lambda r: r.update(pull_url="https://example.com/pull/1"), lambda r: r.update(branch="wf01/other"),
                     lambda r: r.update(extra=1), lambda r: r.update(commit="bad")):
            changed = copy.deepcopy(result)
            edit(changed)
            with self.subTest(), self.assertRaises(Blocked):
                publish.check_result(self.bundle, changed)

    def test_service_writes_one_result_or_one_error_and_never_retries(self):
        directory = Path(self.tmp.name, "pub")
        directory.mkdir()
        (directory / "bundle.json").write_text(json.dumps(self.bundle))
        self.assertEqual(publish.run_service(directory, "token", FakeGitHub(protected=False)), 1)
        self.assertIn("not protected", json.loads((directory / "error.json").read_text())["error"])
        with self.assertRaisesRegex(Blocked, "already attempted"):
            publish.run_service(directory, "token", FakeGitHub())
        ok = Path(self.tmp.name, "pub2")
        ok.mkdir()
        (ok / "bundle.json").write_text(json.dumps(self.bundle))
        self.assertEqual(publish.run_service(ok, "token", FakeGitHub()), 0)
        publish.check_result(self.bundle, json.loads((ok / "result.json").read_text()))

    def test_token_is_only_sent_as_a_header(self):
        seen = []

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b"{}"

        def opener(request, timeout):
            seen.append((request.full_url, request.headers))
            return Response()

        publish.GitHub("SECRET-TOKEN", opener)("GET", "/repos/x")
        self.assertTrue(seen[0][0].startswith("https://api.github.com/"))
        self.assertNotIn("SECRET-TOKEN", seen[0][0])
        self.assertEqual(seen[0][1]["Authorization"], "Bearer SECRET-TOKEN")



class ControllerPath(unittest.TestCase):
    """The owner's command and the controller step, with the real state machine and a fake GitHub."""

    def setUp(self):
        from wf01 import core
        from wf01.core import StateStore, register
        from test_workflow import registration
        self.core, self.tmp = core, tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.task = accepted_task(root)
        reg = registration(root / "dev")
        reg.update(branch="wf01/t_1", task_id="t_1", input_version=BASE)
        self.store = StateStore(root / "state")
        state = {"tasks": {}, "messages": {}, "outbox": {}, "active": None, "receipts": {}, "policy": dict(POLICY, base_commit=BASE)}
        register(state, reg, trusted=True)
        state["tasks"]["t_1"].update({k: v for k, v in self.task.items() if k != "registration"})
        state["tasks"]["t_1"]["registration"] = dict(reg, task_id="t_1", branch="wf01/t_1")
        with self.store.locked() as saved:
            saved.update(state)
        self.cfg = {"publish_dir": str(root / "publish"), "slice": {"upstream": BASE, "baseline": BASE}}
        Path(self.cfg["publish_dir"]).mkdir()
        os.chmod(self.cfg["publish_dir"], 0o2770)               # as tmpfiles.d makes /var/lib/sz-wf01/publish: setgid, group of the publisher

    def command(self, **change):
        doc = {"protocol": "sz-owner-v1", "command": "publish", "task_id": "t_1", "run_id": "R-1", "args": {},
               "nonce": "publish-" + "p" * 24, "expires_at": "2099-01-01T00:00:00+00:00", "signature": "x"}
        return dict(doc, **change)

    def test_command_schema_and_stage(self):
        from wf01 import policy
        for change in (dict(run_id=None), dict(args={"branch": "main"})):
            doc = self.command(**change)
            if change.get("run_id", 1) is None:
                del doc["run_id"]
            with self.subTest(change=change), self.assertRaises(Blocked):
                policy.verify_owner_command(doc, "/nonexistent")
        with self.store.locked() as state:
            self.core.record_owner_command(state, self.command())
            self.assertEqual(state["tasks"]["t_1"]["publish_requested"], "R-1")
            with self.assertRaisesRegex(Blocked, "replay"):
                self.core.record_owner_command(state, self.command())
            with self.assertRaisesRegex(Blocked, "publish stage mismatch"):
                self.core.record_owner_command(state, self.command(nonce="publish-" + "q" * 24))
        with self.store.locked() as state:
            state["tasks"]["t_1"].pop("publish_requested")
            state["tasks"]["t_1"]["owner"] = {"verdict": "rejected", "reason": "no"}
            with self.assertRaisesRegex(Blocked, "publish stage mismatch"):
                self.core.record_owner_command(state, self.command(nonce="publish-" + "r" * 24))

    def run_step(self, github):
        directory = Path(self.cfg["publish_dir"]) / "t_1"

        def unit(action, name):
            self.assertEqual((action, name), ("start", "sz-wf01-publish@t_1.service"))
            publish.run_service(directory, "token", github)

        with self.store.locked() as state:
            self.core.record_owner_command(state, self.command())
        return publish.controller_step(self.store, self.cfg, "t_1", unit, sleep=lambda s: None)

    def test_directory_is_writable_by_the_publisher_group_under_the_controller_umask(self):
        import os
        old = os.umask(0o027)                                   # the umask of the controller unit
        self.addCleanup(os.umask, old)
        directory = Path(self.cfg["publish_dir"]) / "t_1"
        seen = []

        def unit(action, name):
            seen.append(directory.stat().st_mode & 0o7770)
            publish.run_service(directory, "token", FakeGitHub())

        with self.store.locked() as state:
            self.core.record_owner_command(state, self.command())
        publish.controller_step(self.store, self.cfg, "t_1", unit, sleep=lambda s: None)
        self.assertEqual(seen, [0o2770])

    def test_failed_publication_can_be_repeated_on_the_same_accepted_code_only_twice(self):
        directory = Path(self.cfg["publish_dir"]) / "t_1"
        with self.store.locked() as state:
            self.core.record_owner_command(state, self.command())
        ticks = iter(range(0, 10_000, 100))
        first = publish.controller_step(self.store, self.cfg, "t_1", lambda *a: None, clock=lambda: next(ticks), sleep=lambda s: None)
        self.assertEqual(first["status"], "failed")
        with self.store.locked() as state:                      # the same command again is a replay
            with self.assertRaisesRegex(Blocked, "replay"):
                self.core.record_owner_command(state, self.command())
        with self.store.locked() as state:
            self.core.record_owner_command(state, self.command(nonce="publish-" + "s" * 24))
            task = state["tasks"]["t_1"]
            self.assertTrue(task["publication_retry"] and "publication" not in task)
            self.assertEqual(task["publication_attempts"], [first])
        started = []

        def unit(action, name):
            started.append(name)
            publish.run_service(directory, "token", FakeGitHub())

        outcome = publish.controller_step(self.store, self.cfg, "t_1", unit, sleep=lambda s: None)
        self.assertEqual((outcome["status"], started), ("published", ["sz-wf01-publish@t_1.service"]))
        self.assertEqual(directory.stat().st_mode & 0o7777, 0o2770)
        with self.store.locked() as state:                      # a published task cannot be published again
            with self.assertRaisesRegex(Blocked, "publish stage mismatch"):
                self.core.record_owner_command(state, self.command(nonce="publish-" + "t" * 24))

    def test_directory_that_the_publisher_group_cannot_use_is_refused_before_the_unit_starts(self):
        directory = Path(self.cfg["publish_dir"]) / "t_1"
        directory.mkdir(mode=0o750)                             # what the controller left behind before the fix
        os.chmod(directory, 0o750)
        with self.store.locked() as state:
            self.core.record_owner_command(state, self.command())
        with self.assertRaisesRegex(Blocked, "not writable by the publisher group"):
            publish.controller_step(self.store, self.cfg, "t_1", lambda *a: self.fail("unit started"), sleep=lambda s: None)
        with self.store.locked() as state:                      # no attempt was spent: the request stays open
            task = state["tasks"]["t_1"]
            self.assertTrue(task["publish_requested"] and "publication" not in task)
        os.chmod(directory, 0o2770)                             # the repair by root
        publish.controller_step(self.store, self.cfg, "t_1", lambda action, name: publish.run_service(directory, "token", FakeGitHub()), sleep=lambda s: None)
        with self.store.locked() as state:
            self.assertEqual(state["tasks"]["t_1"]["publication"]["status"], "published")

    def test_chmod_by_a_non_member_would_drop_setgid_so_the_code_does_not_use_it(self):
        self.assertNotIn("os.chmod(directory", Path(publish.__file__).read_text())

    def test_answer_files_are_readable_by_the_controller_under_the_publisher_umask(self):
        old = os.umask(0o027)                                   # the umask of the publisher unit
        self.addCleanup(os.umask, old)
        directory = Path(self.cfg["publish_dir"]) / "t_1"
        self.run_step(FakeGitHub(protected=False))
        self.assertEqual((directory / "error.json").stat().st_mode & 0o777, 0o644)

    def test_an_unreadable_answer_is_recorded_as_a_failure_not_a_loop(self):
        directory = Path(self.cfg["publish_dir"]) / "t_1"

        def unit(action, name):
            publish.run_service(directory, "token", FakeGitHub(protected=False))
            os.chmod(directory / "error.json", 0)

        with self.store.locked() as state:
            self.core.record_owner_command(state, self.command())
        outcome = publish.controller_step(self.store, self.cfg, "t_1", unit, sleep=lambda s: None)
        self.assertEqual(outcome, {"status": "failed", "error": "publisher answer unreadable"})
        os.chmod(directory / "error.json", 0o644)

    def test_a_retry_removes_the_old_answer_and_rebuilds_the_bundle(self):
        directory = Path(self.cfg["publish_dir"]) / "t_1"
        with self.store.locked() as state:
            self.core.record_owner_command(state, self.command())
        publish.controller_step(self.store, self.cfg, "t_1", lambda a, n: publish.run_service(directory, "token", FakeGitHub(approvals=0)), sleep=lambda s: None)
        self.assertTrue((directory / "error.json").exists())
        with self.store.locked() as state:
            self.core.record_owner_command(state, self.command(nonce="publish-" + "u" * 24))
        outcome = publish.controller_step(self.store, self.cfg, "t_1", lambda a, n: publish.run_service(directory, "token", FakeGitHub()), sleep=lambda s: None)
        self.assertEqual(outcome["status"], "published")
        self.assertFalse((directory / "error.json").exists())

    def test_retries_are_limited(self):
        with self.store.locked() as state:
            task = state["tasks"]["t_1"]
            task["publication"] = {"status": "failed", "error": "x"}
            task["publication_attempts"] = [{"status": "failed"}] * 4
            task["publish_requested"] = "R-1"
            with self.assertRaisesRegex(Blocked, "retries exhausted"):
                self.core.record_owner_command(state, self.command())

    def test_published_result_is_recorded_once(self):
        outcome = self.run_step(FakeGitHub())
        self.assertEqual(outcome["status"], "published")
        self.assertTrue(outcome["pull_url"].endswith("/pull/77"))
        with self.store.locked() as state:
            self.assertEqual(state["tasks"]["t_1"]["publication"], outcome)
        self.assertIsNone(publish.controller_step(self.store, self.cfg, "t_1", lambda *a: self.fail("second start"),
                                                  sleep=lambda s: None))

    def test_refusal_by_the_publisher_is_recorded_not_hidden(self):
        outcome = self.run_step(FakeGitHub(protected=False))
        self.assertEqual(outcome["status"], "failed")
        self.assertIn("not protected", outcome["error"])

    def test_publisher_that_never_answers_is_recorded(self):
        with self.store.locked() as state:
            self.core.record_owner_command(state, self.command())
        ticks = iter(range(0, 10_000, 100))
        outcome = publish.controller_step(self.store, self.cfg, "t_1", lambda *a: None, clock=lambda: next(ticks), sleep=lambda s: None)
        self.assertEqual(outcome["status"], "failed")
        self.assertIn("no answer", outcome["error"])

    def test_bundle_of_a_task_that_changed_is_a_recorded_failure(self):
        with self.store.locked() as state:
            self.core.record_owner_command(state, self.command())
            state["tasks"]["t_1"]["code_sha256"] = "0" * 64
        outcome = publish.controller_step(self.store, self.cfg, "t_1", lambda *a: self.fail("started"), sleep=lambda s: None)
        self.assertEqual(outcome["status"], "failed")


if __name__ == "__main__":
    unittest.main()

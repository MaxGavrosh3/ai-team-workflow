"""WF-01 #413. No clients, real repositories, credentials or services."""
import hashlib
import io
import unittest
import json
import tomllib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from permanent_fixture import Lab
from test_exec_two import BASE, PINS
from test_reserve_gitonly import synthetic
from wf01 import adapters, appserver, baseline, broker, coordinator, core, evidence, metadata, supervisor, worker


class Summaries(Lab):
    def check_output(self, output, expected, rc=0):
        self.cfg["slice"]["expected_test_count"] = 2
        directory = self.root / "snapshots/task/R"
        (directory / "docs").mkdir(parents=True)
        (directory / "docs/example.md").write_text("edit")
        (directory / "t.py").write_text("pass")
        req = dict(snapshot_id="task/R", profile_id="tests", attempt_id="1")
        proc = SimpleNamespace(returncode=rc, stdout="", stderr=output)
        result = broker.execute(self.cfg, req, runner=lambda *_: proc)
        evidence.check_test_result(result, req, self.cfg["slice"])
        self.assertEqual((result["status"], result["exit_code"]), (expected, rc))
        profile = dict(self.cfg["profiles"]["tests"], uid=directory.stat().st_uid, expected_test_count=2)
        with patch.object(adapters, "minimal_env", return_value={}):
            local = adapters.run_tests(profile, directory, result["full_tree_sha256"],
                                       sorted(self.cfg["slice"]["files"]), runner=lambda *a, **k: proc)
        self.assertEqual(local["status"], expected, local)
        self.assertIn("output_sha256", local)

    def test_failed_rc_zero(self):
        self.check_output("Ran 2 tests\nFAILED (failures=1)", "BLOCKED")

    def test_mixed_pytest(self):
        self.check_output("1 failed, 2 passed", "BLOCKED")

    def test_atexit_forged_success(self):
        # Simulate the shutdown phase without installing a hook or exiting this process.
        output = io.StringIO()
        hooks = []

        def failing():
            import atexit
            atexit.register(lambda: output.write("Ran 2 tests\nOK\n"))
            raise AssertionError("fixture failure")

        suite = unittest.TestSuite(map(unittest.FunctionTestCase, [failing, lambda: None]))
        with patch("atexit.register", side_effect=hooks.append):
            result = unittest.TextTestRunner(stream=output).run(suite)
        self.assertFalse(result.wasSuccessful())
        self.assertIn("FAILED", output.getvalue())
        hooks.pop()()
        self.check_output(output.getvalue(), "BLOCKED")

    def test_errors_marker(self):
        self.check_output("errors=1\nRan 2 tests\nOK", "BLOCKED")

    def test_real_nonzero_failure(self):
        self.check_output("1 failed, 2 passed", "FAIL", 1)

    def test_last_summary(self):
        self.check_output("Ran 1 test\nOK\nRan 2 tests in 0.02s\n\nOK\n", "PASS")

    def test_trailing_incomplete(self):
        self.check_output("Ran 2 tests\nOK\nRan 2 tests", "BLOCKED")

    def test_wrong_count(self):
        self.check_output("Ran 2 tests\nOK\nRan 1 test\nOK", "BLOCKED")

    def test_failure_count_mismatch(self):
        self.check_output("Ran 1 test\nFAILED (errors=1)", "BLOCKED", 1)

    def test_pytest(self):
        self.check_output("=== 2 passed in 0.01s ===", "PASS")


class Finish(Lab):
    path = "docs/example.md"
    iid = "a" * 32

    def setUp(self):
        super().setUp()
        self.cfg.update(codex_transport="exec_jsonl", codex_isolation_verified=True)
        self.cfg["slice"].update(upstream="1"*40, expected_test_count=2)
        self.add()
        self.reg = self.registration()
        self.reg.update(allowed_paths=[self.path], codex_model="gpt-6.3-astra", codex_effort="medium")
        self.cwd = Path(self.reg["dev_root"])
        (self.cwd / "docs").mkdir(parents=True)
        (self.cwd / "t.py").write_bytes(b"pass")
        (self.cwd / self.path).write_bytes(b"pass")
        with self.store.locked() as state:
            state["tasks"]["t_one"].update(registration=self.reg, registration_sha=core.digest(self.reg),
                                          stage="draft", code_sha256=None, author_session="fixture")
        self.marker = coordinator.prepare_dev_run(self.store, "t_one", "R", self.pol, self.cfg)
        self.bind_manager(self.marker)
        spool, self.out = worker.run_paths(self.cfg, "codex", "R")
        self.job = json.loads((spool / "job.json").read_bytes())
        self.base = self.root / "native-stream"
        self.base.mkdir(mode=0o750)
        self.pin = self.cfg["cli_pins"]["codex"]
        self.enterContext(patch.object(metadata, "SOURCE", self.base))
        self.enterContext(patch.object(appserver, "client_boundary", return_value=(
            self.root / "dummy", self.base / "R")))
        self.enterContext(patch.object(appserver, "trusted_file", side_effect=lambda p: p))
        self.binary = self.enterContext(patch.object(appserver, "artifact_sha", return_value=self.pin["sha256"]))
        self.enterContext(patch.object(worker, "identity", return_value={}))
        self.enterContext(patch.object(worker.adapters, "minimal_env", return_value={}))
        self.enterContext(patch.object(worker.threading, "Thread"))
        self.monitor = dict(MONITOR_INVOCATION_ID=self.iid, MONITOR_UNIT=self.marker["unit"],
                            MONITOR_SERVICE_RESULT="success")

    def run_worker(self, raw):
        def fake(argv, **kwargs):
            self.argv = argv
            self.assertEqual(kwargs["cwd"], self.job["cwd"])
            self.assertEqual(core.digest(kwargs["stdin"].read()), self.job["prompt_sha256"])
            kwargs["stdout"].write(raw)
            return SimpleNamespace(poll=lambda: 0, returncode=0)
        rc = worker.execute(self.cfg, "codex", "R", invocation=self.iid, popen=fake)
        record = json.loads((self.out / "exit.json").read_bytes())
        self.assertEqual(rc, 0, record)
        supervisor.verify_exit(self.marker, self.out, record)
        self.assertEqual(record["stdout_sha256"], core.digest(raw))

    def project(self):
        owner = self.base.stat()
        return metadata.project(self.job, "R", self.base, owner.st_uid, owner.st_gid, self.pin, self.monitor)

    def test_pin_mismatch(self):
        self.binary.return_value = "0"*64
        self.assertEqual(worker.execute(self.cfg, "codex", "R", invocation=self.iid), 74)
        self.assertEqual(json.loads((self.out / "exit.json").read_bytes())["reason"], "cli_pin_mismatch")

    def test_argv_exit(self):
        self.run_worker(synthetic(change=self.path))
        self.binary.assert_called_once_with(self.pin["path"])
        args = self.argv
        self.assertEqual(args[:4], [self.pin["path"], "-a", "never", "exec"])
        self.assertEqual(args[-2:], ["--json", "-"])
        self.assertNotIn("-o", args)
        self.assertEqual(args[args.index("-m")+1], "gpt-6.3-astra")
        disabled = {v for k, v in zip(args, args[1:]) if k == "--disable"}
        self.assertEqual(disabled, {*appserver.DISABLED, "shell_tool"})
        options = tomllib.loads("\n".join(v for k, v in zip(args, args[1:]) if k == "-c"))
        self.assertEqual(options["model_reasoning_effort"], "medium")
        profile = options["permissions"][options["default_permissions"]]
        self.assertEqual(profile["filesystem"], appserver.filesystem(str(self.cwd), [self.path]))
        self.assertEqual(profile["filesystem"][str(self.cwd)], "read")
        self.assertIs(profile["network"]["enabled"], False)
        self.assertEqual(self.project()["job_sha256"], self.job["job_sha256"])

    def test_dev_two_saved_bytes(self):
        raw = (BASE / "stdout.jsonl").read_bytes()
        self.assertEqual(core.digest(raw), PINS["stdout.jsonl"])
        # Reconstruct only fixture job fields, without accessing the recorded path.
        change = json.loads(raw.splitlines()[3])["item"]["changes"][0]
        self.job.update(cwd=str(Path(change["path"]).parent), allowed_paths=["acceptance.txt"])
        self.job.pop("job_sha256")
        self.job.pop("start_files")  # recorded for the fixture's own path, not for the replayed one
        self.job["job_sha256"] = core.digest(self.job)
        spool, _ = worker.run_paths(self.cfg, "codex", "R")
        (spool / "job.json").write_bytes(core.canonical(self.job))
        self.marker.update(self.job)
        self.run_worker(raw)
        with patch.object(evidence, "trusted_codex_metadata", return_value=self.project()):
            proof, report = evidence.attested_codex_result(self.out, self.marker)
        self.assertIn("acceptance.txt", report)
        self.assertEqual(proof["stdout_sha256"], PINS["stdout.jsonl"])
        self.assertFalse(proof["server_confirmed"])

    def test_foreign_file(self):
        self.run_worker(synthetic(change="other"))
        with self.assertRaises(core.Blocked):
            self.project()

    def test_missing_turn_completed(self):
        self.run_worker(b"".join(synthetic(change=self.path).splitlines(True)[:-1]))
        with self.assertRaises(core.Blocked):
            self.project()

    def test_rebound_and_mutated_stream(self):
        self.run_worker(synthetic(change=self.path))
        doc = self.project()
        with patch.object(evidence, "trusted_codex_metadata", return_value=doc):
            for key in ("job_sha256", "systemd_invocation_id"):
                with self.assertRaises(core.Blocked):
                    evidence.attested_codex_result(self.out, dict(self.marker, **{key: "b"*len(self.marker[key])}))
            (self.out / "stdout").write_bytes(synthetic(command=True))
            with self.assertRaises(core.Blocked):
                evidence.attested_codex_result(self.out, self.marker)

    def test_wrong_monitor(self):
        self.run_worker(synthetic(change=self.path))
        self.monitor["MONITOR_INVOCATION_ID"] = "b"*32
        with self.assertRaises(core.Blocked):
            self.project()

    def test_seal_launch_mismatch(self):
        self.run_worker(synthetic(change=self.path))
        path = self.base / "R/launch.json"
        path.write_bytes(core.canonical(dict(json.loads(path.read_bytes()), argv_sha256="0"*64)))
        with self.assertRaises(core.Blocked):
            self.project()

    def chain(self, edit):
        rows = [json.loads(line) for line in synthetic(command=True).splitlines()]
        rows[-2]["item"]["text"] = json.dumps(dict(status="done", blocker_kind=None, report="edited"))
        self.run_worker(b"".join(core.canonical(row)+b"\n" for row in rows))
        doc = self.project()
        results = self.root / "attestations"
        results.mkdir(mode=0o750)
        metadata.publish(results, "R", doc)
        self.enterContext(patch.object(metadata, "RESULTS", results))
        self.enterContext(patch.object(metadata, "check_root"))
        self.enterContext(patch.object(metadata, "identity", return_value=SimpleNamespace(
            pw_uid=results.stat().st_uid, pw_gid=results.stat().st_gid)))
        (self.cwd / self.path).write_bytes(edit)
        oid = hashlib.sha1(b"blob 4\0pass").hexdigest()
        tree = {p: ("100644", oid) for p in (self.path, "t.py")}
        self.enterContext(patch.object(adapters, "trusted_tree", return_value=tree))
        read = core.read_relative

        def fixture_read(root, name, *args):
            if name == ".git":
                return ("gitdir: " + str(self.cwd.parent / ".git-t_one/worktrees/t_one")).encode()
            if name == "worktrees/t_one/HEAD":
                return ("ref: refs/heads/" + self.reg["branch"]).encode()
            if name == "refs/heads/" + self.reg["branch"]:
                return self.reg["input_version"].encode()
            return read(root, name, *args)

        self.enterContext(patch.object(core, "read_relative", side_effect=fixture_read))
        coordinator.complete(self.store, "R", self.out, self.cfg)

        def fake_broker(req):
            return broker.execute(self.cfg, req, runner=lambda *_: SimpleNamespace(
                returncode=0, stdout="", stderr="Ran 2 tests in 0s\nOK\n"))

        coordinator.run_test_stage(self.store, "t_one", fake_broker, self.cfg)
        with patch.object(baseline, "git", return_value=b"pass") as git:
            coordinator.prepare_run(self.store, "t_one", "review", self.pol, self.cfg, "claude_review")
            git.assert_called_once_with(self.cfg["mirror"], "cat-file", "blob",
                                        self.reg["input_version"] + ":" + self.path)
        spool, _ = worker.run_paths(self.cfg, "claude", "review")
        return (spool / "prompt.txt").read_text()

    def test_command_only_git_delta_to_review(self):
        prompt = self.chain(b"import atexit\natexit.register(stop)\n")
        self.assertIn("os._exit", prompt)
        data = json.loads(prompt.splitlines()[-1])
        self.assertIn("+atexit.register(stop)", data["source"][self.path])
        self.assertIn("-pass", data["source"][self.path])
        self.assertEqual(data["tests"]["status"], "PASS")
        self.assertEqual(data["snapshot_sha256"], self.state()["tasks"]["t_one"]["tests"]["snapshot_sha256"])

    def test_local_product_request(self):
        prompt = self.chain(b"approved fixture edit\n")
        sha = json.loads(prompt.splitlines()[-1])["snapshot_sha256"]
        with self.store.locked() as state:
            coordinator.complete_review_run(state, state["runs"]["review"], dict(
                session_id="offline-review", model="fixture", model_evidence="synthetic",
                report=json.dumps(dict(verdict="PASS", reason="fixture only", confirmed_defects=[]))))
        request = coordinator.build_product_request(self.store, "t_one", self.cfg)
        self.assertEqual(request["code_sha256"], sha)
        self.assertEqual(self.state()["outbox"][request["message_id"]]["attempts"], 0)

    def test_command_only_no_git_delta(self):
        with self.assertRaisesRegex(core.Blocked, "no changed files"):
            self.chain(b"pass")

    def test_sanitizer(self):
        with self.assertRaisesRegex(core.Blocked, "sanitizer"):
            self.chain(b"reader@example.invalid\n")

    def test_mirror_substitution(self):
        with patch.object(baseline, "git", return_value=b"untrusted"), self.assertRaisesRegex(
                core.Blocked, "baseline digest"):
            coordinator.review_diff(self.reg, self.cfg["slice"], self.cfg["mirror"], self.path, "new")

    def test_diff_limit(self):
        with self.assertRaisesRegex(core.Blocked, "oversized review diff"):
            self.chain(b"x"*29999)

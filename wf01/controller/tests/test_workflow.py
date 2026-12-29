import base64
import json
import tempfile
import subprocess
import unittest
from isolation import IsolatedExternalTest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from wf01 import adapters, bridge
from wf01.core import (Blocked, StateStore, accept_product, digest, finish_development,
                       product_request, record_review, record_tests, register, snapshot,
                       start, stop, validate_request)
from wf01.gate import verify_approval


def registration(root, task="t_test"):
    return {"protocol": "sz-task-v1", "message_id": "SZ-TEST-1", "task_id": task,
            "spec_sha256": digest(b"Implement task"), "requirements": "Implement task", "acceptance_criteria": ["works"],
            "allowed_paths": ["code.py"], "branch": "patch001-test", "input_version": "b" * 40,
            "dev_root": str(root), "owner_scope_receipt": "owner-approved-scope",
            "codex_model": "gpt-6-sol", "codex_model_verified": True, "hermes_effort": "low",
            "limits": {"developer_seconds": 60, "review_seconds": 60, "max_rework": 2},
            "test_profile": {"image_id": adapters.IMAGE, "command": ["python", "-m", "unittest"],
                             "dependencies": ["Python", "unittest"], "required_tests": ["test_code.py"],
                             "uid": 1000, "memory": "512m", "cpus": "1", "timeout_seconds": 60,
                             "operator_verified": True}}


def worker(status="done"):
    return {"exit_code": 0, "turn_completed": True, "is_error": False, "report": "Report",
            "model": "gpt-6-sol", "reasoning": "medium", "usage": {"tokens": 10},
            "status": status, "blocker_kind": "test_environment" if status != "done" else None}


class WorkflowTest(IsolatedExternalTest):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "code.py").write_text("result = 1\n")
        (self.root / "test_code.py").write_text("import unittest\n")
        self.reg = registration(self.root)
        self.sha, _ = snapshot(self.root, ["code.py"])

    def state(self):
        return {"tasks": {}, "messages": {}, "outbox": {}, "active": None, "receipts": {}}

    def started(self):
        state = self.state()
        register(state, self.reg, trusted=True)
        start(state, "t_test", "2")
        return state

    def finished(self, status="done"):
        state = self.started()
        finish_development(state, "t_test", "2", worker(status), self.sha, ["code.py"])
        return state

    def test_request_draft_dedup_and_conflict(self):
        message = {"protocol": "sz-task-v1", "type": "task_request", "message_id": "SZ-TEST-1",
                   "task_id": "t_test", "spec_sha256": digest(b"Implement task"), "registration_sha256": digest(self.reg),
                   "registration": self.reg}
        validate_request(message)
        state = self.state()
        self.assertEqual(register(state, self.reg)["stage"], "blocked")
        self.assertEqual(register(state, self.reg)["stage"], "blocked")
        self.assertEqual(len(state["outbox"]), 3)
        self.assertEqual(len([v for v in state["outbox"].values() if v["kind"] == "issue_status"]), 1)
        bad = dict(self.reg, requirements="changed")
        with self.assertRaises(Blocked):
            register(state, bad)

    def test_single_executor_and_recovery(self):
        state = self.started()
        with self.assertRaises(Blocked):
            start(state, "t_test", "2")
        store = StateStore(self.root / "state")
        with store.locked() as durable:
            durable.update(state)
        with store.locked() as restored:
            self.assertEqual(restored["active"], ["t_test", "2"])
            with self.assertRaises(Blocked):
                start(restored, "t_test", "3")

    def test_blocked_or_needs_input_worker_is_not_finished_development(self):
        for status in ("blocked", "needs_input"):
            state = self.started()
            with self.assertRaises(Blocked):
                finish_development(state, "t_test", "2", worker(status), self.sha, ["code.py"])
            self.assertEqual(state["tasks"]["t_test"]["stage"], "developer")

    def test_blocked_tests_keep_review_from_passing(self):
        state = self.finished()
        self.assertEqual(state["tasks"]["t_test"]["stage"], "development_finished")
        record_tests(state, "t_test", "2", self.sha,
                     {"status": "BLOCKED", "snapshot_sha256": self.sha, "reason": "pytest unavailable"})
        self.assertEqual(state["tasks"]["t_test"]["stage"], "tests_blocked")
        record_review(state, "t_test", "2", self.sha,
                      {"verdict": "PASS", "snapshot_sha256": self.sha, "reason": "looks good"})
        self.assertEqual(state["tasks"]["t_test"]["technical"]["verdict"], "BLOCKED")
        self.assertEqual(state["tasks"]["t_test"]["stage"], "owner_decision")

    def test_no_artifact_and_tamper(self):
        (self.root / "code.py").unlink()
        with self.assertRaises(Blocked):
            snapshot(self.root, ["code.py"])
        state = self.finished()
        with self.assertRaises(Blocked):
            record_tests(state, "t_test", "2", "f" * 64,
                         {"status": "PASS", "snapshot_sha256": "f" * 64})

    def test_worker_refusal_and_ambiguous_result(self):
        state = self.started()
        bad = worker()
        bad["exit_code"] = 1
        with self.assertRaises(Blocked):
            finish_development(state, "t_test", "2", bad, self.sha, ["code.py"])
        stop(state, "t_test", "2", "worker failed")
        self.assertEqual(state["tasks"]["t_test"]["stage"], "owner_decision")

    def test_two_reworks_max(self):
        state = self.finished()
        for attempt in range(3):
            run = str(attempt + 2)
            record_tests(state, "t_test", run, self.sha,
                         {"status": "PASS", "snapshot_sha256": self.sha})
            record_review(state, "t_test", run, self.sha,
                          {"verdict": "FAIL", "snapshot_sha256": self.sha,
                           "reason": "confirmed defect", "confirmed_defects": [
                               {"path": "code.py", "criterion": "works", "evidence": "failing condition"}]})
            if attempt < 2:
                self.assertEqual(state["tasks"]["t_test"]["stage"], "rework")
                start(state, "t_test", str(attempt + 3))
                (self.root / "code.py").write_text(f"result = {attempt + 2}\n")
                self.sha, _ = snapshot(self.root, ["code.py"])
                finish_development(state, "t_test", str(attempt + 3), worker(), self.sha, ["code.py"])
        self.assertEqual(state["tasks"]["t_test"]["rework_count"], 2)
        self.assertEqual(state["tasks"]["t_test"]["stage"], "owner_decision")

    def test_product_reply_correlates_once(self):
        state = self.finished()
        record_tests(state, "t_test", "2", self.sha, {"status": "PASS", "snapshot_sha256": self.sha})
        record_review(state, "t_test", "2", self.sha,
                      {"verdict": "PASS", "snapshot_sha256": self.sha, "reason": "all checks pass"})
        request = product_request(self.reg, "2", self.sha, state["tasks"]["t_test"]["technical"],
                                  {"snapshot_sha256": self.sha, "sanitized_source": "result = 1"}, ["code.py"])
        state["tasks"]["t_test"]["request"] = request
        payload = {"task_id": "t_test", "run_id": "2", "code_sha256": self.sha,
                   "verdict": "PASS", "reason": "accepted"}
        message = {"protocol": "sz-handoff-v1", "sender": "chatgpt", "recipient": "hermes",
                   "type": "knowledge_draft", "message_id": "SZ-PROD-" + request["message_id"],
                   "payload": json.dumps(payload)}
        accept_product(state, "t_test", message)
        self.assertEqual(state["tasks"]["t_test"]["stage"], "owner_decision")
        self.assertIs(accept_product(state, "t_test", message), state["tasks"]["t_test"])

    def test_docker_limits_and_missing_tests(self):
        command = adapters.docker_test_command(self.reg["test_profile"], self.root)
        self.assertIn("--network=none", command)
        self.assertIn("--read-only", command)
        self.assertIn("--user", command)
        (self.root / "test_code.py").unlink()
        result = adapters.run_tests(self.reg["test_profile"], self.root, self.sha, ["code.py"])
        self.assertEqual(result["status"], "BLOCKED")

    def test_test_runner_permission_and_fake_cli(self):
        def fake(argv, **kwargs):
            self.assertIn("--network=none", argv)
            return SimpleNamespace(returncode=1, stdout="", stderr="PermissionError: /review/pytest.toml")
        result = adapters.run_tests(self.reg["test_profile"], self.root, self.sha, ["code.py"], runner=fake)
        self.assertEqual(result["status"], "BLOCKED")
        events = '\n'.join([
            json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps({
                "status": "blocked", "blocker_kind": "test_environment", "report": "Missing pytest"})}}),
            json.dumps({"type": "turn.completed", "usage": {"input_tokens": 1}})])
        self.assertTrue(adapters.parse_codex_events(events)["turn_completed"])
        with self.assertRaises(Blocked):
            adapters.parse_codex_events(events.replace("turn.completed", "turn.failed"))

    def test_long_run_progress_fake_cli(self):
        from wf01.supervisor import classify
        prev = {"seq": 1, "stdout_bytes": 4}
        for tick in (120, 600, 86400):
            obs = {"unit_state":"active", "identity":True, "at_epoch":tick,
                   "seq":tick, "stdout_bytes":4}
            self.assertEqual(classify(prev, obs), "idle_silent")
        self.assertEqual(classify(prev, dict(obs, stdout_bytes=5)), "progress")

    def test_issue_repeat_and_no_authority_from_comment(self):
        message = {"protocol": "sz-task-v1", "type": "task_request", "message_id": "SZ-TEST-1",
                   "task_id": "t_test", "spec_sha256": digest(b"Implement task"),
                   "registration_sha256": digest(self.reg), "registration": self.reg}
        comments = [{"body": json.dumps(message), "author": {"login": "shared-login"}}]
        state_dir = self.root / "state"
        self.assertEqual(bridge.poll_issue(state_dir, comments=comments, lookup=lambda tid: {"id":tid}), [["t_test", "blocked"]])
        self.assertEqual(bridge.poll_issue(state_dir, comments=comments, lookup=lambda tid: {"id":tid}), [["t_test", "blocked"]])
        with StateStore(state_dir).locked() as state:
            self.assertEqual(len(state["tasks"]), 1)
            self.assertEqual(state["tasks"]["t_test"]["stage"], "blocked")

    def test_issue_outbox_uncertain_reconciles_exact_body(self):
        store = StateStore(self.root / "state")
        with store.locked() as state:
            state["outbox"]["SZ-PR-1"] = {"kind": "issue_ack", "body": '{"x":1}',
                                             "status": "pending", "attempts": 0}
        def fail(_):
            raise RuntimeError("network uncertain")
        self.assertEqual(bridge.flush_issue(store.directory, comments=[], reply=fail), [])
        self.assertEqual(bridge.flush_issue(store.directory, comments=[], reply=lambda _: None), [])
        self.assertEqual(bridge.flush_issue(store.directory, comments=[{"body": '{"x":1}'}], reply=lambda _: None), ["SZ-PR-1"])

    def test_notification_uncertain_not_resent(self):
        store = StateStore(self.root / "state")
        with store.locked() as state:
            register(state, self.reg)
        def fail(_):
            raise RuntimeError("network uncertain")
        self.assertIsNone(bridge.flush_telegram(store.directory, send=fail, now=10))
        with store.locked() as state:
            uncertain = [k for k, v in state["outbox"].items() if v["status"] == "sending" and v["kind"] == "registration"]
        self.assertEqual(len(uncertain), 1)
        bridge.flush_telegram(store.directory, send=lambda _: None, now=20)
        with store.locked() as state:
            self.assertEqual(state["outbox"][uncertain[0]]["status"], "sending")

    def test_approval_scope_replay_and_critical_action(self):
        key = self.root / "public.pem"
        key.write_text("dummy")
        payload = {"protocol": "sz-approval-v1", "task_id": "t_test", "action": "start",
                   "code_sha256": digest(self.reg), "scope": "owner-approved-scope",
                   "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
                   "nonce": "1234567890abcdef"}
        doc = {**payload, "signature": base64.b64encode(b"0" * 64).decode()}
        fake = lambda *_a, **_kw: SimpleNamespace(returncode=0)
        receipt = verify_approval(doc, public_key=key, state_dir=self.root / "state",
                                  task_id="t_test", action="start", code_sha256=digest(self.reg),
                                  scope="owner-approved-scope", verifier=fake)
        self.assertEqual(len(receipt), 64)
        with self.assertRaises(Blocked):
            verify_approval(doc, public_key=key, state_dir=self.root / "state",
                            task_id="t_test", action="start", code_sha256=digest(self.reg),
                            scope="owner-approved-scope", verifier=fake)
        with self.assertRaises(Blocked):
            verify_approval(doc, public_key=key, state_dir=self.root / "state",
                            task_id="t_test", action="deploy", code_sha256=digest(self.reg),
                            scope="owner-approved-scope", verifier=fake)


if __name__ == "__main__":
    unittest.main()

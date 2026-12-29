import json
import os
import socket
import subprocess
import tempfile
import threading
import unittest
import urllib.request
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from isolation import IsolatedExternalTest

from wf01 import adapters, bridge, gate
from wf01.coordinator import reconcile, coordinate_dev
from wf01.core import (Blocked, StateStore, digest, finish_development, product_request,
                       record_external_result, record_idea_review, record_owner_decision,
                       record_tests, record_review, register, register_gateway, start, start_idea, stop_idea,
                       snapshot)
from test_gateway import request
from test_workflow import registration, worker


class IsolatedTest(IsolatedExternalTest):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state")

    def state(self):
        return {"tasks": {}, "messages": {}, "outbox": {}, "active": None, "receipts": {}}

    def test_zero_tests_are_blocked(self):
        (self.root / "code.py").write_text("x=1")
        (self.root / "test_code.py").write_text("synthetic")
        reg = registration(self.root)
        sha, _ = snapshot(self.root, ["code.py"])
        for code, output in ((5, ""), (0, "Ran 0 tests"), (0, "no tests ran"), (0, "NO TESTS RAN")):
            result = adapters.run_tests(reg["test_profile"], self.root, sha, ["code.py"],
                                        runner=lambda *_a, **_kw: SimpleNamespace(returncode=code, stdout=output, stderr=""))
            self.assertEqual(result["status"], "BLOCKED")

    def test_unreadable_snapshot_blocks_before_docker(self):
        (self.root / "code.py").write_text("x=1")
        (self.root / "test_code.py").write_text("synthetic")
        sha, _ = snapshot(self.root, ["code.py"])
        (self.root / "test_code.py").chmod(0o600)
        result = adapters.run_tests(registration(self.root)["test_profile"], self.root, sha,
                                    ["code.py"], runner=self.denied)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("container UID", result["reason"])

    def test_freeze_umask_and_original_mode(self):
        root = self.root / "source"
        (root / "sub").mkdir(parents=True)
        (root / "sub" / "code.py").write_text("x=1")
        (root / "sub" / "code.py").chmod(0o600)
        reg = registration(root)
        old = os.umask(0o077)
        try:
            _, paths, _ = adapters.freeze_tree(reg, self.root / "frozen", ["sub/code.py"],
                runner=lambda *_a, **_kw: SimpleNamespace(returncode=0, stdout="sub/code.py\x00", stderr=""))
        finally:
            os.umask(old)
        self.assertEqual(paths, ["sub/code.py"])
        self.assertEqual((self.root / "frozen").stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.root / "frozen" / "sub").stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.root / "frozen" / "sub" / "code.py").stat().st_mode & 0o777, 0o644)
        self.assertEqual((root / "sub" / "code.py").stat().st_mode & 0o777, 0o600)

    def test_review_snapshot_tamper(self):
        file = self.root / "code.py"
        file.write_text("x=1")
        sha, _ = snapshot(self.root, ["code.py"])
        self.assertEqual(adapters.verify_frozen_snapshot(self.root, ["code.py"], sha), sha)
        file.write_text("x=2")
        with self.assertRaises(Blocked):
            adapters.verify_frozen_snapshot(self.root, ["code.py"], sha)

    def test_model_evidence_and_gate(self):
        for text in ('{"type":"turn.completed"}', '{bad',
                     '{"model":"other","reasoning_effort":"medium"}',
                     '{"model":"gpt-6-sol"}',
                     '{"model":"gpt-6-sol","reasoning_effort":"low"}',
                     '{"model":"gpt-6-sol","reasoning_effort":"medium"}\n{"model":"gpt-6.1-sol"}'):
            with self.assertRaises(Blocked):
                adapters.legacy_codex_fixture_profile(text, "gpt-6-sol")
        self.assertEqual(adapters.legacy_codex_fixture_profile('{"model":"gpt-6-sol","reasoning_effort":"medium","usage":{"tokens":2}}', "gpt-6-sol")["usage"], {"tokens": 2})

    def test_gateway_duplicate_conflict_stale_and_scope(self):
        state = self.state()
        a = request(task_id="t_one")
        register_gateway(state, a, "t_one")
        b = request("SZ-OTHER-1", task_id="t_one")
        b["source_chat"] = "new-chat"
        register_gateway(state, b, "t_one")
        self.assertEqual(len(state["tasks"]["t_one"]["versions"]), 1)
        self.assertEqual(state["duplicate_messages"][b["message_id"]], a["message_id"])
        with self.assertRaises(Blocked):
            register_gateway(state, request("SZ-DIFF-KIND", "development_spec", task_id="t_one"), "t_one")
        state["receipts"]["n"] = {"task_id": "t_one", "action": "develop_idea", "code_sha256": a["spec_sha256"], "receipt": "x", "scope": "wrong"}
        with self.assertRaises(Blocked):
            start_idea(state, "t_one", "r1", a["spec_sha256"], "x")
        state["receipts"]["n"]["scope"] = "example:" + a["work_key"]
        start_idea(state, "t_one", "r1", a["spec_sha256"], "x")
        add = request("SZ-ADD-1", "clarification", task_id="t_one", specification="new", parent=a["message_id"])
        register_gateway(state, add, "t_one")
        self.assertEqual(state["tasks"]["t_one"]["stale_version"]["run_spec_sha256"], a["spec_sha256"])

    def test_create_uncertain_does_not_repeat(self):
        msg = request()
        calls = []
        def create(*_args):
            calls.append(1)
            raise OSError("uncertain")
        for _ in range(2):
            bridge.poll_issue(self.store.directory, comments=[{"body": json.dumps(msg)}], create=create, lookup=lambda tid: {"id":tid})
        self.assertEqual(calls, [1])
        with self.store.locked() as state:
            self.assertIn(msg["work_key"], state["pending_create"])

    def test_issue_retry_after_reconcile_window(self):
        with self.store.locked() as state:
            state["outbox"]["x"] = {"kind": "issue_ack", "body": "{}", "status": "pending", "attempts": 0}
        calls = []
        self.assertEqual(bridge.flush_issue(self.store.directory, comments=[], reply=lambda body: calls.append(body), now=10), ["x"])
        with self.store.locked() as state:
            state["outbox"]["x"]["status"] = "sending"
        self.assertEqual(bridge.flush_issue(self.store.directory, comments=[], reply=lambda body: calls.append(body), now=200), [])
        self.assertEqual(bridge.flush_issue(self.store.directory, comments=[], reply=lambda body: calls.append(body), now=311), [])
        self.assertEqual(calls, ["{}"])

    def test_telegram_failure_classes(self):
        with self.store.locked() as state:
            state["outbox"]["x"] = {"kind": "started", "task_id": "t", "status": "pending", "attempts": 0}
        for error, expected in ((socket.gaierror("DNS"), "pending"), (ConnectionRefusedError("refused"), "pending"), (TimeoutError("uncertain"), "sending")):
            with self.store.locked() as state:
                state["outbox"]["x"]["status"] = "pending"
            bridge.flush_telegram(self.store.directory, send=lambda _: (_ for _ in ()).throw(error), now=10)
            with self.store.locked() as state:
                self.assertEqual(state["outbox"]["x"]["status"], expected)

    def test_kanban_failure_and_safe_body(self):
        state = self.state()
        register_gateway(state, request(task_id="t_one"), "t_one")
        with self.store.locked() as saved:
            saved.update(state)
        bridge.flush_kanban(self.store.directory, attach=lambda *_: (_ for _ in ()).throw(OSError("offline")))
        with self.store.locked() as saved:
            event = next(v for v in saved["outbox"].values() if v["kind"] == "kanban_status")
            self.assertEqual(event["status"], "sending")
            self.assertIn("offline", event["last_error"])
            self.assertNotIn("Synthetic idea", event["body"])

    def test_reconcile_stale_run(self):
        state = self.state()
        root = self.root / "source"
        root.mkdir()
        register(state, registration(root), trusted=True)
        start(state, "t_test", "r1")
        with self.store.locked() as saved:
            saved.update(state)
        evidence = reconcile(self.store.directory, "t_test", "r1")
        self.assertEqual(evidence["last_confirmed_stage"], "developer")
        self.assertEqual(reconcile(self.store.directory, "t_test", "r1"), evidence)
        with self.store.locked() as saved:
            self.assertIsNone(saved["active"])
            with self.assertRaises(Blocked):
                start(saved, "t_test", "r1")

    def test_gateway_registration_binding_checks_every_field(self):
        root = self.root / "source"
        root.mkdir()
        msg = request("SZ-DEV-1", "development_spec", "dev-one", "t_test", "Implement task")
        msg["allowed_paths"] = ["code.py"]
        msg["dev_root"] = str(root)
        state = self.state()
        register_gateway(state, msg, "t_test")
        reg = registration(root)
        reg["branch"] = msg["branch"]
        for field, altered in (("spec_sha256", "0" * 64), ("allowed_paths", ["other.py"]),
                               ("branch", "other-branch"), ("dev_root", str(self.root))):
            candidate = {**reg, field: altered, "message_id": "SZ-EXEC-1"}
            if field == "spec_sha256":
                candidate["requirements"] = "different"
                candidate["spec_sha256"] = digest(b"different")
            with self.assertRaises(Blocked):
                register(state, candidate)
        reg["message_id"] = "SZ-EXEC-1"
        task = register(state, reg)
        self.assertEqual(task["stage"], "blocked")
        self.assertEqual(task["reason"], "owner authorization unverified")
        self.assertIsNone(state["active"])

    def test_idea_cannot_bind_or_run_developer(self):
        state = self.state()
        register_gateway(state, request(task_id="t_test"), "t_test")
        with self.assertRaises(Blocked):
            register(state, registration(self.root))
        with self.assertRaises(Blocked):
            start(state, "t_test", "r1")

    def test_review_request_id_and_product_comment_sequence(self):
        root = self.root / "source"
        root.mkdir()
        reg = registration(root)
        sha = "1" * 64
        req = product_request(reg, "r1", sha, {"verdict": "PASS"}, {"summary": "synthetic"}, ["code.py"])
        self.assertLessEqual(len(req["message_id"]), 30)
        self.assertLessEqual(len("SZ-PROD-" + req["message_id"]), 38)
        state = self.state()
        register(state, reg, trusted=True)
        task = state["tasks"]["t_test"]
        task.update({"stage": "product_review", "run_id": "r1", "code_sha256": sha, "request": req})
        with self.store.locked() as saved:
            saved.update(state)
        payload = {"task_id": "t_test", "run_id": "r1", "code_sha256": sha, "verdict": "PASS", "reason": "reviewed"}
        valid = {"protocol": "sz-handoff-v1", "sender": "chatgpt", "recipient": "hermes", "type": "knowledge_draft",
                 "message_id": "SZ-PROD-" + req["message_id"], "payload": json.dumps(payload)}
        invalid = {**valid, "message_id": "SZ-PROD-UNMATCHED"}
        comments = [{"body": json.dumps(x)} for x in (valid, valid, invalid)]
        self.assertEqual(bridge.import_product_comments(self.store.directory, comments=comments), ["t_test"])
        with self.store.locked() as saved:
            self.assertEqual(saved["tasks"]["t_test"]["stage"], "owner_decision")
            self.assertTrue(any(v["kind"] == "issue_ack" for v in saved["outbox"].values()))

    def test_concurrent_start_has_one_winner(self):
        root = self.root / "source"
        root.mkdir()
        with self.store.locked() as state:
            register(state, registration(root), trusted=True)
        successes = []
        def attempt(run_id):
            try:
                with StateStore(self.store.directory).locked() as state:
                    start(state, "t_test", run_id)
                successes.append(run_id)
            except Blocked:
                pass
        threads = [threading.Thread(target=attempt, args=(str(i),)) for i in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(successes), 1)
        with self.store.locked() as state:
            self.assertEqual(state["active"], ["t_test", successes[0]])

    def test_status_delivery_and_liveness(self):
        state = self.state()
        register_gateway(state, request(task_id="t_one"), "t_one")
        first = bridge.status_body(state, "t_one", "SZ-STATUS-1")
        self.assertFalse(first["authorized"])
        self.assertFalse(first["started"])
        self.assertEqual(first["lifecycle"], "card_linked")
        issue = next(v for v in state["outbox"].values() if v["kind"] == "issue_status")
        issue["last_error"] = "DNS"
        kanban = next(v for v in state["outbox"].values() if v["kind"] == "kanban_status")
        kanban["last_error"] = "offline"
        current = bridge.status_body(state, "t_one", "SZ-STATUS-2")
        self.assertTrue(current["delivery_blocked"])
        self.assertTrue(current["kanban_blocked"])
        self.assertLessEqual(len(json.dumps(current, ensure_ascii=False).encode()), 6000)
        state["tasks"]["t_one"]["stage"] = "idea_review"
        for event in state["outbox"].values():
            if event.get("task_id") == "t_one":
                event["at"] = "2020-01-01T00:00:00+00:00"
        for event in state["tasks"]["t_one"]["history"]:
            event["at"] = "2020-01-01T00:00:00+00:00"
        state["tasks"]["t_one"]["last_activity"] = "2020-01-01T00:00:00+00:00"
        stale = bridge.status_body(state, "t_one", "SZ-STATUS-3", now=1700000000)
        self.assertEqual(stale["liveness"], "unobserved")
        self.assertNotIn("reconciliation", stale["waiting_reason"])

    def test_telegram_registration_after_start_shows_current_stage(self):
        state = self.state()
        root = self.root / "source"
        root.mkdir()
        register(state, registration(root), trusted=True)
        start(state, "t_test", "r1")
        event = next(v for v in state["outbox"].values() if v["kind"] == "registration")
        event["current_stage"] = state["tasks"]["t_test"]["stage"]
        text = bridge.telegram_text(event)
        self.assertIn("Событие: Регистрация", text)
        self.assertIn("Текущий этап задачи: developer", text)
        self.assertNotIn("сбой", text)
        self.assertNotIn("ошибка", text)

    def test_completed_codex_invalid_metadata_records_written_snapshot(self):
        root = self.root / "source"
        root.mkdir()
        (root / "code.py").write_text("x=2")
        prompt = root / "prompt.txt"
        prompt.write_text("Implement task")
        reg = registration(root)
        sha, _ = snapshot(root, ["code.py"])
        with self.store.locked() as state:
            register(state, reg, trusted=True)
        events = '\n'.join((json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps({"status": "done", "blocker_kind": None, "report": "written"})}}),
                            json.dumps({"type": "turn.completed", "usage": {"tokens": 2}})))
        with self.assertRaises(Blocked):
            coordinate_dev(self.store.directory, "t_test", "r1", reg, "gpt-6-sol", prompt,
                           run_codex=lambda *_a, **_kw: SimpleNamespace(returncode=0, stdout=events),
                           git_scope=lambda _reg: (sha, ["code.py"]))
        with self.store.locked() as state:
            task = state["tasks"]["t_test"]
            self.assertEqual(task["stage"], "owner_decision")
            self.assertEqual(task["failure_evidence"]["changed_files_count"], 1)
            self.assertEqual(task["failure_evidence"]["snapshot_sha256"], sha)
            self.assertTrue(task["failure_evidence"]["snapshot_available"])
            self.assertIsNone(state["active"])

    def test_gateway_byte_limits_and_rejection_ack(self):
        base = request(task_id="t_one")
        # A JSON string of Cyrillic letters is larger when escaped; raw and canonical
        # limits are checked independently.
        oversized = {**base, "specification": "я" * 3001,
                     "spec_sha256": digest(("я" * 3001).encode())}
        raw = json.dumps(oversized, ensure_ascii=False)
        self.assertGreater(len(raw.encode()), 6000)
        bridge.poll_issue(self.store.directory, comments=[{"body": raw}], lookup=lambda tid: {"id":tid})
        with self.store.locked() as state:
            ack = next(json.loads(v["body"]) for v in state["outbox"].values() if v["kind"] == "issue_ack")
            self.assertEqual(ack["message_id"], base["message_id"])
            self.assertEqual(ack["stage"], "rejected")
        # Exact UTF-8 byte boundary is accepted with an existing synthetic card.
        size = len(json.dumps(base, ensure_ascii=False).encode())
        padding = "я" * ((6000 - size) // 2)
        exact = {**base, "specification": padding, "spec_sha256": digest(padding.encode())}
        raw = json.dumps(exact, ensure_ascii=False)
        while len(raw.encode()) > 6000:
            padding = padding[:-1]
            exact.update(specification=padding, spec_sha256=digest(padding.encode()))
            raw = json.dumps(exact, ensure_ascii=False)
        padding += "a" * (6000 - len(raw.encode()))
        exact.update(specification=padding, spec_sha256=digest(padding.encode()))
        raw = json.dumps(exact, ensure_ascii=False)
        self.assertEqual(len(raw.encode()), 6000)
        self.assertGreater(len(json.dumps(exact).encode()), 6000)
        bridge.poll_issue(self.store.directory, comments=[{"body": raw}], lookup=lambda tid: {"id":tid})
        with self.store.locked() as state:
            self.assertEqual(len(state["tasks"]), 1)
            self.assertEqual(state["tasks"]["t_one"]["stage"], "idea_draft")

    def test_one_status_and_telegram_per_transition_across_restart(self):
        root = self.root / "source"
        root.mkdir()
        (root / "code.py").write_text("x=1")
        sha, _ = snapshot(root, ["code.py"])
        reg = registration(root)
        with self.store.locked() as state:
            register(state, reg, trusted=True)
            start(state, "t_test", "r1")
        with StateStore(self.store.directory).locked() as state:
            finish_development(state, "t_test", "r1", worker(), sha, ["code.py"])
            record_tests(state, "t_test", "r1", sha, {"status": "PASS", "snapshot_sha256": sha})
        with StateStore(self.store.directory).locked() as state:
            record_review(state, "t_test", "r1", sha, {"verdict": "PASS", "reason": "synthetic", "snapshot_sha256": sha})
            counts = {kind: sum(v["kind"] == kind for v in state["outbox"].values()) for kind in ("issue_status", "kanban_status")}
            telegram = sum(v["kind"] in ("registration", "started", "development_finished", "tests", "technical_review") for v in state["outbox"].values())
            self.assertEqual(counts, {"issue_status": 5, "kanban_status": 5})
            self.assertEqual(telegram, 5)
        with StateStore(self.store.directory).locked() as state:
            self.assertEqual(sum(v["kind"] == "issue_status" for v in state["outbox"].values()), 5)

    def test_external_result_has_distinct_events_without_old_run(self):
        state = self.state()
        msg = request(task_id="t_one")
        register_gateway(state, msg, "t_one")
        record_external_result(state, "t_one", "SZ-EXTERNAL-1", msg["spec_sha256"], {"summary": "synthetic"})
        self.assertIsNone(state["tasks"]["t_one"]["run_id"])
        self.assertEqual(sum(v["kind"] == "issue_status" for v in state["outbox"].values()), 2)
        self.assertEqual(sum(v["kind"] == "external_result" for v in state["outbox"].values()), 1)
        self.assertEqual(bridge.status_body(state, "t_one", "SZ-STATUS-X")["lifecycle"], "finished")

    def test_fix03_c18_owner_decision(self):
        state = self.state()
        register(state, registration(self.root), trusted=True)
        task = state["tasks"]["t_test"]
        task["stage"] = "owner_decision"
        from wf01.core import transition
        transition(state, "t_test", "technical_review")
        before = {kind: sum(v["kind"] == kind for v in state["outbox"].values())
                  for kind in ("issue_status", "kanban_status", "owner_decision")}
        record_owner_decision(state, "t_test", "accepted", "synthetic decision")
        record_owner_decision(state, "t_test", "accepted", "synthetic decision")
        with self.assertRaises(Blocked):
            record_owner_decision(state, "t_test", "rejected", "conflict")
        for kind in before:
            self.assertEqual(sum(v["kind"] == kind for v in state["outbox"].values()), before[kind] + 1)
        decision = {key: value for key, value in state["outbox"].items() if "owner_recorded" in key}
        self.assertEqual(len(decision), 3)
        state["outbox"] = decision
        with self.store.locked() as saved:
            saved.update(state)
        issue, telegram, kanban = [], [], []
        self.assertEqual(len(bridge.flush_issue(self.store.directory, comments=[], reply=issue.append)), 1)
        self.assertIsNotNone(bridge.flush_telegram(self.store.directory, send=telegram.append, min_interval=0))
        self.assertIsNotNone(bridge.flush_kanban(self.store.directory, attach=lambda task_id, body: kanban.append((task_id, body))))
        self.assertEqual((len(issue), len(telegram), len(kanban)), (1, 1, 1))
        with StateStore(self.store.directory).locked() as saved:
            record_owner_decision(saved, "t_test", "accepted", "synthetic decision")
        self.assertEqual(bridge.flush_issue(self.store.directory, comments=[], reply=issue.append), [])
        self.assertIsNone(bridge.flush_telegram(self.store.directory, send=telegram.append, min_interval=0))
        self.assertIsNone(bridge.flush_kanban(self.store.directory, attach=lambda *_: kanban.append(1)))
        self.assertEqual((len(issue), len(telegram), len(kanban)), (1, 1, 1))

    def test_fix03_c15_urlerror(self):
        cases = ((urllib.error.URLError(socket.gaierror("DNS")), "pending"),
                 (urllib.error.URLError(ConnectionRefusedError("refused")), "pending"),
                 (urllib.error.URLError(TimeoutError("uncertain")), "sending"),
                 (urllib.error.HTTPError("https://example.invalid", 503, "response", {}, None), "sending"))
        for index, (error, expected) in enumerate(cases):
            key = "telegram-" + str(index)
            attempt_at = 10 + 20 * index
            with self.store.locked() as state:
                state["outbox"] = {key: {"kind": "started", "task_id": "t", "status": "pending", "attempts": 0}}
            calls = []
            def failing(text):
                calls.append(text)
                raise error
            self.assertIsNone(bridge.flush_telegram(self.store.directory, send=failing, now=attempt_at, min_interval=0))
            with self.store.locked() as state:
                self.assertEqual(state["outbox"][key]["status"], expected)
                self.assertEqual(state["outbox"][key]["attempts"], 1)
                self.assertTrue(state["outbox"][key]["last_error"])
            self.assertEqual(len(calls), 1)
            if expected == "pending":
                self.assertEqual(bridge.flush_telegram(self.store.directory, send=calls.append, now=attempt_at + 10, min_interval=0), key)
            else:
                self.assertIsNone(bridge.flush_telegram(self.store.directory, send=calls.append, now=attempt_at + 10, min_interval=0))
            self.assertEqual(len(calls), 2 if expected == "pending" else 1)

    def test_fix03_c22_lifecycle(self):
        state = self.state()
        register(state, registration(self.root), trusted=True)
        draft = bridge.status_body(state, "t_test", "SZ-STATUS-DRAFT")
        self.assertTrue(draft["authorized"])
        self.assertFalse(draft["started"])
        start(state, "t_test", "r1")
        sha = "1" * 64
        finish_development(state, "t_test", "r1", worker(), sha, ["code.py"])
        record_tests(state, "t_test", "r1", sha, {"status": "PASS", "snapshot_sha256": sha})
        record_review(state, "t_test", "r1", sha, {"verdict": "FAIL", "reason": "defect", "snapshot_sha256": sha,
                   "confirmed_defects": [{"path": "code.py", "criterion": "works", "evidence": "synthetic"}]})
        with self.store.locked() as saved:
            saved.update(state)
        with StateStore(self.store.directory).locked() as saved:
            rework = bridge.status_body(saved, "t_test", "SZ-STATUS-REWORK")
            self.assertEqual(rework["lifecycle"], "finished")
            self.assertTrue(rework["authorized"])
            self.assertTrue(rework["started"])
        idea = request(task_id="t_idea")
        register_gateway(state, idea, "t_idea")
        unstarted = bridge.status_body(state, "t_idea", "SZ-STATUS-IDEA")
        self.assertFalse(unstarted["authorized"])
        self.assertFalse(unstarted["started"])
        state["receipts"]["n"] = {"task_id": "t_idea", "action": "develop_idea", "code_sha256": idea["spec_sha256"],
                                   "receipt": "synthetic", "scope": "example:" + idea["work_key"]}
        start_idea(state, "t_idea", "r2", idea["spec_sha256"], "synthetic")
        stop_idea(state, "t_idea", "r2", "synthetic stop")
        with self.store.locked() as saved:
            saved.update(state)
        with StateStore(self.store.directory).locked() as saved:
            stopped = bridge.status_body(saved, "t_idea", "SZ-STATUS-STOP")
            self.assertEqual(stopped["lifecycle"], "started")
            self.assertTrue(stopped["authorized"])
            self.assertTrue(stopped["started"])
            with self.assertRaises(Blocked):
                start_idea(saved, "t_idea", "r3", idea["spec_sha256"], "synthetic")

    def test_fix03_c4_isolation(self):
        with self.assertRaises(AssertionError):
            adapters.command(["synthetic"], cwd=self.root, timeout=1)
        from wf01.worker import execute
        self.assertIsNone(execute.__kwdefaults__["popen"])
        with patch.object(adapters.subprocess, "run", self.denied):
            with self.assertRaises(AssertionError):
                adapters.kanban_task("t_synthetic")
        self.assertIsNone(gate.verify_approval.__kwdefaults__["verifier"])
        with patch.dict(bridge.os.environ, {"SZ_TELEGRAM_BOT_TOKEN": "synthetic", "SZ_TELEGRAM_CHAT_ID": "synthetic"}, clear=True):
            with self.assertRaises(AssertionError):
                bridge.send_telegram("synthetic")
        self.assertIsNone(bridge.flush_telegram.__kwdefaults__["send"])

    def test_fix03_c9_continue(self):
        state = self.state()
        comments = []
        for task_id, run_id, sha, reg_mid in (("t_one", "r1", "1" * 64, "SZ-REG-ONE"),
                                               ("t_two", "r2", "2" * 64, "SZ-REG-TWO")):
            reg = registration(self.root, task=task_id)
            reg["message_id"] = reg_mid
            register(state, reg, trusted=True)
            self.assertIn(task_id, state["tasks"])
            req = product_request(reg, run_id, sha, {"verdict": "PASS"}, {"summary": "synthetic"}, ["code.py"])
            state["tasks"][task_id].update({"stage": "product_review", "run_id": run_id, "code_sha256": sha, "request": req})
            payload = {"task_id": task_id, "run_id": run_id, "code_sha256": sha, "verdict": "PASS", "reason": "synthetic"}
            message = {"protocol": "sz-handoff-v1", "sender": "chatgpt", "recipient": "hermes", "type": "knowledge_draft",
                       "message_id": "SZ-PROD-" + req["message_id"], "payload": json.dumps(payload)}
            comments.append({"body": json.dumps(message)})
        invalid = json.loads(comments[1]["body"])
        payload = json.loads(invalid["payload"])
        payload["code_sha256"] = "0" * 64
        invalid["payload"] = json.dumps(payload)
        sequence = [comments[0], {"body": json.dumps(invalid)}, comments[1]]
        with self.store.locked() as saved:
            saved.update(state)
        self.assertEqual(bridge.import_product_comments(self.store.directory, comments=sequence), ["t_one", "t_two"])
        with self.store.locked() as saved:
            acks = [json.loads(v["body"]) for v in saved["outbox"].values() if v["kind"] == "issue_ack"]
            self.assertEqual(len(acks), 1)
            self.assertEqual(acks[0]["message_id"], invalid["message_id"])
            self.assertEqual(acks[0]["task_id"], "t_two")
            self.assertIn("product reply correlation", acks[0]["reason"])
            self.assertEqual([saved["tasks"][t]["stage"] for t in ("t_one", "t_two")], ["owner_decision", "owner_decision"])
        self.assertEqual(bridge.import_product_comments(self.store.directory, comments=sequence), [])
        with self.store.locked() as saved:
            self.assertEqual(len([v for v in saved["outbox"].values() if v["kind"] == "issue_ack"]), 1)

    def test_fix04_ack_restart(self):
        state = self.state()
        comments = []
        for task_id, run_id, sha, reg_mid in (("t_one", "r1", "1" * 64, "SZ-REG-ONE"),
                                               ("t_two", "r2", "2" * 64, "SZ-REG-TWO")):
            reg = registration(self.root, task=task_id)
            reg["message_id"] = reg_mid
            register(state, reg, trusted=True)
            req = product_request(reg, run_id, sha, {"verdict": "PASS"}, {"summary": "synthetic"}, ["code.py"])
            state["tasks"][task_id].update({"stage": "product_review", "run_id": run_id,
                                             "code_sha256": sha, "request": req})
            payload = {"task_id": task_id, "run_id": run_id, "code_sha256": sha,
                       "verdict": "PASS", "reason": "synthetic"}
            comments.append({"body": json.dumps({"protocol": "sz-handoff-v1", "sender": "chatgpt",
                "recipient": "hermes", "type": "knowledge_draft", "message_id": "SZ-PROD-" + req["message_id"],
                "payload": json.dumps(payload)})})
        bad = json.loads(comments[1]["body"])
        bad_payload = json.loads(bad["payload"])
        bad_payload["code_sha256"] = "0" * 64
        bad["payload"] = json.dumps(bad_payload)
        sequence = [comments[0], {"body": json.dumps(bad)}, comments[1]]
        with self.store.locked() as saved:
            saved.update(state)
        self.assertEqual(bridge.import_product_comments(self.store.directory, comments=sequence), ["t_one", "t_two"])
        with self.store.locked() as saved:
            acks = [v for v in saved["outbox"].values() if v["kind"] == "issue_ack"]
            self.assertEqual(len(acks), 1)
            first = acks[0]["body"]
            self.assertEqual(json.loads(first)["task_id"], "t_two")
            self.assertEqual(json.loads(first)["message_id"], bad["message_id"])
            self.assertIn("product reply correlation", json.loads(first)["reason"])
            self.assertEqual([saved["tasks"][t]["stage"] for t in ("t_one", "t_two")],
                             ["owner_decision", "owner_decision"])
        self.assertEqual(bridge.import_product_comments(StateStore(self.store.directory).directory,
                                                         comments=sequence), [])
        with self.store.locked() as saved:
            acks = [v["body"] for v in saved["outbox"].values() if v["kind"] == "issue_ack"]
            self.assertEqual(acks, [first])

    def test_fix04_distinct_payload(self):
        state = self.state()
        reg = registration(self.root, task="t_two")
        reg["message_id"] = "SZ-REG-TWO"
        register(state, reg, trusted=True)
        sha = "2" * 64
        req = product_request(reg, "r2", sha, {"verdict": "PASS"}, {"summary": "synthetic"}, ["code.py"])
        state["tasks"]["t_two"].update({"stage": "product_review", "run_id": "r2",
                                         "code_sha256": sha, "request": req})
        mid = "SZ-PROD-" + req["message_id"]
        payload = {"task_id": "t_two", "run_id": "r2", "code_sha256": sha,
                   "verdict": "PASS", "reason": "synthetic"}
        def comment(value):
            return {"body": json.dumps({"protocol": "sz-handoff-v1", "sender": "chatgpt",
                "recipient": "hermes", "type": "knowledge_draft", "message_id": mid,
                "payload": json.dumps(value)})}
        invalid = comment(dict(payload, code_sha256="0" * 64))
        valid = comment(payload)
        with self.store.locked() as saved:
            saved.update(state)
        self.assertEqual(bridge.import_product_comments(self.store.directory, comments=[invalid]), [])
        self.assertEqual(bridge.import_product_comments(self.store.directory, comments=[valid]), ["t_two"])
        with self.store.locked() as saved:
            self.assertEqual(saved["tasks"]["t_two"]["stage"], "owner_decision")
            self.assertEqual(saved["messages"][mid], digest(json.loads(valid["body"])))
            acks = [json.loads(v["body"]) for v in saved["outbox"].values() if v["kind"] == "issue_ack"]
            self.assertEqual(len(acks), 1)
            self.assertIn("product reply correlation", acks[0]["reason"])
        conflicting = comment(dict(payload, reason="changed"))
        self.assertEqual(bridge.import_product_comments(self.store.directory, comments=[conflicting]), [])
        with self.store.locked() as saved:
            self.assertEqual(saved["messages"][mid], digest(json.loads(valid["body"])))
            self.assertEqual(saved["tasks"]["t_two"]["product"], payload)
            acks = [json.loads(v["body"]) for v in saved["outbox"].values() if v["kind"] == "issue_ack"]
            self.assertEqual(len(acks), 2)
            self.assertCountEqual(
                [
                    (reason.count("product reply correlation"),
                     reason.count("conflicting product reply"))
                    if isinstance(reason, str) else None
                    for reason in (ack["reason"] for ack in acks)
                ],
                [(1, 0), (0, 1)],
            )


if __name__ == "__main__":
    unittest.main()

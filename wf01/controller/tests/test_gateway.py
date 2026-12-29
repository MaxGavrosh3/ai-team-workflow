import json
import tempfile
import unittest
from pathlib import Path
from isolation import IsolatedExternalTest

from wf01 import bridge
from wf01.core import (Blocked, StateStore, digest, finish_idea, record_external_result,
                       record_idea_product, record_idea_review, register_gateway,
                       start_idea, validate_gateway_request)


def request(mid="SZ-STRATEGY-1", kind="idea", key="strategy-01-20261211", task_id=None,
            specification="Synthetic idea", parent=None):
    return {"protocol": "sz-task-v2", "type": "task_request", "message_id": mid,
            "source_chat": "chat-A", "project": "example", "work_key": key,
            "work_kind": kind, "result_stage": {"idea": "concept_draft",
                "development_spec": "code", "clarification": "existing", "review": "review"}[kind],
            "goal": "Improve synthetic workflow", "specification": specification,
            "acceptance_criteria": ["Review concept"], "priority": "normal", "dependencies": [],
            "allowed_paths": ["docs/example.md"], "branch": "patch001-test", "dev_root": "/dev/synthetic",
            "input_version": "test-1", "spec_sha256": digest(specification.encode()),
            "task_id": task_id, "parent_message_id": parent}


class GatewayTest(IsolatedExternalTest):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = StateStore(Path(self.tmp.name) / "state")

    def state(self):
        return {"tasks": {}, "messages": {}, "outbox": {}, "active": None, "receipts": {}}

    def test_two_chats_one_transport_two_cards_and_ack(self):
        a = request(task_id="t_one")
        b = request("SZ-TECH-2", "development_spec", "tech-02", "t_two", "Synthetic tech spec")
        b["source_chat"] = "new-chat"
        comments = [{"body": json.dumps(x)} for x in (a, b)]
        lookup = lambda task_id: {"id": task_id}
        result = bridge.poll_issue(self.store.directory, comments=comments, lookup=lookup)
        self.assertEqual(result, [["t_one", "idea_draft"], ["t_two", "received"]])
        self.assertEqual(bridge.poll_issue(self.store.directory, comments=comments, lookup=lookup), [])
        with self.store.locked() as state:
            self.assertEqual(len(state["tasks"]), 2)
            self.assertEqual(len([v for v in state["outbox"].values() if v["kind"] == "issue_ack"]), 4)
            self.assertIsNone(state["active"])

    def test_strategy_clarification_one_card_and_one_author_run(self):
        state = self.state()
        idea = request(task_id="t_strategy")
        register_gateway(state, idea, "t_strategy")
        add = request("SZ-STRATEGY-ADD-1", "clarification", specification="Clarified idea", parent=idea["message_id"])
        register_gateway(state, add, "t_strategy")
        register_gateway(state, add, "t_strategy")
        self.assertEqual(len(state["tasks"]), 1)
        self.assertEqual(len(state["tasks"]["t_strategy"]["versions"]), 2)
        with self.assertRaises(Blocked):
            start_idea(state, "t_strategy", "run-1", add["spec_sha256"], "fake")
        state["receipts"]["nonce"] = {"task_id": "t_strategy", "action": "develop_idea",
            "code_sha256": add["spec_sha256"], "receipt": "verified", "scope": "example:strategy-01-20261211"}
        start_idea(state, "t_strategy", "run-1", add["spec_sha256"], "verified")
        with self.assertRaises(Blocked):
            start_idea(state, "t_strategy", "run-2", add["spec_sha256"], "verified")
        finish_idea(state, "t_strategy", "run-1", add["spec_sha256"],
                    {"revised_text": "Revised", "alternatives": ["A"], "risks": ["R"], "rationale": "Why"})
        with self.assertRaises(Blocked):
            record_idea_review(state, "t_strategy", "claude", "PASS", "self review")
        record_idea_review(state, "t_strategy", "independent", "PASS", "reviewed")
        self.assertEqual(state["tasks"]["t_strategy"]["stage"], "product_review")
        record_idea_product(state, "t_strategy", "PASS", "product fit")
        self.assertEqual(state["tasks"]["t_strategy"]["stage"], "owner_decision")

    def test_lost_ack_reconcile_and_restart(self):
        msg = request(task_id="t_one")
        bridge.poll_issue(self.store.directory, comments=[{"body": json.dumps(msg)}], lookup=lambda tid: {"id":tid})
        with self.store.locked() as state:
            events = {event["kind"]: (key, event["body"]) for key, event in state["outbox"].items()
                      if event["kind"] in ("issue_ack", "issue_status")}
        ack_id, ack = events["issue_ack"]
        status_id, status = events["issue_status"]
        self.assertNotEqual(ack_id, status_id)
        self.assertNotEqual(ack, status)
        self.assertEqual(json.loads(status)["stage"], "idea_draft")
        calls = []

        def send(body):
            calls.append(body)
            if body == ack:
                raise RuntimeError("uncertain delivery")

        def flush(*comments):
            return bridge.flush_issue(self.store.directory, comments=[{"body": c} for c in comments], reply=send)

        self.assertEqual(flush(), [])
        self.assertEqual(flush(), [status_id])
        self.assertEqual(flush(ack + " "), [])
        with self.store.locked() as state:
            self.assertEqual(state["outbox"][ack_id]["status"], "sending")
            self.assertEqual(state["outbox"][status_id]["status"], "sent")
        self.assertEqual(flush(ack), [ack_id])
        self.assertEqual(flush(), [])
        self.assertEqual(calls, [ack, status])
        with self.store.locked() as state:
            for key in (ack_id, status_id):
                self.assertEqual((state["outbox"][key]["status"], state["outbox"][key]["attempts"]), ("sent", 1))
            self.assertIsNone(state["active"])
            self.assertIsNone(state["tasks"]["t_one"].get("run_id"))

    def test_rejection_size_schema_conflict_and_missing_card(self):
        too_big = request(task_id="t_one", specification="я" * 3000)
        invalid = request(task_id="t_two")
        invalid["spec_sha256"] = "0" * 64
        absent = request("SZ-MISSING-1")
        bridge.poll_issue(self.store.directory, comments=[{"body": json.dumps(x, ensure_ascii=False)} for x in (too_big, invalid, absent)], lookup=lambda tid: {"id":tid})
        with self.store.locked() as state:
            self.assertEqual(len(state["tasks"]), 0)
            self.assertEqual(len(state["outbox"]), 3)
            acks = [json.loads(v["body"]) for v in state["outbox"].values()]
            self.assertIn("SZ-STRATEGY-1", {a["message_id"] for a in acks})
        state = self.state()
        msg = request(task_id="t_one")
        register_gateway(state, msg, "t_one")
        conflict = dict(msg, specification="different", spec_sha256=digest(b"different"))
        with self.assertRaises(Blocked):
            register_gateway(state, conflict, "t_one")
        with self.assertRaises(Blocked):
            register_gateway(state, request("SZ-ADD-1", "clarification", task_id="t_one", parent="SZ-UNKNOWN"), "t_one")

    def test_create_adapter_and_external_result_separate(self):
        msg = request()
        calls = []
        bridge.poll_issue(self.store.directory, comments=[{"body": json.dumps(msg)}],
                          lookup=lambda tid: {"id":tid}, create=lambda key, stage: calls.append((key, stage)) or "t_created")
        bridge.poll_issue(self.store.directory, comments=[{"body": json.dumps(msg)}], lookup=lambda tid: {"id":tid})
        self.assertEqual(calls, [("sz-wf01:" + msg["work_key"], "triage")])
        with self.store.locked() as state:
            task = record_external_result(state, "t_created", "SZ-EXTERNAL-1", msg["spec_sha256"], {"summary": "Completed elsewhere"})
            self.assertIsNone(task["run_id"])
            self.assertEqual(task["external"]["status"], "unreviewed")
            with self.assertRaises(Blocked):
                record_external_result(state, "t_created", "SZ-EXTERNAL-2", "f" * 64, {"summary": "Wrong"})

    def test_status_query_from_other_chat_and_restart(self):
        msg = request(task_id="t_one")
        bridge.poll_issue(self.store.directory, comments=[{"body": json.dumps(msg)}], lookup=lambda tid: {"id":tid})
        status = {"protocol": "sz-status-v1", "type": "status_request",
                  "message_id": "SZ-STATUS-1", "task_id": "t_one"}
        bridge.poll_issue(self.store.directory, comments=[{"body": json.dumps(status)}], lookup=lambda tid: {"id":tid})
        restarted = StateStore(self.store.directory)
        with restarted.locked() as state:
            bodies = [json.loads(v["body"]) for v in state["outbox"].values() if v["kind"] == "issue_status"]
            self.assertEqual(len(bodies), 2)
            self.assertEqual({b["task_id"] for b in bodies}, {"t_one"})
            self.assertEqual({b["stage"] for b in bodies}, {"idea_draft"})
            self.assertTrue(all(b["run_id"] is None for b in bodies))

    def test_gateway_does_not_ack_its_own_replies(self):
        comments = [{"body": json.dumps({"protocol": "sz-ack-v1", "message_id": "SZ-1", "stage": "blocked"})},
                    {"body": json.dumps({"protocol": "sz-status-v1", "type": "status_reply", "message_id": "SZ-2"})}]
        self.assertEqual(bridge.poll_issue(self.store.directory, comments=comments, lookup=lambda tid: {"id":tid}), [])
        with self.store.locked() as state:
            self.assertEqual(state["outbox"], {})

    def test_handoff_draft_imports_without_authority(self):
        msg = request(task_id="t_one")
        envelope = {"protocol": "sz-handoff-v1", "sender": "chatgpt", "recipient": "hermes",
                    "type": "knowledge_draft", "message_id": msg["message_id"],
                    "payload": json.dumps(msg)}
        result = bridge.poll_issue(self.store.directory, comments=[{"body": json.dumps(envelope)}], lookup=lambda tid: {"id":tid})
        self.assertEqual(result, [["t_one", "idea_draft"]])
        with self.store.locked() as state:
            self.assertIsNone(state["active"])

    def test_competing_ideas_and_approval_scope(self):
        state = self.state()
        a = request(task_id="t_one")
        b = request("SZ-STRATEGY-2", task_id="t_two", key="strategy-two")
        register_gateway(state, a, "t_one")
        register_gateway(state, b, "t_two")
        state["receipts"]["a"] = {"task_id": "t_one", "action": "develop_idea",
                                   "code_sha256": a["spec_sha256"], "receipt": "a", "scope": "example:strategy-01-20261211"}
        state["receipts"]["b"] = {"task_id": "t_two", "action": "develop_idea",
                                   "code_sha256": b["spec_sha256"], "receipt": "b", "scope": "example:strategy-two"}
        with self.assertRaises(Blocked):
            start_idea(state, "t_two", "run-b", b["spec_sha256"], "a")
        start_idea(state, "t_one", "run-a", a["spec_sha256"], "a")
        with self.assertRaises(Blocked):
            start_idea(state, "t_two", "run-b", b["spec_sha256"], "b")


if __name__ == "__main__":
    unittest.main()

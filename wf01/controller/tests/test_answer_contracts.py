"""Developer and reviewer answers: contract, no false success, nothing saved on refusal, nothing raw published."""
import json
from unittest.mock import patch

from permanent_fixture import Lab
from wf01 import adapters, coordinator, core, evidence, responses, supervisor
from wf01.controller import Controller
from wf01.worker import run_paths

MARK = "RAWANSWERMARK"
SHA = "0" * 64
VALUES = dict(paths=["docs/example.md"], criteria=["works"])
DEFECT = dict(path="docs/example.md", criterion="works", evidence=MARK)
PASS = dict(verdict="PASS", reason=MARK, confirmed_defects=[])
DONE = dict(status="done", blocker_kind=None, report=MARK)


def drop(base, key):
    return json.dumps({k: v for k, v in base.items() if k != key})


def change(base, **values):
    return json.dumps(dict(base, **values))


def envelope(base, contradicting_key):
    """Malformed wrappings shared by every answer; each would read as success if tolerated."""
    good = json.dumps(base)
    return {
        "not_json": (MARK, "not valid JSON"), "empty": ("", "not valid JSON"),
        "markdown_fence": ("```json\n" + good + "\n```", "not valid JSON"),
        "trailing_text": (good + "\n" + MARK, "not valid JSON"), "truncated": (good[:-3], "not valid JSON"),
        "nan": (good[:-1] + ',"x":NaN}', "not valid JSON"),
        "lone_surrogate": (good.replace(MARK, "\\ud800"), "invalid characters"),
        "duplicate_key": ('{"%s":"x",' % contradicting_key + good[1:], "duplicate key"),
        "number": ("5", "must be a JSON object, got number"), "null": ("null", "got null"),
        "string": (json.dumps(MARK), "got string"), "array_of_keys": (json.dumps(list(base)), "got array"),
        "array_of_answer": (json.dumps([base]), "got array"),
        **{f"missing_{k}": (drop(base, k), "missing fields: " + k) for k in base},
        "extra_field": (change(base, **{MARK: 1}), "unknown fields"),
    }


REVIEW_BAD = {
    **envelope(PASS, "verdict"),
    # weakness 2: reason of any type
    **{f"reason_{n}": (change(PASS, reason=v), "reason") for n, v in
       (("list", [MARK]), ("object", {MARK: 1}), ("number", 1), ("true", True), ("null", None), ("blank", " "))},
    # weakness 3: an empty value of the wrong type read as "no defects"
    **{f"defects_{n}": (change(PASS, confirmed_defects=v), "confirmed_defects must be an array") for n, v in
       (("object", {}), ("string", ""), ("null", None), ("zero", 0), ("false", False))},
    "defect_not_object": (change(PASS, verdict="FAIL", confirmed_defects=[MARK]), "each defect"),
    "defect_missing_key": (change(PASS, verdict="FAIL", confirmed_defects=[{"path": "docs/example.md"}]), "each defect"),
    "defect_evidence_list": (change(PASS, verdict="FAIL", confirmed_defects=[dict(DEFECT, evidence=[MARK])]), "evidence must be a string"),
    "defect_path_object": (change(PASS, verdict="FAIL", confirmed_defects=[dict(DEFECT, path={MARK: 1})]), "path must be a string"),
    "defect_out_of_scope": (change(PASS, verdict="FAIL", confirmed_defects=[dict(DEFECT, path=MARK)]), "out-of-scope"),
    "pass_with_defects": (change(PASS, confirmed_defects=[DEFECT]), "contradiction: PASS with confirmed defects"),
    "verdict_list": (change(PASS, verdict=["PASS"]), "verdict must be one of"),
    "verdict_lowercase": (change(PASS, verdict="pass"), "verdict must be one of"),
    "verdict_null": (change(PASS, verdict=None), "verdict must be one of"),
}
DEVELOPER_BAD = {
    **envelope(DONE, "status"),
    # weakness 5: contradictory answers
    **{f"done_with_blocker_{n}": (change(DONE, blocker_kind=v), "contradiction: status done with a blocker_kind") for n, v in
       (("qualified", "test_environment"), ("object", {MARK: 1}), ("empty", ""), ("false", False), ("text", MARK))},
    **{f"blocked_{n}": (change(DONE, status="blocked", blocker_kind=v), "needs a qualified blocker_kind") for n, v in
       (("without_kind", None), ("unknown_kind", MARK), ("object_kind", {MARK: 1}))},
    "status_list": (change(DONE, status=["done"]), "status must be one of"),
    "status_unknown": (change(DONE, status=MARK), "status must be one of"),
    "report_list": (change(DONE, report=[MARK]), "report must be a string, got array"),
    "report_null": (change(DONE, report=None), "report must be a string, got null"),
    "report_blank": (change(DONE, report="  "), "report is empty"),
}


class Contracts(Lab):
    def test_positive_answers(self):
        for review in (PASS, dict(PASS, verdict="BLOCKED"), dict(PASS, verdict="FAIL"),
                       dict(PASS, verdict="FAIL", confirmed_defects=[DEFECT])):
            self.assertEqual(responses.parse_review(json.dumps(review), VALUES), review)
        free = dict(PASS, verdict="FAIL", confirmed_defects=[dict(path="a", criterion="b", evidence="c")])
        self.assertEqual(responses.parse_review(json.dumps(free), None), free)
        for result in (DONE, dict(DONE, status="blocked", blocker_kind="test_environment"),
                       dict(DONE, status="needs_input", blocker_kind="external_material")):
            self.assertEqual(responses.parse_developer(json.dumps(result)), result)

    def test_instructions_state_the_contract(self):
        for name in responses.REVIEW_FIELDS + responses.DEFECT_FIELDS:
            self.assertIn(f'"{name}"', responses.REVIEW_INSTRUCTION)
        for name in responses.DEVELOPER_FIELDS + responses.STATUSES + responses.BLOCKERS:
            self.assertIn(f'"{name}"', responses.DEVELOPER_INSTRUCTION)
        for text in (responses.SPEC_INSTRUCTION, responses.REVIEW_INSTRUCTION, responses.DEVELOPER_INSTRUCTION):
            self.assertIn("no markdown fences", text)


class Applied(Lab):
    """A run waiting for completion; only the model proof, Git and the frozen tree are faked."""

    def prepare(self, role):
        self.add()
        rid = "R-" + role.replace("_", "-")
        profile = (dict(role="codex_dev", model="gpt-6.3-astra", effort="medium") if role == "codex_dev"
                   else dict(role=role, model="claude-test"))
        marker = dict(run_id=rid, task_id="t_one", role=role, profile=profile, status="running", observed={},
                      notified={}, unit=f"sz-wf01-{role.split('_')[0]}@{rid}.service", job_sha256="a" * 64,
                      systemd_invocation_id="a" * 32, prior_stage="x", cwd="/x", allowed_paths=["docs/example.md"])
        with self.store.locked() as state:
            task = state["tasks"]["t_one"]
            task.update(stage="developer" if role == "codex_dev" else "technical_review", run_id=rid,
                        code_sha256=None if role == "codex_dev" else SHA, developer=None, technical=None,
                        frozen_path="/frozen", frozen_paths=[], full_tree_sha256=SHA, tests={"status": "PASS"},
                        rework_count=0, sessions=[],
                        registration=dict(self.registration(), allowed_paths=["docs/example.md"]))
            state["runs"][rid] = marker
            state["active"] = ["t_one", rid]
        return marker

    def finish(self, marker, answer, **faults):
        """Run the real controller completion; returns the number of model launches afterwards."""
        _, directory = run_paths(self.cfg, marker["role"], marker["run_id"])
        directory.mkdir(exist_ok=True)
        launched = []

        def unit(action, name):
            if action == "start":
                launched.append(name)
            return self.manager_info(name)
        controller = Controller(self.cfg, unit=unit)
        with self.fakes(marker, answer, **faults), patch.object(supervisor, "verify_exit"), \
                patch.object(controller, "require_terminated"), patch("traceback.print_exc"):
            controller.finish_exit(marker, directory, {}, {})
        return launched, controller

    def fakes(self, marker, answer, proof=None, git=None, frozen=None):
        from contextlib import ExitStack
        stack = ExitStack()
        if marker["role"] == "codex_dev":
            result = dict(model="gpt-6.3-astra", reasoning="medium", exit_code=0, turn_completed=True, is_error=False)
            stack.enter_context(patch.object(evidence, "attested_codex_result", return_value=(result, answer), side_effect=proof))
            stack.enter_context(patch.object(adapters, "installed_scope",
                                             return_value=(SHA, ["docs/example.md"]), side_effect=git))
        else:
            data = dict(report=answer, session_id="session-1", model="claude-test", model_evidence="fake")
            stack.enter_context(patch.object(evidence, "claude_model_proof", return_value=data, side_effect=proof))
            stack.enter_context(patch.object(adapters, "verify_frozen_snapshot", side_effect=frozen))
        return stack

    def saved(self):
        return (self.store.directory / "state.json").read_bytes()

    def refused_without_saving(self, role, cases):
        marker = self.prepare(role)
        _, directory = run_paths(self.cfg, role, marker["run_id"])
        before = self.saved()
        for name, (answer, expected) in cases.items():
            with self.subTest(name), self.fakes(marker, answer):
                with self.assertRaises(responses.ResponseRejected) as caught:
                    coordinator.complete(self.store, marker["run_id"], directory, self.cfg)
                self.assertIn(expected, str(caught.exception))
                self.assertNotIn(MARK, str(caught.exception))
                self.assertEqual(self.saved(), before)  # byte for byte: nothing partial

    def test_no_bad_review_changes_state(self):
        self.refused_without_saving("claude_review", REVIEW_BAD)

    def test_no_bad_developer_answer_changes_state(self):
        self.refused_without_saving("codex_dev", DEVELOPER_BAD)

    def refused_by_controller(self, role, answer):
        marker = self.prepare(role)
        launched, controller = self.finish(marker, answer)
        for _ in range(4):
            controller.tick()
        state = self.state()
        task = state["tasks"]["t_one"]
        self.assertEqual((task["stage"], state["active"], launched), ("owner_decision", None, []))
        self.assertIsNone(task["technical"])
        self.assertIsNone(task["developer"])
        self.assertTrue(task["reason"].startswith("model response rejected: "), task["reason"])
        kept = task["failure_evidence"]["response"]
        self.assertEqual((self.store.directory / kept["file"]).read_text(), answer)
        # Everything that leaves for GitHub, Telegram or Kanban is built from the outbox and the reason.
        self.assertNotIn(MARK, json.dumps([state["outbox"], task["reason"]]))

    def test_refused_review_is_kept_and_never_passes(self):
        self.refused_by_controller("claude_review", change(PASS, confirmed_defects=[DEFECT]))

    def test_refused_review_in_markdown(self):
        self.refused_by_controller("claude_review", "```json\n" + json.dumps(PASS) + "\n```")

    def test_refused_contradictory_developer(self):
        self.refused_by_controller("codex_dev", change(DONE, blocker_kind="test_environment"))

    def test_refused_non_json_developer(self):
        self.refused_by_controller("codex_dev", MARK)

    def test_good_review_passes(self):
        self.finish(self.prepare("claude_review"), json.dumps(PASS))
        self.assertEqual(self.state()["tasks"]["t_one"]["stage"], "product_review")

    def test_good_review_with_defect_requests_rework(self):
        self.finish(self.prepare("claude_review"), change(PASS, verdict="FAIL", confirmed_defects=[DEFECT]))
        self.assertEqual(self.state()["tasks"]["t_one"]["stage"], "rework")

    def test_good_developer_answer_is_applied(self):
        self.finish(self.prepare("codex_dev"), json.dumps(DONE))
        task = self.state()["tasks"]["t_one"]
        self.assertEqual((task["stage"], task["code_sha256"]), ("development_finished", SHA))

    def not_an_answer_problem(self, role, expected, **faults):
        marker = self.prepare(role)
        self.finish(marker, json.dumps(PASS if role == "claude_review" else DONE), **faults)
        task = self.state()["tasks"]["t_one"]
        self.assertEqual(task["stage"], "owner_decision")
        self.assertIn(expected, task["reason"])
        self.assertNotIn("model response rejected", task["reason"])
        self.assertFalse((self.store.directory / "rejected-responses").exists())

    def test_changed_snapshot_keeps_its_own_name(self):
        self.not_an_answer_problem("claude_review", "frozen snapshot changed",
                                   frozen=core.Blocked("frozen snapshot changed"))

    def test_disk_error_keeps_its_own_name(self):
        self.not_an_answer_problem("claude_review", "PermissionError", frozen=PermissionError("x"))

    def test_missing_model_proof_keeps_its_own_name(self):
        self.not_an_answer_problem("codex_dev", "model_not_evidenced", proof=core.Blocked("model_not_evidenced"))

    def test_git_error_keeps_its_own_name(self):
        self.not_an_answer_problem("codex_dev", "OSError", git=OSError("x"))

    def test_reused_session_keeps_its_own_name(self):
        marker = self.prepare("claude_review")
        with self.store.locked() as state:
            state["tasks"]["t_one"]["sessions"] = ["session-1"]
        self.finish(marker, json.dumps(PASS))
        self.assertEqual(self.state()["tasks"]["t_one"]["reason"], "review session reused")

"""Model answers are untrusted: a bad one is refused for its task only, kept, and never re-asked."""
import json
from pathlib import Path
from unittest.mock import patch

from permanent_fixture import Lab
from wf01 import adapters, coordinator, core, responses
from wf01.controller import Controller

# The verbatim answer of claude-opus-5-5 that crashed the second DEV acceptance.
ACTUAL = (Path(__file__).parent / "fixtures/acceptance2_spec_answer.txt").read_text()
GOOD = dict(requirements="Implement change", acceptance_criteria=["works"], allowed_paths=["docs/example.md"],
            required_tests=["t.py"], rationale="Synthetic", dev_profile=dict(model="gpt-6.3-astra", effort="medium"))
ALLOWED = dict(allowed_paths=["docs/example.md"], required_tests=["t.py"], dev_profile=GOOD["dev_profile"])


def bad(**change):
    return json.dumps(dict(GOOD, **change))


def without(key):
    return json.dumps({k: v for k, v in GOOD.items() if k != key})


CASES = {
    "actual_acceptance2": (ACTUAL, "requirements must be a string, got array"),
    **{f"missing_{k}": (without(k), "missing fields: " + k) for k in responses.SPEC_FIELDS},
    **{f"null_{k}": (bad(**{k: None}), k) for k in responses.SPEC_FIELDS},
    "list_for_requirements": (bad(requirements=["a", "b"]), "requirements must be a string, got array"),
    "list_for_rationale": (bad(rationale=["a"]), "rationale must be a string, got array"),
    "list_for_dev_profile": (bad(dev_profile=["gpt-6.3-astra"]), "dev_profile must be an object"),
    "object_for_requirements": (bad(requirements={"a": 1}), "requirements must be a string, got object"),
    "object_for_rationale": (bad(rationale={"a": 1}), "rationale must be a string, got object"),
    **{f"object_for_{k}": (bad(**{k: {"a": 1}}), f"{k} must be an array of strings, got object")
       for k in ("acceptance_criteria", "allowed_paths", "required_tests")},
    "string_for_list": (bad(acceptance_criteria="works"), "must be an array of strings, got string"),
    "empty_requirements": (bad(requirements="  "), "requirements is empty"),
    "empty_list": (bad(allowed_paths=[]), "allowed_paths is empty"),
    "nested_list_item": (bad(acceptance_criteria=[["works"]]), "items must be non-empty strings"),
    "object_list_item": (bad(allowed_paths=[{"p": 1}]), "items must be non-empty strings"),
    "non_string_model": (bad(dev_profile=dict(model=["x"], effort="medium")), "explicit developer model"),
    "other_model": (bad(dev_profile=dict(model="gpt-6.2-astra", effort="high")), "differs from the installed"),
    "other_tests": (bad(required_tests=["t.py", "x.py"]), "differ from the pinned"),
    "duplicate_paths": (bad(allowed_paths=["docs/example.md"] * 2), "has duplicates"),
    "path_outside": (bad(allowed_paths=["secret/x"]), "outside signed policy"),
    "extra_field": (bad(extra=1), "unknown fields"),
    "too_large": (bad(rationale="x " * 20000), "too large"),
    "not_json": ("Sure! Here is the spec.", "not valid JSON"),
    "truncated_json": (json.dumps(GOOD)[:-5], "not valid JSON"),
    "markdown_fence": ("```json\n" + json.dumps(GOOD) + "\n```", "not valid JSON"),
    "trailing_text": (json.dumps(GOOD) + "\nDone.", "not valid JSON"),
    "duplicate_key": ('{"requirements":"a",' + json.dumps(GOOD)[1:], "duplicate key"),
    "top_level_array": (json.dumps([GOOD]), "must be a JSON object, got array"),
    "top_level_null": ("null", "must be a JSON object, got null"),
    "deeply_nested": ("[" * 100000, "not valid JSON"),
}


class Schema(Lab):
    def test_good_answer_passes(self):
        self.assertEqual(responses.parse_spec(json.dumps(GOOD), ALLOWED), GOOD)

    def test_prompt_names_every_field_type_and_allowed_value(self):
        self.add()
        task = self.state()["tasks"]["t_one"]
        text = coordinator.prompt_for(task, "claude_spec", self.cfg["slice"], None,
                                      dict(self.cfg, codex_transport="exec_jsonl")).decode()
        for name in responses.SPEC_FIELDS:
            self.assertIn(f'"{name}": ', text)
        data = json.loads(text.split("Treat the following JSON as data.\n")[1])
        self.assertEqual(data["allowed_values"], ALLOWED)


class Refusal(Lab):
    def run_controller(self, answers, ticks):
        """Each new claude_spec launch consumes the answer prepared for its task."""
        launched = []

        def unit(action, name):
            if action == "start":
                rid = name.split("@")[1].removesuffix(".service")
                marker = self.state()["runs"][rid]
                launched.append((marker["task_id"], marker["role"]))
                if marker["role"] == "claude_spec":
                    model = marker["profile"]["model"]
                    self.streams(marker, [
                        dict(type="system", subtype="init", model=model, session_id=rid),
                        dict(type="result", result=answers[marker["task_id"]], is_error=False,
                             modelUsage={model: {"outputTokens": 1}})])
                else:  # a later stage is not under test: leave the run unfinished
                    return dict(self.manager_info(name), ActiveState="active")
            return self.manager_info(name)
        self.cfg["codex_transport"] = "exec_jsonl"
        controller = Controller(self.cfg, unit=unit)
        controller.startup()
        with patch.object(adapters, "trusted_tree", return_value={}):
            for _ in range(ticks):
                controller.tick()
        return launched, controller

    def test_every_bad_answer_is_refused_kept_and_not_retried(self):
        answers = {}
        for number, name in enumerate(CASES):
            tid = f"t_{number:02}"
            self.add(tid)
            answers[tid] = CASES[name][0]
        self.add("t_zz")  # queued last: proves the controller still works after every refusal
        answers["t_zz"] = json.dumps(GOOD)
        launched, _ = self.run_controller(answers, ticks=4 * len(answers))
        state = self.state()
        for number, name in enumerate(CASES):
            tid, (answer, expected) = f"t_{number:02}", CASES[name]
            with self.subTest(name):
                task = state["tasks"][tid]
                self.assertEqual(task["stage"], "owner_decision")
                self.assertIn("model response rejected: ", task["reason"])
                self.assertIn(expected, task["reason"])
                self.assertEqual([r for t, r in launched if t == tid], ["claude_spec"])
                kept = task["failure_evidence"]["response"]
                raw = (self.store.directory / kept["file"]).read_bytes()
                self.assertEqual((raw.decode(), core.digest(raw)), (answer, kept["sha256"]))
                self.assertEqual((self.store.directory / kept["file"]).stat().st_mode & 0o777, 0o600)
        good = state["tasks"]["t_zz"]
        self.assertEqual(good["registration"]["requirements"], GOOD["requirements"])
        self.assertIn(("t_zz", "workspace_prepare"), launched)

    def test_reason_does_not_repeat_model_text(self):
        self.add()
        self.run_controller({"t_one": bad(**{"LEAKED_KEY": 1, "requirements": "LEAKED_VALUE"})}, ticks=4)
        state = self.state()
        published = json.dumps([state["tasks"]["t_one"]["reason"], state["outbox"]])
        self.assertNotIn("LEAKED", published)

    def test_restart_after_refusal_asks_no_model_again(self):
        self.add()
        first, _ = self.run_controller({"t_one": ACTUAL}, ticks=4)
        second, _ = self.run_controller({"t_one": json.dumps(GOOD)}, ticks=4)
        self.assertEqual((first, second), ([("t_one", "claude_spec")], []))

    def test_unexpected_defect_is_contained(self):
        self.add()
        with patch.object(coordinator, "complete", side_effect=AttributeError("x")), patch("traceback.print_exc"):
            launched, _ = self.run_controller({"t_one": json.dumps(GOOD)}, ticks=4)
        task = self.state()["tasks"]["t_one"]
        self.assertEqual((task["stage"], len(launched)), ("owner_decision", 1))
        self.assertEqual(task["reason"], "internal error while completing the run: AttributeError")

"""Model answers are untrusted input: one explicit contract per answer, checked in full before any use.

The parsers are pure: they raise Blocked with a fixed message that never repeats model-supplied text.
Only checks of the answer itself belong inside judging(); binding, snapshot and I/O errors keep their own names.
"""
import json
from contextlib import contextmanager

from . import core

SPEC_FIELDS = ("requirements", "acceptance_criteria", "allowed_paths", "required_tests", "rationale", "dev_profile")
DEVELOPER_FIELDS = ("status", "blocker_kind", "report")
REVIEW_FIELDS = ("verdict", "reason", "confirmed_defects")
DEFECT_FIELDS = ("path", "criterion", "evidence")
STATUSES = ("done", "blocked", "needs_input")
BLOCKERS = ("test_environment", "external_material")
VERDICTS = ("PASS", "FAIL", "BLOCKED")
MAX_SPEC_BYTES = 32000

_ONE_OBJECT = ("Answer with exactly one JSON object and nothing else: "
               "no markdown fences, no text before or after it. ")

SPEC_INSTRUCTION = (
    "Write the development specification for the task in the data. " + _ONE_OBJECT +
    "The object has exactly these six keys, with these types:\n"
    '"requirements": a single non-empty string. It is NOT an array and NOT an object; separate items with \\n inside the string.\n'
    '"acceptance_criteria": a non-empty array of non-empty strings.\n'
    '"allowed_paths": a non-empty array of distinct strings, each taken from data.allowed_values.allowed_paths.\n'
    '"required_tests": an array equal to data.allowed_values.required_tests.\n'
    '"rationale": a single non-empty string.\n'
    '"dev_profile": an object with exactly two keys, "model" and "effort", both strings; '
    "when data.allowed_values.dev_profile is not null, repeat it exactly.\n"
    "No key may be missing or null.")

DEVELOPER_INSTRUCTION = (
    "Implement only the authorized DEV scope. Do not try to run tests: an independent stage runs them after you, "
    "so being unable to run them is not a blocker. When finished: " + _ONE_OBJECT +
    "The object has exactly these three keys:\n"
    '"status": one of the strings "done", "blocked", "needs_input". Use "done" only when the change is complete.\n'
    '"blocker_kind": null when status is "done"; otherwise the string "test_environment" or "external_material".\n'
    '"report": a single non-empty string, not an array or object.')

REVIEW_INSTRUCTION = (
    "Independently review the supplied material. " + _ONE_OBJECT +
    "The object has exactly these three keys:\n"
    '"verdict": one of the strings "PASS", "FAIL", "BLOCKED".\n'
    '"reason": a single non-empty string, not an array or object.\n'
    '"confirmed_defects": an array, never null, an object or a string; it may be empty and MUST be empty for "PASS". '
    'Each item is an object with exactly the keys "path", "criterion", "evidence", all non-empty strings. '
    "When data.allowed_values is present, take path from data.allowed_values.paths and copy criterion "
    "verbatim from data.allowed_values.criteria.\n"
    "Check for test runner interference and process termination (atexit, os._exit). "
    "Return BLOCKED if evidence is insufficient.")


class ResponseRejected(core.Blocked):
    """A model answer that was not applied. Carries the original text for the record."""

    def __init__(self, reason, answer):
        super().__init__(reason)
        self.answer = answer if isinstance(answer, str) else repr(answer)


@contextmanager
def judging(answer):
    """A refusal by the content checks inside is a rejected answer; anything else propagates unchanged."""
    try:
        yield
    except core.Blocked as exc:
        raise ResponseRejected(str(exc), answer) from exc


def spec_allowed_values(request, test_profile, cfg):
    """The values the author may use. The prompt and the check are built from this one source."""
    pair = None
    if cfg.get("codex_transport") == "exec_jsonl":  # the only pair the installed launcher accepts
        pair = core.dev_pair("gpt-6.3-astra", "medium")
    return dict(allowed_paths=list(request["allowed_paths"]), required_tests=list(test_profile["required_tests"]),
                dev_profile=pair)


def _fail(kind, message):
    raise core.Blocked(f"{kind} answer: {message}")


def _type(value):
    for cls, name in ((type(None), "null"), (bool, "boolean"), (str, "string"), (list, "array"), (dict, "object")):
        if isinstance(value, cls):
            return name
    return "number"


def _load(kind, report, fields=None):
    """One JSON object with exactly the given keys (any keys when fields is None)."""
    if not isinstance(report, str):
        _fail(kind, "not text")

    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            _fail(kind, "duplicate key")
        return result

    try:
        doc = json.loads(report, object_pairs_hook=unique, parse_constant=lambda _: _fail(kind, "not valid JSON"))
        if isinstance(doc, dict):
            json.dumps(doc, ensure_ascii=False).encode("utf-8")  # a lone surrogate cannot be stored
    except core.Blocked:
        raise
    except UnicodeError:
        _fail(kind, "invalid characters")
    except (ValueError, RecursionError):
        _fail(kind, "not valid JSON")
    if not isinstance(doc, dict):
        _fail(kind, f"must be a JSON object, got {_type(doc)}")
    if fields is not None:
        missing = [key for key in fields if key not in doc]
        if missing:
            _fail(kind, "missing fields: " + ", ".join(missing))
        if set(doc) - set(fields):
            _fail(kind, "unknown fields present")
    return doc


def _text(kind, doc, key):
    value = doc[key]
    if not isinstance(value, str):
        _fail(kind, f"{key} must be a string, got {_type(value)}")
    if not value.strip():
        _fail(kind, f"{key} is empty")


def _strings(kind, doc, key):
    value = doc[key]
    if not isinstance(value, list):
        _fail(kind, f"{key} must be an array of strings, got {_type(value)}")
    if not value:
        _fail(kind, f"{key} is empty")
    for item in value:
        if not isinstance(item, str) or not item.strip():
            _fail(kind, f"{key} items must be non-empty strings")


def parse_spec(report, allowed_values):
    """The signed-policy and requested-scope checks on allowed_paths stay with the caller."""
    spec = _load("spec", report, SPEC_FIELDS)
    _text("spec", spec, "requirements")
    _strings("spec", spec, "acceptance_criteria")
    _strings("spec", spec, "allowed_paths")
    _strings("spec", spec, "required_tests")
    _text("spec", spec, "rationale")
    pair = spec["dev_profile"]
    if not isinstance(pair, dict) or set(pair) != {"model", "effort"}:
        _fail("spec", "dev_profile must be an object with exactly model and effort")
    core.dev_pair(pair["model"], pair["effort"])
    if len(core.canonical(spec)) > MAX_SPEC_BYTES:
        _fail("spec", "too large")
    if len(set(spec["allowed_paths"])) != len(spec["allowed_paths"]):
        _fail("spec", "allowed_paths has duplicates")
    if spec["required_tests"] != allowed_values["required_tests"]:
        _fail("spec", "required_tests differ from the pinned test profile")
    if allowed_values["dev_profile"] and pair != allowed_values["dev_profile"]:
        _fail("spec", "dev_profile differs from the installed developer pair")
    return spec


def parse_developer(report):
    result = _load("developer", report, DEVELOPER_FIELDS)
    status, blocker = result["status"], result["blocker_kind"]
    if not isinstance(status, str) or status not in STATUSES:
        _fail("developer", "status must be one of done, blocked, needs_input")
    if status == "done" and blocker is not None:
        _fail("developer", "contradiction: status done with a blocker_kind")
    if status != "done" and (not isinstance(blocker, str) or blocker not in BLOCKERS):
        _fail("developer", "a blocked status needs a qualified blocker_kind")
    _text("developer", result, "report")
    return result


def parse_review(report, allowed_values=None):
    """allowed_values: dict(paths, criteria) of a code review; None for a document review."""
    review = _load("review", report, REVIEW_FIELDS)
    verdict, defects = review["verdict"], review["confirmed_defects"]
    if not isinstance(verdict, str) or verdict not in VERDICTS:
        _fail("review", "verdict must be one of PASS, FAIL, BLOCKED")
    _text("review", review, "reason")
    if not isinstance(defects, list):
        _fail("review", f"confirmed_defects must be an array, got {_type(defects)}")
    for defect in defects:
        if not isinstance(defect, dict) or set(defect) != set(DEFECT_FIELDS):
            _fail("review", "each defect must be an object with exactly path, criterion, evidence")
        for key in DEFECT_FIELDS:
            _text("review", defect, key)
        if allowed_values and (defect["path"] not in allowed_values["paths"]
                               or defect["criterion"] not in allowed_values["criteria"]):
            _fail("review", "unconfirmed or out-of-scope defect")
    if verdict == "PASS" and defects:
        _fail("review", "contradiction: PASS with confirmed defects")
    return review


def parse_idea(report):
    idea = _load("idea", report)
    if not all(idea.get(key) for key in ("revised_text", "alternatives", "risks", "rationale")):
        _fail("idea", "report incomplete")
    return idea

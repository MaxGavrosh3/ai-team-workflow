"""Evidence is bound to the run's stream, model profile and frozen tree."""
import json
import re
from pathlib import Path
from .config import artifact_sha, regular_stream
from .core import Blocked, ID, canonical, digest, snapshot, valid_invocation
from .adapters import verify_frozen_snapshot


def records(path):
    if path.is_symlink() or not path.is_file():
        raise Blocked("model_not_evidenced")
    with regular_stream(path) as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def codex_model_proof(stream_path, codex_home, run_marker, profile):
    raise Blocked("model_not_evidenced: worker streams require independent client projection")


def trusted_codex_metadata(marker):
    from . import metadata
    rid = marker["run_id"]
    if not ID.fullmatch(rid):
        raise Blocked("model_not_evidenced")
    try:
        metadata.check_root(metadata.RESULTS)
        return metadata.bounded_doc(metadata.protected(
            metadata.RESULTS / (rid + ".json"), metadata.RESULTS,
            metadata.identity("meta").pw_uid, metadata.identity("ctl").pw_gid))
    except FileNotFoundError as exc:
        raise metadata.Pending("model_not_evidenced: projection missing") from exc
    except (OSError, KeyError, ValueError) as exc:
        raise Blocked("model_not_evidenced") from exc


def attested_codex_result(directory, marker):
    iid = marker.get("systemd_invocation_id", "")
    if (not valid_invocation(iid)
            or marker.get("unit") != f"sz-wf01-codex@{marker['run_id']}.service"):
        raise Blocked("model_not_evidenced: systemd invocation unavailable")
    doc = trusted_codex_metadata(marker)
    if marker.get("codex_transport") == "exec_jsonl":
        from . import execjsonl, metadata
        sha = doc.get("stdout_sha256") if isinstance(doc, dict) else None
        metadata.require(isinstance(sha, str) and re.fullmatch("[0-9a-f]{64}", sha))
        turn = execjsonl.verify(regular_stream(directory / "stdout"), sha,
                                dict(marker, returncode=0), None, mode="dev")
        metadata.require(doc == metadata.exec_projection(marker, iid, sha, turn))
        profile = marker["profile"]
        return dict(doc, model=profile["model"], reasoning=profile["effort"], effort=profile["effort"],
                    model_evidence="configured_exec_argv", source="client_exec_jsonl",
                    server_confirmed=False, server_attestation="absent"), turn["report"]
    if "codex_transport" in marker:
        raise Blocked("unknown codex transport")
    fields = {"run_id", "job_sha256", "stdout_sha256", "rollout_sha256", "rpc_sha256", "thread_id", "turn_contexts", "invocation_id"}
    if (not isinstance(doc, dict) or set(doc) != fields or doc["run_id"] != marker["run_id"]
            or doc["invocation_id"] != iid
            or doc["job_sha256"] != marker["job_sha256"] or not isinstance(doc["thread_id"], str)
            or not re.fullmatch(r"[a-zA-Z0-9-]{1,64}", doc["thread_id"])
            or any(not isinstance(doc[k], str) or not re.fullmatch("[0-9a-f]{64}", doc[k])
                   for k in ("rpc_sha256", "stdout_sha256", "rollout_sha256"))):
        raise Blocked("model_not_evidenced")
    profile = marker["profile"]
    model, effort = profile["model"], profile["effort"]
    contexts = doc["turn_contexts"]
    if (profile["role"] != "codex_dev" or profile.get("selection") != "subscription_catalog" or profile["fallback"] is not None
            or not isinstance(contexts, list) or not contexts):
        raise Blocked("model_not_evidenced")
    turns = []
    for ctx in contexts:
        if (not isinstance(ctx, dict) or set(ctx) != {"turn_id", "model", "effort", "event_sha256"}
                or not isinstance(ctx["event_sha256"], str) or not re.fullmatch("[0-9a-f]{64}", ctx["event_sha256"])
                or ctx["model"] != model or ctx["effort"] != effort or not isinstance(ctx["turn_id"], str)
                or not re.fullmatch(r"[a-zA-Z0-9-]{1,128}", ctx["turn_id"]) or ctx["turn_id"] in turns):
            raise Blocked("model_not_evidenced")
        turns.append(ctx["turn_id"])
    threads, completed = [], []
    report = terminal = None
    from .metadata import events
    for event, _ in events(regular_stream(directory / "stdout"), doc["stdout_sha256"]):
        terminal = event.get("type")
        if (terminal not in ("thread.started", "turn.started", "item.completed", "turn.completed") or event.get("model", model) != model
                or any(event.get(k, effort) != effort for k in ("effort", "reasoning_effort", "model_reasoning_effort"))):
            raise Blocked("model_not_evidenced")
        if terminal == "thread.started":
            threads.append(event.get("thread_id"))
        elif terminal == "turn.completed":
            completed.append(event.get("turn_id"))
        elif terminal == "item.completed" and event.get("item", {}).get("type") == "agent_message":
            report = event["item"]["text"]
    if (threads != [doc["thread_id"]] or terminal != "turn.completed"
            or not report or completed != turns):
        raise Blocked("completion not bound to proof")
    return dict(model_evidence="client_rollout_turn_context", evidence_attested_by="trusted_metadata",
                source="ROLLOUT_TURN_CONTEXT", server_confirmed=False, server_attestation="absent",
                invocation_id=doc["invocation_id"], turn_contexts=contexts, model=model, reasoning=effort, effort=effort,
                thread_id=doc["thread_id"], turn_ids=turns, turns=len(turns),
                job_sha256=doc["job_sha256"], rpc_sha256=doc["rpc_sha256"], rollout_sha256=doc["rollout_sha256"],
                stdout_sha256=doc["stdout_sha256"]), report


def claude_model_proof(stream_path, profile):
    session = result = None
    effort = "not_evidenced"
    for e in records(stream_path):
        if result is not None:
            raise Blocked("event after terminal result")
        if e.get("type") == "system" and e.get("subtype") == "init":
            if session or e.get("model") != profile["model"] or not e.get("session_id"):
                raise Blocked("Claude init mismatch")
            session = e["session_id"]
            effort = e.get("effort") or "not_evidenced"
        if e.get("session_id", session) != session:
            raise Blocked("Claude session mismatch")
        if e.get("type") == "result":
            result = e
    if not session or not result or result.get("is_error") is not False:
        raise Blocked("Claude result missing")
    usage = result.get("modelUsage", {})
    model = profile["model"]
    if usage.get(model, {}).get("outputTokens", 0) <= 0 or set(usage) - {model, *profile.get("auxiliary_models", [])}:
        raise Blocked("Claude model usage mismatch")
    return dict(model=model, session_id=session, effort=effort, report=result["result"],
                model_evidence="client_stream_init_result", server_attestation="absent")


RULES = {
    "credential": r"(?i)(?:api[_-]?key|password|secret|token|пароль|токен)\s*[\"']?\s*[:=]|-----BEGIN .*PRIVATE KEY-----|\b(?:sk-|gh[pousr]_)[A-Za-z0-9_-]{10,}",
    "hex": r"(?i)\b[0-9a-f]{48,}\b",
    "base64": r"(?<![\w/])[A-Za-z0-9+/]{48,}={0,2}(?!\w)",
    "email": r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}",
    "phone": r"(?<!\w)\+?\d[\d ()-]{8,}\d(?!\w)",
    "identifier": r"\b\d{3}-\d{3}-\d{3}\s?\d{2}\b|\b\d{10,12}\b",
}


def sanitize(text):
    for name, pattern in RULES.items():
        if re.search(pattern, text):
            raise Blocked("sanitizer: " + name)
    return text


def check_test_result(result, request, profile):
    common = {"status", "request", "full_tree_sha256"}
    if (not isinstance(result, dict) or result.get("request") != request
            or not isinstance(result.get("full_tree_sha256"), str)
            or not re.fullmatch("[0-9a-f]{64}", result["full_tree_sha256"])):
        raise Blocked("test result binding")
    status = result.get("status")
    if set(result) == common | {"reason"}:
        if status != "BLOCKED" or result["reason"] not in ("broker restart", "test timeout", "broker unavailable"):
            raise Blocked("test result reason")
        return
    if set(result) != common | {"exit_code", "output_sha256", "summary"}:
        raise Blocked("test result schema")
    rc, summary = result["exit_code"], result["summary"]
    if (type(rc) is not int or not -255 <= rc <= 255 or not isinstance(summary, str)
            or not isinstance(result["output_sha256"], str) or not re.fullmatch("[0-9a-f]{64}", result["output_sha256"])):
        raise Blocked("test result schema")
    count = re.fullmatch(r"(?:([1-9][0-9]{0,5}) passed|ran ([1-9][0-9]{0,5}) tests?)", summary, re.I | re.ASCII)
    if status == "PASS":
        if rc != 0 or not count:
            raise Blocked("test result schema")
        if "expected_test_count" in profile and int(count[1] or count[2]) != profile["expected_test_count"]:
            raise Blocked("test count outside pinned slice")
    elif (status not in ("FAIL", "BLOCKED") or status == "FAIL" and rc == 0
            or not count and summary != f"exit {rc}" and summary.lower() not in ("ran 0 tests", "0 passed")):
        raise Blocked("test result schema")


def allowed_excerpt(profile, path, text):
    allowed = profile.get("excerpt_lines", {}).get(path, [])
    present = {line.strip() for line in text.splitlines()}
    excerpt = "\n".join(line for line in allowed if line in present)
    if len(excerpt.encode()) > 240 or len(excerpt.splitlines()) > 4:
        raise Blocked("excerpt limit")
    return sanitize(excerpt)


def bound_tests(task, profile):
    tests = task["tests"]
    attempts = task["test_attempts"][task["run_id"]]
    request = dict(snapshot_id=task["registration"]["task_id"] + "/" + task["run_id"],
                   profile_id="tests", attempt_id=attempts[-1])
    check_test_result({k: v for k, v in tests.items() if k != "snapshot_sha256"}, request, profile)
    if tests["snapshot_sha256"] != task["code_sha256"] or tests["full_tree_sha256"] != task["full_tree_sha256"]:
        raise Blocked("test snapshot binding")
    return tests


def product_evidence(task, snapshot_dir, profile):
    from .baseline import verify_slice_snapshot
    verify_frozen_snapshot(snapshot_dir, task["frozen_paths"], task["full_tree_sha256"])
    sha, manifest = snapshot(snapshot_dir, task["changed_files"])
    if sha != task["code_sha256"] or task["tests"]["snapshot_sha256"] != sha or task["technical"]["snapshot_sha256"] != sha:
        raise Blocked("evidence binding mismatch")
    verify_slice_snapshot(profile, snapshot_dir, task["frozen_paths"], task["changed_files"])
    tests, review = task["tests"], task["technical"]
    bound_tests(task, profile)
    if (tests["status"] != "PASS" or review["full_tree_sha256"] != task["full_tree_sha256"] or review["verdict"] != "PASS"):
        raise Blocked("accepted snapshot required")
    files = []
    for path, size, hash_ in manifest:
        sanitize(path)
        content = (Path(snapshot_dir) / path).read_text()
        files.append(dict(path=path, sha256=hash_, bytes=size, excerpt=allowed_excerpt(profile, path, content)))
    result = dict(snapshot_sha256=sha, full_tree_sha256=task["full_tree_sha256"], files=files,
                  tests={k: tests[k] for k in ("status", "exit_code", "output_sha256", "summary")},
                  technical_review=dict(verdict=review["verdict"], model_evidence=review["model_evidence"],
                                        session_id_sha256=digest(review["session_id"].encode())),
                  sanitizer=dict(version="1", rules_sha256=digest(RULES), hits=0))
    if len(canonical(result)) > 6000:
        raise Blocked("evidence exceeds compact limit")
    return result


def check_product_payload(payload, task):
    """Scan all final keys and values. Only provenance-bound digest slots are typed."""
    wire = canonical(payload)
    if len(wire) > 6000:
        raise Blocked("evidence exceeds compact limit")
    scan = json.loads(wire)

    def verify_digest(obj, key, expected):
        if obj.get(key) != expected or not isinstance(expected, str) or not re.fullmatch("[a-f0-9]{64}", expected):
            raise Blocked("product digest binding")
        obj[key] = "<verified sha256>"

    verify_digest(scan, "code_sha256", task["code_sha256"])
    if task.get("frozen_path"):
        ev = scan["evidence"]
        verify_digest(ev, "snapshot_sha256", task["code_sha256"])
        verify_digest(ev, "full_tree_sha256", task["full_tree_sha256"])
        verify_digest(ev["sanitizer"], "rules_sha256", digest(RULES))
        verify_digest(ev["tests"], "output_sha256", task["tests"]["output_sha256"])
        session = digest(task["technical"]["session_id"].encode())
        for review in (ev["technical_review"], scan["technical_review"]):
            verify_digest(review, "session_id_sha256", session)
        sha, manifest = snapshot(task["frozen_path"], task["changed_files"])
        if sha != task["code_sha256"] or len(ev["files"]) != len(manifest):
            raise Blocked("product manifest binding")
        for entry, (path, size, blob) in zip(ev["files"], manifest):
            if (entry["path"], entry["bytes"]) != (path, size):
                raise Blocked("product file binding")
            verify_digest(entry, "sha256", blob)
    sanitize_values(scan)


def sanitize_values(data):
    # JSON escaping must not hide a match in the actual string (e.g. whitespace).
    if isinstance(data, dict):
        for key, value in data.items():
            sanitize(key)
            sanitize_values(value)
    elif isinstance(data, list):
        for item in data:
            sanitize_values(item)
    elif isinstance(data, str):
        sanitize(data)
    if isinstance(data, (dict, list)):
        sanitize(canonical(data).decode())

"""Pure validation and durable state transitions for WF-01."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath


SHA = re.compile(r"[0-9a-f]{64}\Z")
MID = re.compile(r"[A-Z0-9-]{1,38}\Z")
ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
STAGES = {"draft", "blocked", "developer", "development_finished", "tests_blocked",
          "technical_review", "rework", "product_review", "owner_decision",
          "idea_draft", "idea_ready", "idea_review", "received", "spec_authoring", "spec_frozen"}
FORBIDDEN = {"merge", "push", "deploy", "migrate", "sudo", "root", "chmod", "chown"}


class Blocked(ValueError):
    pass


def valid_invocation(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{32}", value) is not None and value != "0"*32


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return hashlib.sha256(value if isinstance(value, bytes) else canonical(value)).hexdigest()


def safe_rel(path):
    if not isinstance(path, str) or not path or "\\" in path or "\x00" in path:
        raise Blocked("invalid path")
    p = PurePosixPath(path)
    if p.is_absolute() or any(x in ("", ".", "..") for x in path.split("/")):
        raise Blocked("path escapes scope")
    return path


def dev_pair(model, effort):
    if (not isinstance(model, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", model)
            or not isinstance(effort, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", effort)):
        raise Blocked("explicit developer model and effort required")
    return {"model": model, "effort": effort}


def validate_registration(r):
    required = {"protocol", "message_id", "task_id", "spec_sha256", "requirements",
                "acceptance_criteria", "allowed_paths", "branch", "input_version",
                "dev_root", "test_profile", "owner_scope_receipt", "limits",
                "codex_model", "codex_model_verified", "hermes_effort"}
    if not isinstance(r, dict) or set(r) not in (required, required | {"codex_effort"}) or r["protocol"] != "sz-task-v1":
        raise Blocked("registration schema")
    if not MID.fullmatch(r["message_id"]) or not ID.fullmatch(r["task_id"]):
        raise Blocked("registration identity")
    if not SHA.fullmatch(r["spec_sha256"]):
        raise Blocked("spec SHA")
    if not isinstance(r["requirements"], str) or not r["requirements"].strip():
        raise Blocked("empty requirements")
    if digest(r["requirements"].encode()) != r["spec_sha256"]:
        raise Blocked("requirements differ from spec SHA")
    if not isinstance(r["acceptance_criteria"], list) or not r["acceptance_criteria"] or not all(isinstance(x, str) and x.strip() for x in r["acceptance_criteria"]):
        raise Blocked("empty criteria")
    paths = r["allowed_paths"]
    if not isinstance(paths, list) or not paths or len(paths) != len(set(paths)):
        raise Blocked("allowed paths")
    for path in paths:
        safe_rel(path)
    if not all(isinstance(r[k], str) and r[k].strip() for k in ("branch", "input_version", "dev_root", "owner_scope_receipt")):
        raise Blocked("scope fields")
    if "codex_effort" in r:
        dev_pair(r["codex_model"], r["codex_effort"])
        if r["codex_model_verified"] is not False or r["hermes_effort"] != "low":
            raise Blocked("subscription verification belongs to the launch client")
    elif r["codex_model"] not in ("gpt-6-sol", "gpt-6.1-sol", "gpt-6.2-astra") or r["codex_model_verified"] is not True or r["hermes_effort"] != "low":
        raise Blocked("unverified model profile")
    if not Path(r["dev_root"]).is_absolute() or ".." in Path(r["dev_root"]).parts:
        raise Blocked("DEV root")
    p = r["test_profile"]
    if not isinstance(p, dict) or set(p) != {"image_id", "command", "dependencies", "required_tests", "uid", "memory", "cpus", "timeout_seconds", "operator_verified"}:
        raise Blocked("test profile schema")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", p["image_id"]) or p["operator_verified"] is not True:
        raise Blocked("unverified image")
    if not isinstance(p["command"], list) or not p["command"] or not all(isinstance(x, str) and x for x in p["command"]):
        raise Blocked("test command")
    if not isinstance(p["dependencies"], list) or not isinstance(p["required_tests"], list) or not p["required_tests"]:
        raise Blocked("required tests")
    for test in p["required_tests"]:
        safe_rel(test)
    if not isinstance(p["uid"], int) or p["uid"] < 1 or not isinstance(p["timeout_seconds"], int) or p["timeout_seconds"] < 1:
        raise Blocked("test limits")
    if not isinstance(r["limits"], dict) or set(r["limits"]) != {"developer_seconds", "review_seconds", "max_rework"} or r["limits"]["max_rework"] != 2:
        raise Blocked("workflow limits")
    if any(not isinstance(r["limits"][k], int) or r["limits"][k] < 1 for k in ("developer_seconds", "review_seconds")):
        raise Blocked("timeout limits")
    return r


def validate_request(message):
    if not isinstance(message, dict) or set(message) != {"protocol", "type", "message_id", "task_id", "spec_sha256", "registration_sha256", "registration"}:
        raise Blocked("task request schema")
    if message["protocol"] != "sz-task-v1" or message["type"] != "task_request":
        raise Blocked("task request protocol")
    if not MID.fullmatch(message["message_id"]) or not ID.fullmatch(message["task_id"]) or not SHA.fullmatch(message["spec_sha256"]) or not SHA.fullmatch(message["registration_sha256"]):
        raise Blocked("task request identity")
    if (not isinstance(message["registration"], dict) or
            message["registration"].get("message_id") != message["message_id"] or
            digest(message["registration"]) != message["registration_sha256"] or
            message["registration"].get("spec_sha256") != message["spec_sha256"] or
            message["registration"].get("task_id") != message["task_id"]):
        raise Blocked("task request hash")
    return message


def validate_gateway_request(message):
    """Versioned common-chat envelope. Its content never grants execution rights."""
    if not isinstance(message, dict) or set(message) != {
        "protocol", "type", "message_id", "source_chat", "project", "work_key",
        "work_kind", "result_stage", "goal", "specification", "acceptance_criteria",
        "priority", "dependencies", "allowed_paths", "branch", "dev_root",
        "input_version", "spec_sha256", "task_id", "parent_message_id"}:
        raise Blocked("gateway schema")
    if len(canonical(message)) > 6000:
        raise Blocked("gateway exceeds 6000 UTF-8 bytes")
    if message["protocol"] != "sz-task-v2" or message["type"] != "task_request":
        raise Blocked("gateway protocol")
    if not isinstance(message["message_id"], str) or not MID.fullmatch(message["message_id"]):
        raise Blocked("message ID")
    if message["task_id"] is not None and (not isinstance(message["task_id"], str) or not ID.fullmatch(message["task_id"])):
        raise Blocked("task ID")
    if not isinstance(message["work_key"], str) or not ID.fullmatch(message["work_key"]):
        raise Blocked("work key")
    if message["work_kind"] not in ("idea", "development_spec", "review", "clarification"):
        raise Blocked("work kind")
    stages = {"idea": "concept_draft", "development_spec": "code", "review": "review", "clarification": "existing"}
    if message["result_stage"] != stages[message["work_kind"]] and (message["work_kind"], message["result_stage"]) != ("idea", "code"):
        raise Blocked("result stage")
    for key in ("source_chat", "project", "goal", "specification", "priority", "input_version"):
        if not isinstance(message[key], str) or not message[key].strip():
            raise Blocked("empty " + key)
    if message["project"] != "example":
        raise Blocked("project scope")
    for key in ("acceptance_criteria", "dependencies", "allowed_paths"):
        if not isinstance(message[key], list) or not all(isinstance(x, str) and x.strip() for x in message[key]):
            raise Blocked("invalid " + key)
    for path in message["allowed_paths"]:
        safe_rel(path)
    if message["work_kind"] != "clarification" and not message["acceptance_criteria"]:
        raise Blocked("acceptance criteria absent")
    if message["work_kind"] == "clarification" and not message["parent_message_id"]:
        raise Blocked("clarification parent absent")
    if message["parent_message_id"] is not None and (not isinstance(message["parent_message_id"], str) or not MID.fullmatch(message["parent_message_id"])):
        raise Blocked("parent message ID")
    if not isinstance(message["spec_sha256"], str) or not SHA.fullmatch(message["spec_sha256"]) or digest(message["specification"].encode()) != message["spec_sha256"]:
        raise Blocked("spec SHA mismatch")
    if not isinstance(message["branch"], str) or not isinstance(message["dev_root"], str):
        raise Blocked("DEV scope")
    return message


def register_gateway(state, message, task_id):
    validate_gateway_request(message)
    if not ID.fullmatch(task_id):
        raise Blocked("Kanban task ID")
    mid, key, sha = message["message_id"], message["work_key"], digest(message)
    prior = state["messages"].get(mid)
    if prior is not None:
        if prior != sha:
            raise Blocked("conflicting message ID")
        linked = state.get("work_keys", {}).get(message["work_key"])
        return state["tasks"][linked or task_id]
    links = state.setdefault("work_keys", {})
    if key in links and links[key] != task_id:
        raise Blocked("work key task conflict")
    task = state["tasks"].get(task_id)
    if task and task.get("work_key") != key:
        raise Blocked("task ID already belongs to another request")
    if message["task_id"] is not None and message["task_id"] != task_id:
        raise Blocked("task ID mismatch")
    if task is None:
        if message["work_kind"] == "clarification":
            raise Blocked("original request absent")
        task = {"work_key": key, "work_kind": message["work_kind"], "stage": "idea_draft" if (message["work_kind"], message["result_stage"]) == ("idea", "concept_draft") else "received",
                "reason": "awaiting admission", "run_id": None,
                "versions": [], "history": [], "author": None, "technical": None,
                "product": None, "owner": None, "used_run_ids": []}
        state["tasks"][task_id] = task
    elif message["work_kind"] != "clarification":
        if task.get("work_kind") != message["work_kind"]:
            raise Blocked("work kind conflict")
        if task["versions"] and task["versions"][0]["spec_sha256"] != message["spec_sha256"]:
            raise Blocked("work key version conflict")
        if task["versions"]:
            state["messages"][mid] = sha
            state.setdefault("duplicate_messages", {})[mid] = task["versions"][0]["message_id"]
            return task
    if message["work_kind"] == "clarification" and message["parent_message_id"] not in {v["message_id"] for v in task["versions"]}:
        raise Blocked("clarification original absent")
    task["versions"].append({"message_id": mid, "spec_sha256": message["spec_sha256"],
                             "request_sha256": sha, "work_kind": message["work_kind"], "request": message})
    task["history"].append({"stage": "received", "message_id": mid,
                            "spec_sha256": message["spec_sha256"],
                            "at": datetime.now(timezone.utc).isoformat()})
    state["messages"][mid] = sha
    links[key] = task_id
    if message["work_kind"] == "clarification" and task.get("used_run_ids"):
        task["stale_version"] = {"run_spec_sha256": task.get("run_spec_sha256"), "latest_spec_sha256": message["spec_sha256"]}
    transition(state, task_id, "idea_received" if message["work_kind"] == "idea" else "received")
    return task


def start_idea(state, task_id, run_id, approved_sha, approval_receipt):
    task = state["tasks"][task_id]
    if task["stage"] != "idea_draft" or state["active"] is not None or not ID.fullmatch(str(run_id)):
        raise Blocked("idea not authorized or executor busy")
    if approved_sha != task["versions"][-1]["spec_sha256"]:
        raise Blocked("idea approval SHA mismatch")
    if not any(r.get("task_id") == task_id and r.get("action") == "develop_idea"
               and r.get("code_sha256") == approved_sha and r.get("receipt") == approval_receipt
               and r.get("scope") == "example:" + task["work_key"]
               for r in state["receipts"].values()):
        raise Blocked("verified idea approval absent")
    if str(run_id) in task["used_run_ids"]:
        raise Blocked("run replay")
    task["stage"], task["run_id"] = "idea_review", str(run_id)
    task["run_spec_sha256"] = approved_sha
    task["used_run_ids"].append(str(run_id))
    state["active"] = [task_id, str(run_id)]
    transition(state, task_id, "idea_started")


def finish_idea(state, task_id, run_id, source_sha, report, *, author="claude"):
    task = state["tasks"][task_id]
    if task["stage"] != "idea_review" or state["active"] != [task_id, str(run_id)] or source_sha != task["run_spec_sha256"]:
        raise Blocked("idea run or version mismatch")
    if author != "claude" or not isinstance(report, dict) or not all(report.get(k) for k in ("revised_text", "alternatives", "risks", "rationale")):
        raise Blocked("idea report incomplete")
    task["author"] = author
    task["idea_report"] = report
    task["stage"] = "idea_ready"
    state["active"] = None
    task["history"].append({"stage": "idea_ready", "run_id": str(run_id), "spec_sha256": source_sha})
    transition(state, task_id, "idea_finished")


def stop_idea(state, task_id, run_id, reason):
    task = state["tasks"][task_id]
    if task["stage"] != "idea_review" or state["active"] != [task_id, str(run_id)]:
        raise Blocked("idea stop run mismatch")
    task["stage"] = "blocked"
    task["reason"] = str(reason)[:300]
    task["history"].append({"stage": "blocked", "run_id": str(run_id), "reason": task["reason"]})
    state["active"] = None
    transition(state, task_id, "blocked")


def record_idea_review(state, task_id, reviewer, verdict, reason):
    task = state["tasks"][task_id]
    if (task["stage"] != "idea_ready" or task.get("stale_version") or
            task.get("run_spec_sha256") != task["versions"][-1]["spec_sha256"] or
            str(reviewer).strip().casefold() in (str(task["author"]).strip().casefold(), str(task.get("run_id")).strip().casefold()) or
            verdict not in ("PASS", "FAIL", "BLOCKED") or not reason):
        raise Blocked("independent idea review required")
    task["technical"] = {"reviewer": reviewer, "verdict": verdict, "reason": reason}
    task["stage"] = "product_review"
    task["history"].append({"stage": "technical_review", "verdict": verdict})
    transition(state, task_id, "idea_technical_review")


def record_idea_product(state, task_id, verdict, reason):
    task = state["tasks"][task_id]
    if task["stage"] != "product_review" or task.get("run_spec_sha256") != task["versions"][-1]["spec_sha256"] or verdict not in ("PASS", "FAIL", "BLOCKED") or not reason:
        raise Blocked("idea product review schema or stage")
    task["product"] = {"verdict": verdict, "reason": reason}
    task["stage"] = "owner_decision"
    task["history"].append({"stage": "product_review", "verdict": verdict})
    transition(state, task_id, "idea_product_review")


def record_external_result(state, task_id, message_id, source_sha, result):
    """Store an externally completed result without attaching it to an older run."""
    if not MID.fullmatch(message_id) or not SHA.fullmatch(source_sha) or not isinstance(result, dict) or not result.get("summary"):
        raise Blocked("external result evidence")
    task = state["tasks"][task_id]
    known = {v["spec_sha256"] for v in task.get("versions", [])}
    if task.get("registration"):
        known.add(task["registration"]["spec_sha256"])
    if source_sha not in known:
        raise Blocked("external result source SHA mismatch")
    if task.get("run_id") is not None and task.get("stage") not in ("blocked", "owner_decision"):
        raise Blocked("active local run cannot accept external result")
    marker = digest([task_id, message_id, source_sha, result])
    if message_id in state["messages"]:
        if state["messages"][message_id] != marker:
            raise Blocked("external result conflict")
        return task
    state["messages"][message_id] = marker
    task["external"] = {"message_id": message_id, "source_sha256": source_sha,
                        "summary": result["summary"], "status": "unreviewed"}
    task["history"].append({"stage": "external_result", "message_id": message_id,
                            "source_sha256": source_sha})
    transition(state, task_id, "external_result", message_id)
    return task


def record_owner_decision(state, task_id, verdict, reason):
    task = state["tasks"][task_id]
    if task["stage"] != "owner_decision" or verdict not in ("accepted", "rejected", "blocked") or not reason:
        raise Blocked("owner decision schema or stage")
    if task.get("owner") is not None:
        if task["owner"] == {"verdict": verdict, "reason": reason}:
            return
        raise Blocked("owner decision already recorded")
    task["owner"] = {"verdict": verdict, "reason": reason}
    task["history"].append({"stage": "owner_decision_recorded", "verdict": verdict})
    transition(state, task_id, "owner_decision", "owner_recorded")


def read_relative(root, path, limit=1_000_000):
    """Read a regular, single-link file without following worker-controlled symlinks."""
    import stat
    parts = safe_rel(path).split("/")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open(root, flags)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        with os.fdopen(os.open(parts[-1], os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY, dir_fd=fd), "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
                raise Blocked("unsafe or oversized file")
            data = f.read(limit + 1)
            if len(data) > limit:
                raise Blocked("oversized file")
            return data
    finally:
        os.close(fd)


def snapshot(root, paths):
    root = Path(root).resolve(strict=True)
    parts = []
    for path in sorted(paths):
        safe_rel(path)
        f = root / path
        if f.is_symlink() or not f.is_file() or not f.resolve().is_relative_to(root):
            raise Blocked("missing or unsafe artifact")
        data = read_relative(root, path)
        parts.append([path, len(data), digest(data)])
    if not parts:
        raise Blocked("empty snapshot")
    return digest(parts), parts


def qualified_worker(result, profile=None):
    if not isinstance(result, dict) or result.get("exit_code") != 0 or result.get("turn_completed") is not True or result.get("is_error") is not False:
        raise Blocked("worker did not complete successfully")
    if not isinstance(result.get("report"), str) or not result["report"].strip():
        raise Blocked("missing developer report")
    if result.get("status") not in ("done", "blocked", "needs_input"):
        raise Blocked("ambiguous worker status")
    if result["status"] != "done" and result.get("blocker_kind") not in ("test_environment", "external_material"):
        raise Blocked("unqualified blocker")
    if profile and (result.get("model") != profile["model"] or profile.get("role") != "codex_dev"):
        raise Blocked("worker differs from run profile")
    if not result.get("model") or result.get("reasoning") != (profile["effort"] if profile else "medium"):
        raise Blocked("model evidence absent")
    return result


def product_request(reg, run_id, sha, review, evidence, changed_files):
    if review.get("verdict") != "PASS" or not SHA.fullmatch(sha) or not evidence or not changed_files:
        raise Blocked("product review prerequisites")
    for p in changed_files:
        safe_rel(p)
        if p not in reg["allowed_paths"]:
            raise Blocked("changed file outside scope")
    mid = "SZ-PR-" + digest([reg["task_id"], run_id, sha])[:24].upper()
    result = {"protocol": "sz-review-v1", "type": "product_review_request", "message_id": mid,
              "task_id": reg["task_id"], "run_id": run_id, "code_sha256": sha,
              "requirements": reg["requirements"], "acceptance_criteria": reg["acceptance_criteria"],
              "technical_review": review, "evidence": evidence, "changed_files": changed_files}
    if len(canonical(result)) > 6000:
        raise Blocked("review request exceeds compact evidence limit")
    return result


def product_reply(message, request):
    if not isinstance(message, dict) or set(message) != {"protocol", "sender", "recipient", "type", "message_id", "payload"}:
        raise Blocked("product reply schema")
    if (message["protocol"], message["sender"], message["recipient"], message["type"]) != ("sz-handoff-v1", "chatgpt", "hermes", "knowledge_draft"):
        raise Blocked("product reply protocol")
    if message["message_id"] != "SZ-PROD-" + request["message_id"] or len(message["payload"].encode()) > 6000:
        raise Blocked("product reply identity or size")
    try:
        payload = json.loads(message["payload"])
    except (TypeError, ValueError) as exc:
        raise Blocked("product payload JSON") from exc
    if not isinstance(payload, dict) or payload.get("task_id") != request["task_id"] or payload.get("run_id") != request["run_id"] or payload.get("code_sha256") != request["code_sha256"] or payload.get("verdict") not in ("PASS", "FAIL", "BLOCKED") or not payload.get("reason"):
        raise Blocked("product reply correlation")
    return payload


class StateStore:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)

    @contextmanager
    def locked(self):
        with (self.directory / ".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            path = self.directory / "state.json"
            state = json.loads(path.read_text()) if path.exists() else {"tasks": {}, "messages": {}, "outbox": {}, "active": None, "receipts": {}}
            yield state
            tmp = self.directory / ".state.tmp"
            with tmp.open("w") as f:
                os.fchmod(f.fileno(), 0o600)
                json.dump(state, f, ensure_ascii=False, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            fd = os.open(self.directory, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)


def enqueue(state, key, kind, task_id, run_id=None, sha=None, detail=""):
    state["outbox"].setdefault(key, {"kind": kind, "task_id": task_id, "run_id": run_id,
                                     "sha": sha, "detail": detail, "status": "pending", "attempts": 0,
                                     "at": datetime.now(timezone.utc).isoformat()})


def transition(state, task_id, kind, suffix=""):
    from .bridge import status_body
    task = state["tasks"][task_id]
    task["last_activity"] = datetime.now(timezone.utc).isoformat()
    sha = task.get("code_sha256") or task.get("run_spec_sha256") or (task.get("versions") or [{}])[-1].get("spec_sha256") or task.get("registration_sha")
    run_id = task.get("run_id")
    marker = f"{task_id}:{run_id or '-'}:{sha or '-'}:{task['stage']}:{suffix}" if suffix else f"{task_id}:{run_id or '-'}:{sha or '-'}:{task['stage']}"
    body = status_body(state, task_id, "UPDATE-" + digest(marker)[:24].upper())
    body["type"] = "status_update"
    state["outbox"].setdefault("issue:" + marker, {"kind": "issue_status", "body": canonical(body).decode(), "status": "pending", "attempts": 0, "task_id": task_id})
    enqueue(state, "telegram:" + marker, kind, task_id, run_id, sha, task.get("reason", ""))
    state["outbox"].setdefault("kanban:" + marker, {"kind": "kanban_status", "body": canonical(body).decode(), "status": "pending", "attempts": 0, "task_id": task_id})


def register(state, reg, *, trusted=False):
    validate_registration(reg)
    mid = reg["message_id"]
    sha = digest(reg)
    if mid in state["messages"] and state["messages"][mid] != sha:
        raise Blocked("conflicting message ID")
    old = state["tasks"].get(reg["task_id"])
    if old:
        if old.get("registration_sha") == sha:
            state["messages"][mid] = sha
            return old
        if old.get("work_kind") == "idea":
            raise Blocked("idea cannot bind development registration")
        if old.get("work_kind") != "development_spec" or old.get("registration"):
            raise Blocked("immutable registration conflict")
        request = old["versions"][-1]["request"]
        if (reg["task_id"] != state.get("work_keys", {}).get(old["work_key"], reg["task_id"]) or
                reg["spec_sha256"] != request["spec_sha256"] or
                reg["allowed_paths"] != request["allowed_paths"] or reg["branch"] != request["branch"] or
                reg["dev_root"] != request["dev_root"]):
            raise Blocked("gateway registration scope mismatch")
        old.update({"registration": reg, "registration_sha": sha, "stage": "blocked", "reason": "owner authorization unverified",
                    "code_sha256": None, "rework_count": 0, "developer": None, "tests": None, "request": None})
        state["messages"][mid] = sha
        transition(state, reg["task_id"], "registration")
        return old
    stage = "draft" if trusted else "blocked"
    item = {"registration": reg, "registration_sha": sha, "stage": stage, "run_id": None,
            "code_sha256": None, "rework_count": 0, "developer": None, "tests": None,
            "technical": None, "product": None, "request": None, "used_run_ids": [], "history": [],
            "reason": "" if trusted else "owner authorization unverified"}
    state["tasks"][reg["task_id"]] = item
    state["messages"][mid] = sha
    transition(state, reg["task_id"], "registration")
    return item


def start(state, task_id, run_id):
    task = state["tasks"][task_id]
    if task["stage"] not in ("draft", "rework") or state["active"] is not None:
        raise Blocked("executor busy or task not authorized")
    if not ID.fullmatch(str(run_id)):
        raise Blocked("run ID")
    if str(run_id) in task["used_run_ids"]:
        raise Blocked("run ID replay")
    if state.get("state_version") == 2:
        reg = task["registration"]
        pair = dev_pair(reg["codex_model"], reg.get("codex_effort"))
        marker = state["runs"].get(str(run_id), {})
        if marker.get("role") != "codex_dev" or any(marker["profile"].get(k) != v for k, v in pair.items()):
            raise Blocked("developer profile not bound to admitted job")
    task["stage"] = "developer"
    task["previous_sha256"] = task["code_sha256"]
    task["run_id"] = str(run_id)
    task["used_run_ids"].append(str(run_id))
    task["developer"] = None
    task["tests"] = None
    task["technical"] = None
    task["product"] = None
    task["request"] = None
    state["active"] = [task_id, str(run_id)]
    transition(state, task_id, "started")


def finish_development(state, task_id, run_id, result, sha, files):
    task = state["tasks"][task_id]
    if task["stage"] != "developer" or state["active"] != [task_id, str(run_id)] or task["run_id"] != str(run_id):
        raise Blocked("run mismatch")
    qualified_worker(result, state.get("runs", {}).get(str(run_id), {}).get("profile"))
    if result["status"] != "done":
        raise Blocked("developer did not report done")
    if not SHA.fullmatch(sha) or not files or any(p not in task["registration"]["allowed_paths"] for p in files):
        raise Blocked("snapshot or scope mismatch")
    if task.get("previous_sha256") == sha:
        raise Blocked("rework did not produce a new snapshot")
    task["developer"] = result
    task["code_sha256"] = sha
    task["changed_files"] = files
    task["stage"] = "development_finished"
    task["history"].append({"stage": "development_finished", "run_id": str(run_id),
                            "code_sha256": sha, "developer": result})
    state["active"] = None
    transition(state, task_id, "development_finished")


def record_tests(state, task_id, run_id, sha, test_result):
    task = state["tasks"][task_id]
    if task["stage"] != "development_finished" or task["run_id"] != str(run_id) or task["code_sha256"] != sha:
        raise Blocked("test snapshot mismatch")
    if not isinstance(test_result, dict) or test_result.get("snapshot_sha256") != sha or test_result.get("status") not in ("PASS", "FAIL", "BLOCKED"):
        raise Blocked("test evidence")
    task["tests"] = test_result
    task["history"].append({"stage": "tests", "run_id": str(run_id),
                            "code_sha256": sha, "tests": test_result})
    task["stage"] = "tests_blocked" if test_result["status"] == "BLOCKED" else "technical_review"
    transition(state, task_id, "tests")


def record_review(state, task_id, run_id, sha, review):
    task = state["tasks"][task_id]
    if task["stage"] not in ("technical_review", "tests_blocked") or task["run_id"] != str(run_id) or task["code_sha256"] != sha:
        raise Blocked("review snapshot mismatch")
    if not isinstance(review, dict) or review.get("snapshot_sha256") != sha or review.get("verdict") not in ("PASS", "FAIL", "BLOCKED") or not review.get("reason"):
        raise Blocked("review evidence")
    verdict = review["verdict"]
    if task["tests"]["status"] != "PASS" and verdict == "PASS":
        verdict = "BLOCKED"
    defects = review.get("confirmed_defects") or []
    if not isinstance(defects, list):
        raise Blocked("defect evidence schema")
    for defect in defects:
        if (not isinstance(defect, dict) or set(defect) != {"path", "criterion", "evidence"}
                or defect["path"] not in task["registration"]["allowed_paths"]
                or defect["criterion"] not in task["registration"]["acceptance_criteria"]
                or not isinstance(defect["evidence"], str) or not defect["evidence"].strip()):
            raise Blocked("unconfirmed or out-of-scope defect")
    task["technical"] = {**review, "verdict": verdict}
    task["history"].append({"stage": "technical_review", "run_id": str(run_id),
                            "code_sha256": sha, "technical": task["technical"]})
    if verdict == "PASS":
        task["stage"] = "product_review"
    elif verdict == "FAIL" and task["rework_count"] < 2 and defects:
        task["stage"] = "rework"
        task["rework_count"] += 1
    else:
        task["stage"] = "owner_decision"
    transition(state, task_id, "technical_review")


def accept_product(state, task_id, message):
    task = state["tasks"][task_id]
    mid = message.get("message_id") if isinstance(message, dict) else None
    if mid in state["messages"] and task.get("product") is not None:
        if state["messages"][mid] != digest(message):
            raise Blocked("conflicting product reply")
        return task
    if task["stage"] != "product_review" or not task["request"]:
        raise Blocked("product reply out of stage")
    payload = product_reply(message, task["request"])
    mid = message["message_id"]
    md = digest(message)
    if mid in state["messages"]:
        if state["messages"][mid] != md:
            raise Blocked("conflicting product reply")
        return task
    state["messages"][mid] = md
    task["product"] = payload
    task["history"].append({"stage": "product_review", "run_id": task["run_id"],
                            "code_sha256": task["code_sha256"], "product": payload})
    task["stage"] = "owner_decision"
    transition(state, task_id, "product_review")
    return task


def stop(state, task_id, run_id, reason, evidence=None):
    task = state["tasks"][task_id]
    if task["run_id"] != str(run_id):
        raise Blocked("stop run mismatch")
    task["stage"] = "owner_decision"
    task["reason"] = str(reason)[:300]
    if evidence is not None:
        task["failure_evidence"] = evidence
    task["history"].append({"stage": "owner_decision", "run_id": str(run_id),
                            "code_sha256": task["code_sha256"], "reason": task["reason"]})
    if state["active"] == [task_id, str(run_id)]:
        state["active"] = None
    transition(state, task_id, "blocked")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_file(path, data, mode=0o640):
    import uuid
    path = Path(path)
    tmp = path.with_name("." + uuid.uuid4().hex)
    try:
        with os.fdopen(os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode), "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        sync_dir(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


def migrate_state(store, *, dry_run=False):
    # Dry-run must not rewrite even the formatting of a v1 state file.
    path = store.directory / "state.json"
    if dry_run:
        version = json.loads(path.read_bytes()).get("state_version", 1) if path.exists() else 1
        if version not in (1, 2):
            raise Blocked("unknown state version")
        return {"from": version, "to": 2}
    with store.locked() as state:
        version = state.get("state_version", 1)
        if version == 2:
            return
        if version != 1:
            raise Blocked("unknown state version")
        data = path.read_bytes() if path.exists() else canonical(state)
        backups = store.directory / "backups"
        backups.mkdir(exist_ok=True, mode=0o700)
        atomic_file(backups / ("state.v1." + digest(data) + ".json"), data, 0o600)
        for key in ("runs", "cursors", "admissions", "knowledge"):
            state.setdefault(key, {})
        state.setdefault("policy", None)
        state.setdefault("migrations", []).append({"from": 1, "to": 2, "backup_sha256": digest(data)})
        state["state_version"] = 2


def admit(state, task_id, policy, action, now=None):
    from .policy import check_scope
    task = state["tasks"][task_id]
    check_scope(state, task, policy, action, now)
    version = task["versions"][-1]
    receipt = {"task_id": task_id, "route": task["work_kind"], "spec_sha256":
               (task.get("registration") or version)["spec_sha256"],
               "registration_sha256": task.get("registration_sha"), "policy_id": policy["policy_id"],
               "policy_sha256": digest(policy), "action": action,
               "admitted_at": (now or datetime.now(timezone.utc)).isoformat()}
    import uuid
    receipt["admission_nonce"] = uuid.uuid4().hex
    state["admissions"][receipt["admission_nonce"]] = receipt
    if task["stage"] == "spec_frozen" and action == "develop":
        task["stage"] = "draft"
    return receipt


def begin_spec(state, task_id, run_id):
    task = state["tasks"][task_id]
    if task["stage"] not in ("received", "idea_draft") or state["active"] or run_id in task["used_run_ids"]:
        raise Blocked("author stage mismatch")
    task["stage"] = "spec_authoring"
    task["run_id"] = run_id
    task["used_run_ids"].append(run_id)
    task["run_spec_sha256"] = task["versions"][-1]["spec_sha256"]
    state["active"] = [task_id, run_id]
    transition(state, task_id, "started")


def finish_spec(state, task_id, run_id, reg, session_id):
    task = state["tasks"][task_id]
    if task["stage"] != "spec_authoring" or state["active"] != [task_id, run_id] or task.get("stale_version"):
        raise Blocked("author binding changed")
    validate_registration(reg)
    task.update(registration=reg, registration_sha=digest(reg), stage="spec_frozen",
                author_session=session_id, code_sha256=None, rework_count=0, reason="")
    state["active"] = None
    transition(state, task_id, "spec_frozen")


def end_run(state, marker, status, reason, evidence=None):
    task_id, run_id = marker["task_id"], marker["run_id"]
    task = state["tasks"][task_id]
    if state["active"] != [task_id, run_id]:
        raise Blocked("active run mismatch")
    marker["status"] = status
    task["stage"] = "owner_decision"
    task["reason"] = reason
    task["failure_evidence"] = evidence or {}
    task["history"].append({"stage": "owner_decision", "run_id": run_id, "reason": reason})
    state["active"] = None
    transition(state, task_id, "blocked", run_id)


def mark_run_uncertain(state, marker, reason, evidence=None):
    marker["liveness"] = "uncertain"
    end_run(state, marker, "uncertain", reason, evidence)


def stop_by_owner(state, marker, reason, evidence=None):
    end_run(state, marker, "stopped_by_owner", reason, evidence)


def stop_critical(state, marker, reason, evidence=None):
    end_run(state, marker, "stopped_critical", reason, evidence)


def record_owner_command(state, doc):
    nonce, task_id, run_id = doc["nonce"], doc["task_id"], doc.get("run_id")
    task = state["tasks"][task_id]
    if nonce in state["receipts"]:
        raise Blocked("command replay")
    cmd, args = doc["command"], doc["args"]
    if cmd == "decision":
        if run_id and run_id not in (task.get("run_id"),task.get("last_model_run")):
            raise Blocked("decision run mismatch")
        record_owner_decision(state, task_id, args["verdict"], args["reason"])
    elif cmd == "reconcile_delivery":
        event = state["outbox"][args["key"]]
        if (event.get("task_id") != task_id or event["status"] != "sending"
                or args["status"] not in ("pending", "sent")):
            raise Blocked("delivery reconciliation scope")
        event["status"] = args["status"]
    elif cmd == "publish":
        previous = task.get("publication")
        retry = bool(previous) and previous.get("status") == "failed"
        if (task["stage"] != "owner_decision" or (task.get("owner") or {}).get("verdict") != "accepted"
                or task.get("run_id") != run_id or (previous and not retry) or (task.get("publish_requested") and not retry)):
            raise Blocked("publish stage mismatch")
        if retry:
            # The owner's new signature repeats a failed publication of the same accepted code. The publisher still refuses an
            # existing branch, so an attempt that already wrote to GitHub cannot create a second pull request.
            attempts = task.setdefault("publication_attempts", [])
            if len(attempts) >= 4:
                raise Blocked("publication retries exhausted")
            attempts.append(task.pop("publication"))
            task["publication_retry"] = True
        task["publish_requested"] = run_id
        transition(state, task_id, "publish_requested", run_id)
    elif cmd == "cancel_pending":
        if task["stage"] != "product_review" or task["run_id"] != run_id or not task.get("request"):
            raise Blocked("pending request mismatch")
        event = state["outbox"][task["request"]["message_id"]]
        if event["status"] == "pending":
            event["status"] = "cancelled"
        task["stage"] = "owner_decision"
        transition(state, task_id, "owner_decision")
    else:
        marker = state["runs"][run_id]
        if marker["task_id"] != task_id:
            raise Blocked("owner run binding")
        if cmd == "stop" and state["active"] == [task_id, run_id] and not marker.get("stop_accepted"):
            marker.update(status="stopping", stop_reason="owner", completion_race=False)
        elif cmd == "relaunch" and task["stage"] == "owner_decision" and marker["status"] in ("uncertain", "stopped_by_owner", "stopped_critical"):
            if state["active"] or task.get("owner") or task.get("last_model_run") != run_id:
                raise Blocked("superseded run")
            task.pop("dispatch_blocked", None)
            task["stage"] = marker["prior_stage"]
            task["relaunch_from"] = run_id
        else:
            raise Blocked("owner command stage")
    state["receipts"][nonce] = {"receipt": digest(doc), "task_id": task_id, "action": cmd}


def begin_auxiliary(state, task_id, run_id, role):
    task = state["tasks"][task_id]
    stages = {"workspace_prepare": {"spec_frozen"}, "claude_review": {"technical_review", "tests_blocked", "received", "idea_ready"},
              "claude_idea": {"idea_draft"}}
    if task["stage"] not in stages[role] or state["active"] or run_id in task["used_run_ids"]:
        raise Blocked("auxiliary stage mismatch")
    state["active"] = [task_id, run_id]
    task["used_run_ids"].append(run_id)
    if role == "claude_idea":
        task.update(stage="idea_review", run_id=run_id, run_spec_sha256=task["versions"][-1]["spec_sha256"])
    transition(state, task_id, "started", run_id)


def finish_document_review(state, task_id, review):
    task = state["tasks"][task_id]
    if task["work_kind"] == "review" and task["stage"] == "received":
        task.update(stage="owner_decision", technical=review)
        transition(state, task_id, "technical_review")
    elif task["stage"] == "idea_ready":
        record_idea_review(state, task_id, review["session_id"], review["verdict"], review["reason"])
    else:
        raise Blocked("document review stage")


def apply_task_approval(state, doc, receipt, cfg):
    task_id = doc["task_id"]
    task = state["tasks"][task_id]
    if task.get("task_approval", {}).get("nonce") == doc["nonce"]:
        raise Blocked("approval replay")
    if state["receipts"][doc["nonce"]]["receipt"] != receipt:
        raise Blocked("verified receipt absent")
    if doc["action"] == "start":
        reg = task["registration"]
        dev_pair(reg["codex_model"], reg.get("codex_effort"))
        if (task["stage"] != "blocked"
                or reg["test_profile"] != cfg["profiles"]["tests"]
                or reg["dev_root"] != str(Path(cfg["workspaces"]) / task_id)
                or digest(reg) != doc["code_sha256"] or doc["scope"] != reg["owner_scope_receipt"]):
            raise Blocked("task approval scope mismatch")
        if not task.get("versions"):
            task["versions"] = [{"message_id": reg["message_id"], "spec_sha256": reg["spec_sha256"],
                                 "request":{"allowed_paths":reg["allowed_paths"],"specification":reg["requirements"], "dependencies":[]}}]
        task.update(stage="draft",work_kind="development_spec")
    elif (task["stage"] != "idea_draft" or doc["code_sha256"] != task["versions"][-1]["spec_sha256"]
          or doc["scope"] != "example:" + task["work_key"]):
        raise Blocked("idea approval scope mismatch")
    task["task_approval"] = dict(doc,receipt=receipt)
    from .baseline import check_task, required_slice
    if doc["action"] == "start":
        check_task(cfg, task_id, task, None)
    else:
        required_slice(cfg)
    transition(state,task_id,"authorized")


def task_admission(state, task_id, action, cfg):
    task = state["tasks"][task_id]
    grant = task.get("task_approval") or {}
    from .policy import instant
    if (grant.get("consumed") or grant.get("action") != {"develop":"start","spec_author":"develop_idea"}.get(action)
            or instant(grant["expires_at"]) <= datetime.now(timezone.utc)
            or grant["receipt"] != state["receipts"][grant["nonce"]]["receipt"]):
        raise Blocked("task approval unavailable")
    if grant["action"] == "start" and digest(task["registration"]) != grant["code_sha256"]:
        raise Blocked("approved registration changed")
    if grant["action"] == "develop_idea" and task["versions"][-1]["spec_sha256"] != grant["code_sha256"]:
        raise Blocked("approved idea changed")
    receipt = dict(task_id=task_id,action=action,admission_nonce=grant["nonce"],approval_receipt=grant["receipt"],
                   registration_sha256=task.get("registration_sha"),admitted_at=datetime.now(timezone.utc).isoformat())
    state["admissions"][grant["nonce"]] = receipt
    grant["consumed"] = True
    return receipt


def retry_interrupted_test(state, task_id):
    task = state["tasks"][task_id]
    if (task["stage"] != "tests_blocked" or task["tests"].get("reason") != "broker restart"
            or len(task["test_attempts"][task["run_id"]]) >= 2):
        raise Blocked("test retry not eligible")
    task["stage"] = "development_finished"
    transition(state,task_id,"test_retry",task["run_id"])


def block_stage(state, task_id, reason):
    task = state["tasks"][task_id]
    if state["active"] is not None:
        raise Blocked("cannot abandon active run")
    task.update(stage="owner_decision",reason=reason)
    task["history"].append(dict(stage="owner_decision",reason=reason,run_id=task.get("run_id")))
    transition(state,task_id,"blocked",digest(reason))

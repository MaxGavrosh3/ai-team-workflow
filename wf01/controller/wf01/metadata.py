"""Offline reduction of a closed, independently owned native client invocation."""
import hashlib
import json
import os
import pwd
import re
import stat
import sys
import uuid
from datetime import datetime
from pathlib import Path

from .config import RELEASE, regular_stream
from .core import Blocked, ID, canonical, dev_pair, digest, sync_dir, valid_invocation

BASE = Path("/var/lib/sz-wf01")
SOURCE = BASE / "native-stream"
RESULTS = BASE / "attestations"
MAX_RECORD = 1 << 20
MAX_STREAM = 512 << 20


class Pending(Blocked):
    """The successful worker exit may precede systemd OnSuccess publication."""


def require(condition):
    if not condition:
        raise Blocked("model_not_evidenced")


def identity(name):
    return pwd.getpwnam("sz-wf01-" + name)


def check_root(base):
    for ancestor in base.parents:
        st = ancestor.lstat()
        require(st.st_uid == 0 and stat.S_ISDIR(st.st_mode) and not st.st_mode & 0o022)


def protected(path, base, owner, group):
    # Only the trusted writer and root can rename a checked component.
    relative = path.relative_to(base)
    require(".." not in relative.parts)
    for entry in (base, *(base.joinpath(*relative.parts[:i]) for i in range(1, len(relative.parts) + 1))):
        st = entry.lstat()
        require(st.st_uid == owner and st.st_gid == group and not st.st_mode & 0o027)
        if entry != path:
            require(stat.S_ISDIR(st.st_mode))
        else:
            require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
    stream = regular_stream(path)
    actual = os.fstat(stream.fileno())
    if (actual.st_dev, actual.st_ino, actual.st_mode, actual.st_uid, actual.st_gid, actual.st_nlink) != (
            st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, 1):
        stream.close()
        raise Blocked("model_not_evidenced")
    return stream


def unique_fields(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def bounded_doc(stream):
    with stream:
        raw = stream.read(16385)
    require(len(raw) <= 16384)
    doc = json.loads(raw, object_pairs_hook=unique_fields)
    require(isinstance(doc, dict))
    return doc


def events(stream, expected_sha):
    sha = hashlib.sha256()
    size = 0
    with stream:
        for line in iter(lambda: stream.readline(MAX_RECORD + 1), b""):
            size += len(line)
            require(size <= MAX_STREAM and len(line) <= MAX_RECORD and line.endswith(b"\n"))
            sha.update(line)
            event = json.loads(line, object_pairs_hook=unique_fields)
            require(isinstance(event, dict))
            yield event, line
    require(sha.hexdigest() == expected_sha)


def monitored_invocation(rid, env):
    iid = env.get("MONITOR_INVOCATION_ID", "")
    require(bool(ID.fullmatch(rid)) and env.get("MONITOR_UNIT") == f"sz-wf01-codex@{rid}.service"
            and env.get("MONITOR_SERVICE_RESULT") == "success" and valid_invocation(iid))
    return iid


def project(job, rid, base, owner, group, cli_pin, monitor):
    folder = base / rid

    def opened(name):
        return protected(folder / name, base, owner, group)

    require(bool(ID.fullmatch(rid)))
    signed = job["job_sha256"]
    require(job["run_id"] == rid and digest({k: v for k, v in job.items() if k != "job_sha256"}) == signed)
    from . import appserver
    profile = job["profile"]
    pair = dev_pair(profile["model"], profile["effort"])
    require(job["kind"] == "codex_exec" and job["role"] == profile["role"] == "codex_dev"
            and profile["selection"] == "subscription_catalog" and profile["fallback"] is None)
    seal = bounded_doc(opened("closed.json"))
    launch = bounded_doc(opened("launch.json"))
    invocation = monitored_invocation(rid, monitor)
    if job.get("codex_transport") == "exec_jsonl":
        from . import execjsonl
        require(launch == execjsonl.launch_record(cli_pin, job, invocation))
        require(set(seal) == {"launch_sha256", "returncode", "stdout_sha256"}
                and seal["launch_sha256"] == digest(launch))
        turn = execjsonl.verify(opened("stdout"), seal["stdout_sha256"],
                                dict(job, returncode=seal["returncode"]), None, mode="dev")
        return exec_projection(job, invocation, seal["stdout_sha256"], turn)
    require("codex_transport" not in job)
    selection = launch.get("subscription", {})
    catalog_sha = selection.get("catalog_entry_sha256", "")
    require(isinstance(catalog_sha, str) and re.fullmatch("[0-9a-f]{64}", catalog_sha)
            and selection == dict(pair, account_type="chatgpt", catalog_entry_sha256=catalog_sha))
    require(launch == dict(run_id=rid, invocation_id=invocation, job_sha256=signed, subscription=selection,
                           executable_sha256=cli_pin["sha256"], argv_sha256=digest(appserver.argv(cli_pin, job["cwd"])),
                           stdin_sha256=job["prompt_sha256"]))
    require(set(seal) == {"launch_sha256", "returncode", "rpc_sha256", "rollout_sha256"}
            and seal["launch_sha256"] == digest(launch) and type(seal["returncode"]) is int and seal["returncode"] == 0)
    turn = appserver.replay(opened("rpc.jsonl"), seal["rpc_sha256"], job)
    contexts = rollout_contexts(events(opened("rollout.jsonl"), seal["rollout_sha256"]), job, turn, pair)
    result = dict(run_id=rid, job_sha256=signed, invocation_id=invocation, stdout_sha256=digest(appserver.output(turn)),
                  rpc_sha256=seal["rpc_sha256"], rollout_sha256=seal["rollout_sha256"], thread_id=turn.thread, turn_contexts=contexts)
    require(len(canonical(result)) <= 16384)
    return result


def exec_projection(job, invocation, stdout_sha, turn):
    return dict(codex_transport="exec_jsonl", run_id=job["run_id"], job_sha256=job["job_sha256"],
                invocation_id=invocation, stdout_sha256=stdout_sha, thread_id=turn["thread_id"],
                final_sha256=turn["final_sha256"], profile=job["profile"])


def require_rollout_permissions(payload):
    # No pinned turn_context sample. Neither a legacy sandbox_policy nor
    # thread/start provenance identifies the policy of this particular turn.
    raise Blocked("model_not_evidenced: unverified turn_context permissions")


def patch_paths(text):
    # 0.177.3 apply-patch/src/{parser,streaming_parser}.rs. Extract path headers only.
    require(isinstance(text, str))
    lines = text.strip().replace("\r\n", "\n").split("\n")
    require(lines[0] == "*** Begin Patch" and lines[-1] == "*** End Patch")
    changes = []
    for line in lines[1:-1]:
        # Before an update hunk the native parser also accepts indented headers.
        require(not (line.startswith(" ") and line.lstrip().startswith("***")))
        if line == "*** End of File" or line.startswith(("+", "-", " ", "@@")) or not line:
            continue
        if line.startswith("*** Move to: "):
            require(changes and changes[-1]["kind"] == {"type": "update"})
            changes[-1]["kind"]["move_path"] = line[len("*** Move to: "):]
            continue
        header = re.fullmatch(r"\*\*\* (Add|Delete|Update) File: (.+)", line)
        require(header)
        changes.append(dict(path=header[2], kind=dict(type=header[1].lower()), diff=""))
    return changes


def patch_changes(changes):
    # protocol/src/protocol.rs FileChange is a tagged value keyed by path.
    require(isinstance(changes, dict))
    result = []
    for path, change in changes.items():
        require(isinstance(change, dict))
        op = change.get("type")
        if op == "update":
            require(set(change) == {"type", "unified_diff", "move_path"})
            result.append(dict(path=path, kind=dict(type=op, move_path=change["move_path"]),
                               diff=change["unified_diff"]))
        else:
            require(op in ("add", "delete") and set(change) == {"type", "content"})
            result.append(dict(path=path, kind=dict(type=op), diff=change["content"]))
    return result


def patch_event(payload, turn):
    event = payload["type"]
    fields = {"type", "call_id", "changes"}
    require(isinstance(payload.get("call_id"), str) and payload["call_id"])
    if event == "patch_apply_begin":
        fields.update(("turn_id", "auto_approved"))
        require(payload.get("auto_approved") is True)
    elif event == "patch_apply_end":
        fields.update(("turn_id", "stdout", "stderr", "success", "status"))
        require(payload.get("success") is True and payload.get("status") == "completed"
                and payload.get("stderr") == "" and isinstance(payload.get("stdout"), str))
    require(set(payload) == fields)
    turn.changes(patch_changes(payload["changes"]))


def rollout_contexts(rows, job, turn, pair):
    from . import appserver
    contexts = []
    session = None
    for event, line in rows:
        kind, payload = event.get("type"), event.get("payload")
        require(isinstance(payload, dict))
        if session is None:
            require(kind == "session_meta")
            session = payload["id"]
            require(session == turn.thread and datetime.fromisoformat(event["timestamp"]) >= datetime.fromisoformat(job["created_at"]))
        else:
            require(kind in ("turn_context", "response_item", "event_msg"))
        for key, expected in (("turn_id", turn.turn), ("turnId", turn.turn),
                              ("thread_id", turn.thread), ("threadId", turn.thread)):
            require(key not in payload or payload[key] == expected)
        require(not any(payload.get(k) for k in ("dynamic_tools", "dynamicTools", "mcp_servers", "reroute")))
        turn.profile(payload)
        if kind == "turn_context":
            efforts = [payload[k] for k in ("effort", "reasoning_effort", "model_reasoning_effort", "reasoningEffort")
                       if k in payload]
            require(not contexts and payload["turn_id"] == turn.turn and payload["model"] == pair["model"]
                    and efforts and all(value == pair["effort"] for value in efforts)
                    and payload.get("cwd") == job["cwd"])
            require_rollout_permissions(payload)
            contexts.append(dict(pair, turn_id=turn.turn, event_sha256=digest(line)))
        elif kind == "response_item":
            item = payload["type"]
            require(item in ("reasoning", "message", "function_call", "custom_tool_call",
                             "function_call_output", "custom_tool_call_output"))
            if item in ("function_call", "custom_tool_call"):
                if payload.get("name") == "apply_patch":
                    require(item == "custom_tool_call" and isinstance(payload.get("call_id"), str)
                            and payload["call_id"] and payload.get("namespace") is None
                            and payload.get("status") in (None, "completed")
                            and set(payload) <= {"type", "name", "input", "id", "call_id", "status", "namespace"})
                    turn.changes(patch_paths(payload.get("input")))
                else:
                    require(payload.get("name") == "update_plan")
        elif kind == "event_msg":
            require(set(event) <= {"timestamp", "type", "payload"} and "error" not in payload)
            event_type = payload.get("type")
            passive = appserver.passive_name(event_type)
            turn.check_fields(payload, passive=passive)
            require("item" not in payload or event_type in ("item_started", "item_completed"))
            if event_type in ("patch_apply_begin", "patch_apply_updated", "patch_apply_end"):
                patch_event(payload, turn)
            elif event_type in ("item_started", "item_completed"):
                item = payload.get("item")
                require(isinstance(item, dict))
                aliases = {"user_message": "userMessage", "agent_message": "agentMessage", "file_change": "fileChange"}
                name = item.get("type")
                require(isinstance(name, str))
                if name == "FileChange":
                    require(event_type == "item_completed" and set(item) == {
                        "type", "id", "changes", "status", "stdout", "stderr"}
                        and isinstance(item["id"], str) and item["id"] and item["status"] == "completed"
                        and isinstance(item["stdout"], str) and item["stderr"] == "")
                    turn.changes(patch_changes(item.get("changes")))
                else:
                    turn.item(dict(item, type=aliases.get(name, name)))
            elif event_type == "token_count":
                require(appserver.passive_fields(payload, {"type", "thread_id", "turn_id", "info", "rate_limits",
                        "total_token_usage", "last_token_usage", "model_context_window", "input_tokens",
                        "cached_input_tokens", "output_tokens", "reasoning_output_tokens", "total_tokens",
                        "primary", "secondary", "used_percent", "window_minutes", "resets_at"}))
            else:
                require(event_type in ("task_started", "task_complete", "user_message",
                        "agent_message", "agent_reasoning", "agent_reasoning_raw_content", "turn_diff", "plan_update")
                        or passive)
    require(session and len(contexts) == 1)
    return contexts


def publish(directory, rid, data):
    tmp = directory / ("." + uuid.uuid4().hex)
    try:
        with os.fdopen(os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o640), "wb") as stream:
            stream.write(canonical(data))
            stream.flush()
            os.fsync(stream.fileno())
        target = directory / (rid + ".json")
        try:
            os.link(tmp, target)
        except FileExistsError:
            require(bounded_doc(regular_stream(target)) == data)
    finally:
        tmp.unlink(missing_ok=True)
    sync_dir(directory)


def collect(rid):
    client, meta, ctl, worker = map(identity, ("client", "meta", "ctl", "codex"))
    require(len({client.pw_uid, meta.pw_uid, ctl.pw_uid, worker.pw_uid, 0}) == 5 and os.geteuid() == meta.pw_uid)
    check_root(SOURCE)
    check_root(RESULTS)
    st = RESULTS.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == meta.pw_uid and st.st_gid == ctl.pw_gid
            and stat.S_IMODE(st.st_mode) == 0o2750)
    job = bounded_doc(regular_stream(Path(os.environ["CREDENTIALS_DIRECTORY"]) / "job.json"))
    monitored_invocation(rid, os.environ)
    require(job.get("run_id") == rid)
    cli_pin = json.loads((RELEASE / "MANIFEST.json").read_bytes())["cli_pins"]["codex"]
    publish(RESULTS, rid, project(job, rid, SOURCE, client.pw_uid, meta.pw_gid, cli_pin, os.environ))


if __name__ == "__main__":
    try:
        collect(sys.argv[1])
    except (OSError, KeyError, TypeError, ValueError):
        sys.exit("BLOCKED model_not_evidenced")

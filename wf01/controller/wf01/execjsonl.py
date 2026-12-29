"""Evidence for a strict subset of pinned exec ThreadEvent."""
import hashlib
import json
import tomllib
from pathlib import PurePosixPath
from uuid import UUID

from . import appserver, metadata
from .core import ID, Blocked, digest, safe_rel
from .metadata import require


TARGET = "acceptance.txt"
BINARY = ("/home/operator/.hermes/example/lab/wf01-final-permanent-02/"
          "devkit-01773/kit/bin/codex")


def exec_argv_dev(no_shell=False):
    """#36, with strict config and an explicit exec override for root -a."""
    options = ["--disable", "shell_tool"] if no_shell else []
    return [BINARY, "-a", "never", "exec", *options, "--ignore-user-config", "--ignore-rules",
            "--strict-config", "--sandbox", "workspace-write",
            "-c", 'approval_policy="never"', "-c", "sandbox_workspace_write.network_access=false",
            "-m", "gpt-6.3-astra", "-c", 'model_reasoning_effort="medium"',
            "--json", "-o", "../astra-id-result.md", "-"]


def capture_dir(rid):
    if not isinstance(rid, str) or not ID.fullmatch(rid):
        raise Blocked("run ID")
    return metadata.SOURCE / rid


def capture_targets_denied(cfg, rid, cwd, writable=None) -> bool:
    """Check only lexical coverage by wf01, without resolving symlinks."""
    try:
        out = capture_dir(rid)
        cwd = PurePosixPath(cwd)
        for path in (out, cwd):
            if path.anchor != "/":
                return False
            safe_rel(str(path)[1:])
    except (TypeError, ValueError):
        return False

    if (cwd.is_relative_to(metadata.SOURCE) or cwd.is_relative_to(out)
            or out.is_relative_to(cwd)):
        return False

    rules = appserver.filesystem(cwd, writable)
    if rules.get(str(cwd)) != ("write" if writable is None else "read"):
        return False  # cwd collided with a fixed deny key

    # A more specific grant can reopen the directory or a captured file.
    if any(access != "deny" and PurePosixPath(root).is_relative_to(out)
           for root, access in rules.items()):
        return False
    for root in (out, *out.parents):
        if str(root) in rules:
            return rules[str(root)] == "deny"
    return False


def exec_argv_qualification(cfg, rid, cwd):
    """Offline candidate only. Supply the entire named profile even with user config ignored."""
    if not capture_targets_denied(cfg, rid, cwd):
        raise Blocked("capture not isolated")
    argv = exec_argv_dev(no_shell=True)
    if argv[-3:] != ["-o", "../astra-id-result.md", "-"] or argv.count("-o") != 1:
        raise Blocked("capture not isolated")
    del argv[-3:-1]
    sandbox = argv.index("--sandbox")
    del argv[sandbox:sandbox + 2]
    network = argv.index("sandbox_workspace_write.network_access=false")
    del argv[network - 1:network + 1]

    # Reuse the pinned profile serialization without importing App Server options.
    native = appserver.argv({"path": BINARY}, str(PurePosixPath(cwd)))
    profile = [value for flag, value in zip(native, native[1:])
               if flag == "-c" and value.startswith(("default_permissions=", "permissions."))]
    name = appserver.PERMISSIONS
    if (len(profile) != 3 or profile[0] != f'default_permissions="{name}"'
            or not profile[1].startswith(f"permissions.{name}.filesystem={{")
            or profile[2] != f"permissions.{name}.network.enabled=false"):
        raise Blocked("capture not isolated")
    # Check the serialized candidate without rewriting any permission.
    try:
        rules = tomllib.loads(profile[1])["permissions"][name]["filesystem"]
    except tomllib.TOMLDecodeError as exc:
        raise Blocked("capture not isolated") from exc
    denied = {PurePosixPath(path) for path, mode in rules.items() if mode == "deny"}
    if any(parent in denied for path in denied for parent in path.parents):
        raise Blocked("nested deny")
    argv[sandbox:sandbox] = [arg for value in profile for arg in ("-c", value)]
    return argv


def installed_argv(pin, job):
    from .core import dev_pair
    profile = job["profile"]
    pair = dev_pair(profile["model"], profile["effort"])
    require(pair == {"model": "gpt-6.3-astra", "effort": "medium"})
    writable = job["allowed_paths"]
    require(isinstance(writable, list) and writable)
    require(job["profile_id"] == "codex_main" and capture_targets_denied({}, job["run_id"], job["cwd"], writable))
    # Keep every named permission and disabled capability of the installed profile.
    native = appserver.argv(pin, job["cwd"], writable)
    require(native[:5] == [pin["path"], "app-server", "--listen", "stdio://", "--strict-config"])
    return [pin["path"], "-a", "never", "exec", "--ignore-user-config", "--ignore-rules",
            "--strict-config", "--disable", "shell_tool", *native[5:],
            # The bundled entry forces code mode and sub-agents over the disabled features.
            "-c", "model_catalog_json=" + json.dumps(str(appserver.RELEASE / "config/model-catalog.json")),
            "-m", pair["model"], "-c", "model_reasoning_effort=" + json.dumps(pair["effort"]),
            "--json", "-"]


def launch_record(pin, job, invocation):
    return dict(run_id=job["run_id"], invocation_id=invocation, job_sha256=job["job_sha256"],
                executable_sha256=pin["sha256"], argv_sha256=digest(installed_argv(pin, job)),
                stdin_sha256=job["prompt_sha256"])


def _text(value):
    require(isinstance(value, str))
    return value.encode("utf-8")


def _changes(item, cwd, allowed):
    require(isinstance(item["changes"], list) and item["changes"])
    paths = set()
    for change in item["changes"]:
        require(isinstance(change, dict) and change.keys() == {"path", "kind"})
        require(change["kind"] in ("add", "delete", "update"))
        # No filesystem access, resolution or normalization of traversal.
        path = safe_rel(change["path"].removeprefix(cwd + "/"))
        require(path in allowed and path not in paths)
        paths.add(path)
    return paths


def _reduce(events, job, changed_paths, mode, *, reserve_git_checked=False):
    require(type(job["returncode"]) is int and job["returncode"] == 0)
    require(mode in ("dev", "qualification"))
    first = next(events)
    thread = first["thread_id"]
    require(job.get("thread_id", thread) == thread)
    require(isinstance(thread, str) and str(UUID(thread)) == thread)
    cwd = job["cwd"]
    require(cwd.startswith("/") and safe_rel(cwd[1:]))
    require(isinstance(job["allowed_paths"], list))
    allowed = {safe_rel(p) for p in job["allowed_paths"]}
    projection = changed_paths is None
    if projection:
        require(mode == "dev" and job.get("codex_transport") == "exec_jsonl"
                and job.get("kind") == "codex_exec" and allowed and not reserve_git_checked)
    else:
        require(isinstance(changed_paths, (list, tuple, set, frozenset)))
        expected = {safe_rel(p) for p in changed_paths}
        require(expected and len(expected) == len(changed_paths) and expected <= allowed)
    require(first == dict(type="thread.started", thread_id=thread))
    require(next(events) == dict(type="turn.started"))
    pending, seen, paths = {}, set(), set()
    commands = file_changes = 0
    final = None
    for event in events:
        if final is not None:
            require(event.keys() == {"type", "usage"} and event["type"] == "turn.completed")
            usage = event["usage"]
            require(isinstance(usage, dict) and usage.keys() == {
                "input_tokens", "cached_input_tokens", "cache_write_input_tokens",
                "output_tokens", "reasoning_output_tokens"})
            require(all(type(v) is int and 0 <= v < 2**63 for v in usage.values()))
            # Exhaust the iterator to check the stream digest and forbid trailing events.
            require(next(events, None) is None)
            if projection:
                # A client report, never a statement about the actual Git delta.
                return dict(thread_id=thread, final_sha256=final, report=report)
            if paths != expected:
                # Only reserve check independently verifies this exact one-file edit.
                if not (reserve_git_checked is True and mode == "dev"
                        and job.get("mode") == "DEV-reserve"
                        and job["allowed_paths"] == [TARGET]
                        and expected == allowed and not paths and commands >= 1):
                    raise Blocked("stream paths mismatch")
            return dict(thread_id=thread, command_count=commands, final_sha256=final,
                        usage=usage, paths=sorted(paths), file_change_count=file_changes,
                        path_evidence="file_change" if paths else "git_only")

        require(event.keys() == {"type", "item"} and event["type"] in ("item.started", "item.completed"))
        item = event["item"]
        require(isinstance(item, dict))
        key, kind = item["id"], item["type"]
        require(_text(key) and key not in seen)
        start = event["type"] == "item.started"
        if kind == "agent_message":
            require(not start and key not in pending and item.keys() == {"type", "id", "text", "phase"})
            require(item["phase"] in ("commentary", "final_answer"))
            text = _text(item["text"])
            if item["phase"] == "final_answer":
                require(not pending and item["text"].strip())
                final = digest(text)
                report = item["text"]
            seen.add(key)
            continue

        if kind == "command_execution":
            require(mode == "dev")
            commands += int(start)
            require(item.keys() == {"type", "id", "command", "aggregated_output", "exit_code", "status"})
            require(_text(item["command"]))
            _text(item["aggregated_output"])
            code = item["exit_code"]
            require(code is None if start else type(code) is int and code == 0)
            payload = item["command"]
        elif kind == "file_change":
            require(item.keys() == {"type", "id", "changes", "status"})
            paths.update(_changes(item, cwd, allowed))
            file_changes += int(start)
            payload = item["changes"]
        else:
            raise Blocked("unsupported exec item")
        if start:
            require(item["status"] == "in_progress" and key not in pending)
            pending[key] = (kind, payload)
        else:
            require(item["status"] == "completed" and pending.pop(key) == (kind, payload))
            seen.add(key)
    raise Blocked("incomplete exec turn")


def verify(stream, expected_sha, job, changed_paths, mode, *, reserve_git_checked=False):
    """None requests installed report projection only. Other modes retain exact path checks."""
    try:
        with stream:
            if reserve_git_checked is True and mode == "dev" and job.get("mode") == "DEV-reserve":
                # Diagnose the exact input on the same descriptor. The parser still
                # verifies the bytes it consumes, including its own EOF check.
                sha = hashlib.sha256()
                remaining = metadata.MAX_STREAM
                while chunk := stream.read(min(65536, remaining + 1)):
                    remaining -= len(chunk)
                    require(remaining >= 0)
                    sha.update(chunk)
                if sha.hexdigest() != expected_sha:
                    raise Blocked("stdout SHA-256 mismatch")
                stream.seek(0)
            events = (row for row, _ in metadata.events(stream, expected_sha))
            return _reduce(events, job, changed_paths, mode, reserve_git_checked=reserve_git_checked)
    except Blocked:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, StopIteration, RecursionError, OSError):
        raise Blocked("invalid exec evidence") from None


def _sample_rows(raw, sha, count):
    from io import BytesIO

    require(type(raw) is bytes and len(raw) <= metadata.MAX_STREAM)
    rows = []
    for row, line in metadata.events(BytesIO(raw), sha):
        require(len(rows) < count and b"\x00" not in line and not line.startswith(b"\xef\xbb\xbf"))
        line.decode("utf-8")
        rows.append(row)
    require(len(rows) == count)
    return rows


def compare_dev_sample(session, projection, stdout, *, session_sha, projection_sha, stdout_sha):
    """Compare only DEV 2/3 projections against external pins. Never authorize a run."""
    cwd = ("/home/operator/.hermes/example/lab/wf01-final-permanent-02/"
           "permission-completion/named-budget3/second/task")
    thread = "01a2702a-b554-72b3-9b5b-750305edbece"
    turn = "01a2702a-bbca-71a3-9479-16130d4ec7e6"
    call_id = "call_ed95bc281aff482aae3def3323574dbc"
    try:
        meta, = _sample_rows(session, session_sha, 1)
        context, call, output = _sample_rows(projection, projection_sha, 3)
        first, started, note, opening, closing, final, completed = _sample_rows(stdout, stdout_sha, 7)
        require(meta == dict(type="session_meta", payload=dict(id=thread)))
        require(first == dict(type="thread.started", thread_id=meta["payload"]["id"]))

        # DEV alone adds a home deny. Match the one observed leaf literally.
        rules = appserver.filesystem(cwd) | {"/home/operator": "deny"}
        require(rules.pop(":root") == "read")
        entries = [dict(path=dict(type="path", path=p), access=a) for p, a in sorted(rules.items())]
        entries.append(dict(path=dict(type="special", value=dict(kind="root")), access="read"))
        arg0 = "/home/operator/.codex/tmp/arg0-linux/codex-arg00QmrUE"
        entries.append(dict(path=dict(type="path", path=arg0), access="read"))
        profile = dict(type="managed", network="restricted",
                       file_system=dict(type="restricted", entries=entries))
        require(context == dict(turn_id=turn, cwd=cwd, model="gpt-6.3-astra", effort="medium",
                                approval_policy="never", permission_profile=profile))
        # nested is a heuristic from the extractor, not an inventory of tools.
        require(call == dict(type="custom_tool_call", name="exec", call_id=call_id,
                             nested=["tools.apply_patch"]))
        require(output == dict(type="custom_tool_call_output", name=None, call_id=call_id, nested=[]))

        # No process return code or independent Git delta in these inputs.
        require(started == dict(type="turn.started"))
        for event, key, phase in ((note, "item_0", "commentary"), (final, "item_2", "final_answer")):
            text = event["item"]["text"]
            require(_text(text).strip())
            require(event == dict(type="item.completed", item=dict(
                id=key, type="agent_message", text=text, phase=phase)))
        change = dict(id="item_1", type="file_change", changes=[dict(path=cwd + "/" + TARGET, kind="update")])
        require(opening == dict(type="item.started", item=dict(change, status="in_progress")))
        require(closing == dict(type="item.completed", item=dict(change, status="completed")))
        usage = completed["usage"]
        require(completed == dict(type="turn.completed", usage=usage))
        require(isinstance(usage, dict) and usage.keys() == {
            "input_tokens", "cached_input_tokens", "cache_write_input_tokens",
            "output_tokens", "reasoning_output_tokens"})
        require(all(type(v) is int and 0 <= v < 2**63 for v in usage.values()))
        return dict(scope="DEV-sample-only", stdout_thread_id=thread, projected_turn_id=turn,
                    file_change_count=1, command_count=0, nested_hint=call["nested"])
    except Blocked:
        raise
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Blocked("invalid DEV sample") from None

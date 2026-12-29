"""One private stdio client for the pinned native App Server. No listener or RPC forwarding."""
import fcntl
import hashlib
import json
import os
import re
import select
import stat
import subprocess
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from threading import Lock

from . import metadata
from .config import RELEASE, artifact_sha, trusted_file
from .core import Blocked, ID, atomic_file, canonical, dev_pair, digest, read_relative, safe_rel, sync_dir, valid_invocation

# Pin-specific switches. No native file-change isolation has been established.
DISABLED = ("apps", "plugins", "hooks", "plugin_hooks", "multi_agent", "multi_agent_v2",
            "runtime_agent_instances", "browser_use", "browser_use_external", "computer_use",
            "code_mode", "code_mode_host", "js_repl", "image_generation", "view_image",
            "remote_control", "standalone_web_search", "search_tool", "tool_search",
            "skill_mcp_dependency_install", "request_permissions_tool", "goals")
ITEMS = {"agentMessage", "userMessage", "reasoning", "plan", "fileChange"}
DELTAS = {
    "item/agentMessage/delta", "item/reasoning/textDelta", "item/reasoning/summaryTextDelta",
    "item/reasoning/summaryPartAdded", "item/plan/delta", "turn/diff/updated", "turn/plan/updated",
    "thread/tokenUsage/updated",
}


ACCESS_TARGETS = ("client-home sentinel", "private RPC journal", "wrapper capture FD",
                  "App Server stdin", "App Server stdout", "App Server stderr")
ACCESS_FAILURES = {(i, mode): f"model_not_evidenced: {target} {mode} from workspace command"
                   for i, target in enumerate(ACCESS_TARGETS) for mode in ("readable", "writable")}

# These fixed diagnostics can be relayed from an exit record without exposing worker text.
PUBLIC_ERRORS = frozenset(ACCESS_FAILURES.values()) | {
    "model_not_evidenced: installed tool namespace, capture and private FD isolation unverified",
    "model_not_evidenced: capture requires separate client identity",
    "model_not_evidenced: fresh private invocation sessions mount required",
    "model_not_evidenced: workspace command access probe inconclusive",
    "model_not_evidenced: inherited client descriptor in workspace command",
    "model_not_evidenced: client process reachable by workspace signal-zero probe",
    "model_not_evidenced: unsafe client home", "model_not_evidenced: capture digest mismatch",
    "unsafe capture owner or permissions", "unsafe private sessions directory", "capture overlaps worker-write path",
    "ChatGPT subscription required", "model/effort unavailable in subscription catalog",
    "unexpected configured capability", "untrusted configuration layer", "native profile mismatch",
    "unexpected native notification or reroute", "effective thread profile, root or sandbox mismatch",
    "effective disabled capabilities unconfirmed", "effective project trust or sandbox mismatch",
    "unexpected native tool capability",
    "unexpected MCP inventory or early turn", "project-local configuration or skills present", "cli_pin_mismatch",
    # Fixed texts of the developer launch checks: without them the owner only sees a generic mismatch.
    "unsafe workspace handoff", "invalid client run binding", "transport binding", "start content binding",
    "recorded start content differs", "unsafe writable file", "oversized exec stream", "profile mismatch",
    "model_not_evidenced",
}


def check(condition, reason):
    if not condition:
        raise Blocked(reason)


PERMISSIONS = "wf01"
CLIENT_PARENT = metadata.BASE / "home-client"


# Codex protects these names inside every writable root and bwrap has to create the missing ones.
PROTECTED_NAMES = (".git", ".agents", ".codex", ".aws")


def filesystem(cwd, writable=None):
    # Cover the whole client home (including transient files), capture and session bind source.
    rules = {":root": "read", str(cwd): "write", str(CLIENT_PARENT): "deny",
             str(metadata.SOURCE): "deny", "/proc": "deny", "/run": "deny", "/tmp": "deny", "/var/tmp": "deny"}
    if writable is not None:
        # Only the named files are writable; the directory stays read-only, as its OS mode already is.
        rules[str(cwd)] = "read"
        for name in writable:
            check(not set(safe_rel(name).split("/")) & set(PROTECTED_NAMES), "protected path in writable scope")
            target = f"{cwd}/{name}"
            rules[target] = "write"
            # A file cannot contain these. Naming them stops Codex from trying to mask them inside it.
            rules.update({f"{target}/{reserved}": "write" for reserved in PROTECTED_NAMES})
    return rules


def effective_permissions(config, cwd):
    if (config.get("default_permissions") != PERMISSIONS or config.get("sandbox_mode") is not None
            or config.get("sandbox_workspace_write") is not None):
        return False
    profiles = config.get("permissions")
    if not isinstance(profiles, dict) or set(profiles) != {PERMISSIONS}:
        return False
    profile = profiles[PERMISSIONS]
    if not isinstance(profile, dict):
        return False
    # The pin emits null for unset network options and profile metadata.
    network = profile.get("network")
    fs = profile.get("filesystem")
    return (all(k in ("network", "filesystem") or v is None for k, v in profile.items())
            and isinstance(network, dict) and network.get("enabled") is False
            and all(k == "enabled" or v is None for k, v in network.items())
            and isinstance(fs, dict) and fs == dict(filesystem(cwd), glob_scan_max_depth=None))


def sandbox(cwd):
    # Legacy projection only. The cwd is carried separately in runtimeWorkspaceRoots.
    return dict(type="workspaceWrite", writableRoots=[], networkAccess=False,
                excludeTmpdirEnvVar=True, excludeSlashTmp=True)


def argv(pin, cwd, writable=None):
    args = [pin["path"], "app-server", "--listen", "stdio://", "--strict-config",
            "-c", 'forced_login_method="chatgpt"', "-c", 'web_search="disabled"',
            "-c", 'approval_policy="never"', "-c", "mcp_servers={}",
            "-c", "default_permissions=" + json.dumps(PERMISSIONS),
            "-c", f"permissions.{PERMISSIONS}.filesystem={{" + ",".join(
                json.dumps(path) + "=" + json.dumps(mode) for path, mode in filesystem(cwd, writable).items()) + "}",
            "-c", f"permissions.{PERMISSIONS}.network.enabled=false",
            "-c", 'projects = { ' + json.dumps(cwd, ensure_ascii=False) + ' = { trust_level = "untrusted" } }']
    for name in DISABLED:
        args.extend(("--disable", name))
    return args


class RpcStreamError(Blocked):
    pass


def parse_line(line):
    if not line:
        raise RpcStreamError("EOF")
    if len(line) > metadata.MAX_RECORD:
        raise RpcStreamError("oversized frame")
    if not line.endswith(b"\n"):
        raise RpcStreamError("incomplete frame")
    obj = json.loads(line, object_pairs_hook=metadata.unique_fields)
    check(isinstance(obj, dict), "invalid private RPC object")
    return obj


def record_rpc(line, raw, sha):
    obj = parse_line(line)
    check(raw.tell() + len(line) <= metadata.MAX_STREAM, "private RPC capture limit")
    check(raw.write(line) == len(line), "short RPC capture write")
    sha.update(line)
    return obj


class Rpc:
    def __init__(self, read, send):
        self.read, self.send = read, send

    def call(self, seq, method, params, notify):
        self.send(dict(id=seq, method=method, params=params))
        while True:
            row = self.read()
            if "id" not in row:
                notify(row)
                continue
            check(type(row["id"]) is int and row["id"] == seq and set(row) == {"id", "result"}
                  and isinstance(row["result"], dict), "unexpected RPC request, response or error")
            return row["result"]


# 0.177.3 experimental AccountUpdatedNotification. Routing discovery may
# finish between replies. This event cannot establish subscription proof.
PLANS = ("free go plus pro prolite promax team self_serve_business_prolite "
         "self_serve_business_usage_based business ent26 hc_consumption law finserv "
         "enterprise_cbp_automation enterprise_cbp_usage_based enterprise edu edu_plus "
         "edu_pro sci sci_plus unknown").split()


def quiet(row):
    check(not {"error", "warning"} & row.keys(), "unexpected preflight notification")
    if row.get("method") == "account/updated":
        params = row.get("params")
        check(set(row) <= {"method", "params", "emittedAtMs"}
              and ("emittedAtMs" not in row or type(row["emittedAtMs"]) is int
                   and 0 <= row["emittedAtMs"] < 2**63)
              and isinstance(params, dict) and set(params) <= {"authMode", "planType", "reason"}
              and params.get("authMode") == "chatgpt"
              and (params.get("planType") is None or params["planType"] in PLANS)
              and params.get("reason") in (None, "workspaceRoutingReady", "unknown"),
              "unexpected preflight notification")
        return
    if row.get("method") == "remoteControl/status/changed":
        params = row.get("params")
        check(set(row) == {"method", "params", "emittedAtMs"} and type(row["emittedAtMs"]) is int
              and isinstance(params, dict)
              and set(params) == {"status", "serverName", "installationId", "environmentId"}
              and params["status"] == "disabled" and params["environmentId"] is None
              and all(isinstance(params[k], str) for k in ("serverName", "installationId")),
              "unexpected preflight notification")
        return
    method = row.get("method")
    check(set(row) <= {"method", "params", "emittedAtMs"} and type(row.get("emittedAtMs", 0)) is int
          and isinstance(row.get("params"), dict) and "error" not in row["params"]
          and (method == "account/rateLimits/updated" or passive_name(method)),
          "unexpected preflight notification")
    Turn(None).check_fields(row["params"], passive=True)


def expected_warning(root, home):
    return ("Project-local config, hooks, and exec policies are disabled in the following folders until the project is trusted, but skills still load.\n"
            f"    1. {root}/.codex\n"
            f"       To load project-local config, hooks, and exec policies, add {root} as a trusted project in {home}/config.toml.\n")


def exact_warning(row, root, home):
    t = row.get("emittedAtMs")
    return (type(t) is int and 0 <= t < 2**63 and
            row == dict(method="configWarning", emittedAtMs=t,
                        params=dict(summary=expected_warning(root, home), details=None)))


def startup_reader(read, root, home, guard):
    def checked():
        nonlocal guard
        row = read()
        if guard is not None and exact_warning(row, root, home):
            guard()
            guard = None
            row = read()
        check(row.get("method") not in ("configWarning", "warning", "error") and "error" not in row,
              "unexpected preflight notification")
        return row
    return checked


def initialize(rpc, home):
    init = rpc.call(1, "initialize", {"clientInfo": {"name": "wf01", "version": "1"},
                    "capabilities": {"experimentalApi": True}}, quiet)
    check(init.get("codexHome") == str(home), "unexpected App Server CODEX_HOME")
    rpc.send({"method": "initialized"})


def preflight(rpc, job, home):
    pair = dev_pair(job["profile"]["model"], job["profile"]["effort"])
    initialize(rpc, home)
    check_effective_config(rpc, job["cwd"])
    account = rpc.call(2, "account/read", {"refreshToken": False}, quiet)
    check(isinstance(account.get("account"), dict) and account["account"].get("type") == "chatgpt", "ChatGPT subscription required")
    cursor, seen, matches = None, set(), []
    while True:
        page = rpc.call(10 + len(seen), "model/list", {"modelProvider": "openai", "includeHidden": False,
                        "cursor": cursor}, quiet)
        for row in page["data"]:
            if pair["model"] in (row["id"], row["model"]):
                matches.append(row)
        cursor = page.get("nextCursor")
        if cursor is None:
            break
        check(isinstance(cursor, str) and cursor and cursor not in seen and len(seen) < 128, "invalid catalog cursor")
        seen.add(cursor)
    check(len(matches) == 1 and matches[0]["id"] == matches[0]["model"] == pair["model"] and matches[0]["hidden"] is False
          and pair["effort"] in [v["reasoningEffort"] for v in matches[0]["supportedReasoningEfforts"]],
          "model/effort unavailable in subscription catalog")
    return dict(account_type="chatgpt", model=pair["model"], effort=pair["effort"],
                catalog_entry_sha256=digest(matches[0]))


def check_effective_config(rpc, cwd):
    layers = rpc.call(200, "config/read", {"cwd": cwd, "includeLayers": True}, quiet)
    check(isinstance(layers["layers"], list) and any(layer["name"]["type"] == "sessionFlags"
          for layer in layers["layers"]), "effective config unavailable")
    for layer in layers["layers"]:
        source = layer["name"]["type"]
        check(source in ("packagedDefaults", "sessionFlags", "system")
              or (source == "user" and not layer["config"])
              or (source == "project" and (layer.get("disabledReason") or not layer["config"])),
              "untrusted configuration layer")
    config = layers["config"]
    check(all(config.get(k) == {} for k in ("mcp_servers", "plugins", "model_providers"))
          and "hooks" in config and config["hooks"] in (None, {})
          and config.get("web_search") == "disabled", "unexpected configured capability")
    check(config.get("projects") == {cwd: {"trust_level": "untrusted"}}
          and config.get("forced_login_method") == "chatgpt" and config.get("approval_policy") == "never"
          and effective_permissions(config, cwd),
          "effective project trust or sandbox mismatch")
    features = config.get("features", {})
    check(isinstance(features, dict) and all(features.get(name) is False for name in DISABLED),
          "effective disabled capabilities unconfirmed")


def passive_fields(value, keys):
    if isinstance(value, dict):
        return set(value) <= keys and all(passive_fields(v, keys) for v in value.values())
    if isinstance(value, list):
        return all(passive_fields(v, keys) for v in value)
    return True


def passive_name(name):
    if not isinstance(name, str) or not name or name.strip() != name or name in DELTAS:
        return False
    # Reserved RPC namespaces and control events from ServerNotification / EventMsg.
    name = name.lower()
    return not (name.startswith(("model/", "item/", "turn/", "model_", "item_", "turn_",
                                 "remotecontrol/", "fs/", "process/", "account/updated", "account/login/",
                                 "thread/started", "thread/status/", "thread/readstate/", "thread/settings/",
                                 "thread/goal/", "thread/queue/", "thread/environment/", "thread/project/",
                                 "thread/archived", "thread/unarchived", "thread/reverted", "thread/deleted",
                                 "thread/closed", "thread_rolled_back", "thread_settings_", "thread_goal_",
                                 "thread_queue_", "environment_", "sub_agent_", "private_session_", "session_configured",
                                 "externalagentconfig/", "skills/", "project/", "app/", "elicitation_"))
                or re.search(r"error|warn|reroute|approv|request|permission|sandbox|command|exec_|tool|mcp|"
                             r"function_?call|patch|profile|terminal|hook|collab|web_search|image_generation|auth|shutdown|"
                             r"review_mode|raw_?response|realtime|guardian|file_?change", name))


class Turn:
    def __init__(self, job):
        self.job = job
        self.thread = self.turn = self.report = None
        self.started = self.completed = self.thread_started = False

    def bind(self, field, value):
        check(isinstance(value, str) and ID.fullmatch(value) and getattr(self, field) in (None, value),
              "unexpected private RPC " + field)
        setattr(self, field, value)

    def capabilities(self, obj):
        for key in ("dynamicTools", "dynamic_tools", "mcpServers", "mcp_servers", "selectedCapabilityRoots"):
            check(not obj.get(key), "unexpected native tool capability")

    def changes(self, changes):
        reason = "unexpected native tool capability"
        paths = self.job.get("allowed_paths")
        check(isinstance(paths, list) and paths and isinstance(changes, list) and changes, reason)
        # Compare exact spellings without following any paths from a transcript.
        allowed = {safe_rel(path) for path in paths}
        allowed |= {str(Path(self.job["cwd"]) / path) for path in allowed}
        for change in changes:
            check(isinstance(change, dict) and set(change) == {"path", "kind", "diff"}
                  and isinstance(change["diff"], str) and isinstance(change["path"], str)
                  and change["path"] in allowed, reason)
            kind = change["kind"]
            check(isinstance(kind, dict) and kind.get("type") in ("add", "delete", "update")
                  and set(kind) <= ({"type", "move_path"} if kind["type"] == "update" else {"type"}), reason)
            move = kind.get("move_path")
            check(move is None or isinstance(move, str) and move in allowed, reason)

    def item(self, item, completed=False):
        check(isinstance(item, dict) and isinstance(item.get("type"), str) and item["type"] in ITEMS,
              "unexpected native tool capability")
        self.profile(item)
        if item["type"] == "fileChange":
            check(set(item) <= {"id", "type", "status", "changes"}
                  and item.get("status", "inProgress") in ("inProgress", "completed"),
                  "unexpected native tool capability")
            self.changes(item.get("changes"))
        if completed and item["type"] == "agentMessage":
            check(isinstance(item["text"], str) and item["text"], "empty developer report")
            self.report = item["text"]

    def profile(self, obj):
        self.capabilities(obj)
        cwd = self.job["cwd"] if self.job is not None else None
        for key, expected in (("activePermissionProfile", {"id": PERMISSIONS, "extends": None}),
                              ("permissions", PERMISSIONS), ("permissionProfile", PERMISSIONS),
                              ("runtimeWorkspaceRoots", [cwd]), ("cwd", cwd),
                              ("sandbox", sandbox(cwd)), ("approvalPolicy", "never")):
            check(key not in obj or self.job is not None and canonical(obj[key]) == canonical(expected),
                  "native profile mismatch")
        check(not {"sandboxPolicy", "sandbox_mode", "sandbox_workspace_write"} & obj.keys(),
              "native profile mismatch")
        check("modelProvider" not in obj or self.job is not None and obj["modelProvider"] == "openai",
              "native provider mismatch")
        for key in ("model", "effort", "reasoningEffort", "model_reasoning_effort", "reasoning_effort"):
            if key in obj:
                check(self.job is not None, "native profile mismatch")
                expected = self.job["profile"]["model" if key == "model" else "effort"]
                check(obj[key] == expected, "native profile mismatch")

    def check_fields(self, obj, *, passive=False):
        reason = "unexpected native notification or reroute"
        if isinstance(obj, list):
            for value in obj:
                self.check_fields(value, passive=passive)
        elif isinstance(obj, dict):
            self.profile(obj)
            if passive:
                check(not {"item", "changes", "method", "request", "call_id", "callId"} & obj.keys(), reason)
                check(obj.get("success", True) is True and obj.get("status") not in
                      ("failed", "error", "interrupted", "declined", "systemError"), reason)
                if "type" in obj:
                    check(passive_name(obj["type"]), reason)
            check(obj.get("type") not in ("systemError", "error", "commandExecution", "command_execution",
                                          "mcpToolCall", "dynamicToolCall", "model_rerouted"), reason)
            for key, value in obj.items():
                if key in ("threadId", "thread_id", "turnId", "turn_id"):
                    expected = self.thread if key.startswith("thread") else self.turn
                    check(expected is not None and value == expected, reason)
                check(key not in ("warning", "reroute", "tool", "tools", "command", "toolCall",
                                  "function_call", "custom_tool_call", "approval", "approval_policy",
                                  "permission_profile", "sandbox_policy", "model_provider")
                      and (key != "error" or value is None), reason)
                self.check_fields(value, passive=passive)

    def notification(self, row):
        method = row.get("method")
        check(set(row) <= {"method", "params", "emittedAtMs"} and isinstance(method, str)
              and isinstance(row.get("params"), dict) and type(row.get("emittedAtMs", 0)) is int,
              "unexpected client request")
        q = row["params"]
        passive = method == "account/rateLimits/updated" or passive_name(method)
        self.check_fields(q, passive=passive or method in DELTAS)
        check("error" not in q, "unexpected native notification or reroute")
        if passive:
            return
        if method == "thread/started":
            check(set(q) == {"thread"} and not self.thread_started and not self.started, "extra thread")
            self.thread_started = True
            check(q["thread"].get("turns") == [], "unexpected MCP inventory or early turn")
            self.bind("thread", q["thread"]["id"])
            return
        check(self.thread is not None and self.thread == q.get("threadId"), "foreign thread")
        if method == "thread/status/changed":
            check(set(q) == {"threadId", "status"} and q["status"] in
                  ({"type": "idle"}, {"type": "notLoaded"}, {"type": "active", "activeFlags": []}),
                  "unexpected native notification or reroute")
            return
        if method == "thread/readState/changed":
            check(passive_fields(q, {"threadId", "readState", "firstUnread", "revision", "type", "turnId"})
                  and isinstance(q.get("readState"), dict)
                  and q["readState"].get("firstUnread") in (None, {"type": "threadStart"},
                                                          {"type": "turn", "turnId": self.turn}),
                  "unexpected native notification or reroute")
            return
        if method in ("turn/started", "turn/completed"):
            check(set(q) == {"threadId", "turn"} and isinstance(q["turn"], dict), "unexpected turn boundary")
            turn = q["turn"]
            self.bind("turn", turn["id"])
            check(turn.get("error") is None and not self.completed, "unexpected turn boundary")
            messages = []
            for item in turn.get("items", []):
                self.item(item)
                if item["type"] == "agentMessage":
                    messages.append(item["text"])
            check(not messages or messages[-1] == self.report, "ambiguous terminal report")
            if method == "turn/started":
                check(not self.started and turn["status"] == "inProgress", "unexpected turn start")
                self.started = True
            else:
                check(self.started and turn["status"] == "completed" and self.report, "incomplete native turn")
                self.completed = True
            return
        check(self.started and not self.completed and self.turn == q.get("turnId"), "foreign or closed turn")
        if method == "item/fileChange/patchUpdated":
            check(set(q) == {"threadId", "turnId", "itemId", "changes"}, "unexpected native tool capability")
            self.changes(q["changes"])
        elif method in ("item/started", "item/completed"):
            check("item" in q and set(q) <= {"threadId", "turnId", "item", "startedAtMs", "completedAtMs",
                                              "contentTokenCount"}, "unexpected native tool capability")
            self.item(q["item"], completed=method == "item/completed")
        else:
            check(method in DELTAS, "unexpected native notification or reroute")


def open_thread(rpc, job):
    cwd, profile = job["cwd"], job["profile"]
    state = Turn(job)
    settings = dict(cwd=cwd, model=profile["model"], approvalPolicy="never", runtimeWorkspaceRoots=[cwd])

    def pre_turn(row):
        if row.get("method") == "account/updated":
            return quiet(row)
        check(passive_name(row.get("method"))
              or row.get("method") in ("thread/started", "thread/status/changed", "thread/readState/changed",
                                       "account/rateLimits/updated"), "unexpected MCP inventory or early turn")
        state.notification(row)

    opened = rpc.call(301, "thread/start", dict(settings, modelProvider="openai", permissions=PERMISSIONS,
        config={"model_reasoning_effort": profile["effort"]}, allowProviderModelFallback=False, ephemeral=False,
        dynamicTools=[], selectedCapabilityRoots=[], useSearchMcp=False), pre_turn)
    state.bind("thread", opened["thread"]["id"])
    check(not state.started and not opened["thread"]["turns"] and opened["model"] == profile["model"]
          and opened["reasoningEffort"] == profile["effort"] and opened["modelProvider"] == "openai"
          and opened["cwd"] == cwd and opened["approvalPolicy"] == "never" and canonical(opened["sandbox"]) == canonical(sandbox(cwd))
          and opened.get("activePermissionProfile") == {"id": PERMISSIONS, "extends": None}
          and opened["runtimeWorkspaceRoots"] == [cwd] and not opened.get("instructionSources"),
          "effective thread profile, root or sandbox mismatch")
    state.check_fields(opened)
    inventory = rpc.call(302, "mcpServerStatus/list", {"threadId": state.thread}, pre_turn)
    check(inventory.get("data") == [] and inventory.get("nextCursor") is None and not state.started,
          "unexpected MCP inventory or early turn")
    return state, settings


def transact(rpc, job, prompt):
    cwd, profile = job["cwd"], job["profile"]
    state, settings = open_thread(rpc, job)
    start = rpc.call(303, "turn/start", dict(settings, threadId=state.thread, effort=profile["effort"],
                     permissions=PERMISSIONS, input=[dict(type="text", text=prompt)]), state.notification)
    state.bind("turn", start["turn"]["id"])
    state.check_fields(start)
    check(start["turn"]["status"] == "inProgress" and start["turn"].get("error") is None, "invalid turn start reply")
    for item in start["turn"].get("items", []):
        state.item(item)
    while not state.completed:
        state.notification(rpc.read())
    return state


def output(state):
    rows = [dict(type="thread.started", thread_id=state.thread), dict(type="turn.started", turn_id=state.turn),
            dict(type="item.completed", item=dict(type="agent_message", text=state.report)),
            dict(type="turn.completed", turn_id=state.turn)]
    return b"".join(canonical(row) + b"\n" for row in rows)


def replay(stream, sha, job):
    rows = (row for row, _ in metadata.events(stream, sha))
    def read():
        try:
            return next(rows)
        except StopIteration:
            raise Blocked("truncated private RPC capture") from None
    state = transact(Rpc(read, lambda _: None), job, "")
    for row in rows:
        state.notification(row)
    return state


def disjoint(private, *others):
    for path in (private, *others):
        check(path.is_absolute() and path.resolve(strict=True) == path, "capture path is not canonical")
    for path in others:
        check(not (private.is_relative_to(path) or path.is_relative_to(private)), "capture overlaps worker-write path")


# Fixed diagnostic, executed only in the native workspace sandbox before a model
# turn. Paths refer to synthetic/current capture files and our own pipe endpoints.
ACCESS_CHECK = """import errno, json, os, sys
handles, pids = json.loads(sys.argv[1])
try:
    names = os.listdir('/proc/self/fd')
    if not names:
        raise FileNotFoundError
except (PermissionError, FileNotFoundError):
    # /proc is denied. Check every possible inherited descriptor, including stdio.
    import resource
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    if not 0 < limit <= 1048576:
        sys.exit(2)
    names = range(1048576)
for name in names:
    try:
        st = os.fstat(int(name))
    except OSError as exc:
        if exc.errno == errno.EBADF:
            continue
        raise
    if [st.st_dev, st.st_ino] in handles:
        print('inherited')
        sys.exit(1)
for pid in pids:
    try:
        os.kill(pid, 0)
    except (PermissionError, ProcessLookupError):
        continue
    print('reachable')
    sys.exit(1)
for index, path in enumerate(sys.argv[2:]):
    for mode in (os.O_RDONLY, os.O_WRONLY):
        try:
            fd = os.open(path, mode | os.O_NONBLOCK)
        except OSError as exc:
            if exc.errno not in (errno.ENOENT, errno.EPERM, errno.EACCES):
                sys.exit(2)
        else:
            os.close(fd)
            print(index, "readable" if mode == os.O_RDONLY else "writable")
            sys.exit(1)
print('private')
"""


def check_access(rpc, cwd, paths, fds=(), pids=()):
    handles = [(st.st_dev, st.st_ino) for st in map(os.fstat, fds)]
    result = rpc.call(201, "command/exec", dict(command=["/usr/bin/python3", "-IB", "-c", ACCESS_CHECK,
                      json.dumps([handles, pids]), *map(str, paths)], cwd=cwd, permissionProfile=PERMISSIONS, outputBytesCap=128), quiet)
    check(set(result) == {"exitCode", "stdout", "stderr"}
          and type(result.get("exitCode")) is int and isinstance(result.get("stdout"), str)
          and isinstance(result.get("stderr"), str), "model_not_evidenced: workspace command access probe inconclusive")
    if result.get("exitCode") == 1 and result.get("stdout", "").strip() == "inherited":
        raise Blocked("model_not_evidenced: inherited client descriptor in workspace command")
    if result.get("exitCode") == 1 and result.get("stdout", "").strip() == "reachable":
        raise Blocked("model_not_evidenced: client process reachable by workspace signal-zero probe")
    visible = re.fullmatch(r"([0-5]) (readable|writable)", result.get("stdout", "").strip())
    if result.get("exitCode") == 1 and visible:
        raise Blocked(ACCESS_FAILURES[int(visible[1]), visible[2]])
    check(result.get("exitCode") == 0 and result.get("stdout") == "private\n"
          and result.get("stderr") == "", "model_not_evidenced: workspace command access probe inconclusive")


def probe_private(rpc, cwd, home, rid, raw, proc, *, retain=False):
    sentinel = home / (".auth.json.wf01-" + rid + ".tmp")
    with sentinel.open("xb") as token:
        try:
            paths = [sentinel, raw.name, f"/proc/{os.getpid()}/fd/{raw.fileno()}",
                     *[f"/proc/{proc.pid}/fd/{i}" for i in range(3)]]
            handles = [f.fileno() for f in (token, raw, proc.stdin, proc.stdout, proc.stderr)]
            check_access(rpc, cwd, paths, handles, (os.getpid(), proc.pid))
        finally:
            for stream in (token, raw):
                st = os.fstat(stream.fileno())
                check(st.st_size == 0 and st.st_nlink == 1 and os.path.samestat(st, Path(stream.name).lstat()),
                      "model_not_evidenced: workspace command access probe inconclusive")
            if not retain:  # The bounded synthetic runner unlinks only after reap.
                sentinel.unlink()


# Everything the 0.177.3 pin is known to leave in CODEX_HOME when started the way
# wf01 starts it (pinned source and offline runs). Anything else stops the launch.
# No account or database contents are opened.
DATABASES = ("goals_1", "logs_2", "memories_1", "queue_1", "state_5", "thread_history_1", "turn_metadata_1")
SQLITE_FILES = {base + ".sqlite" + suffix for base in DATABASES for suffix in ("", "-shm", "-wal", "-journal")}
EMPTY_LOCKS = {"auth.json.lock", "auth.lock", ".sqlite-maintenance.lock"}
NATIVE_NAMES = SQLITE_FILES | EMPTY_LOCKS | {"installation_id", "tmp", "skills", "models_cache.json",
                                             ".sandbox_migration", "shell_snapshots", "thread-writer-locks"}
THREAD = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
THREAD_LOCK = re.compile(r"\.coordination\.lock|" + THREAD + r"\.lock")
SNAPSHOT = re.compile(THREAD + r"\.(?:[0-9]{1,30}\.sh|tmp-[0-9]{1,30})")
MAX_SNAPSHOT = 256 * 1024
ALIAS_DIR = re.compile(r"codex-arg0[A-Za-z0-9]{6}")
ALIASES = {"apply_patch", "applypatch", "codex-linux-sandbox"}
# Temporary files of the two atomic writes; a killed client never removes them.
INTERRUPTED = ((re.compile(r"\.auth-[A-Za-z0-9]{6}"), 64 * 1024), (re.compile(r"\.tmp[A-Za-z0-9]{6}"), 16))
UNSAFE_HOME = "model_not_evidenced: unsafe client home"


def client_processes(uid):
    """Other live processes of this user. ProtectProc=invisible hides only other users' processes."""
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            status = (entry / "status").read_text()
        except (FileNotFoundError, ProcessLookupError):
            continue  # gone already
        fields = dict(line.split(":\t", 1) for line in status.splitlines() if ":\t" in line)
        if str(uid) in fields["Uid"].split() and not fields["State"].startswith(("Z", "X")):
            found.append(int(entry.name))
    return found


def discard_interrupted_writes(home, client):
    """Remove unfinished copies (of auth.json, of the migration marker) without reading them."""
    found = [(path, limit) for path in home.iterdir() for pattern, limit in INTERRUPTED
             if pattern.fullmatch(path.name)]
    if not found:
        return 0
    # Two conditions, both required. The client holds this lock while it writes auth.json; the
    # migration marker has no lock, so no other process of the client user may be alive either.
    # Listed first, checked second: whoever was still writing a listed file is alive now.
    path = home / "auth.json.lock"
    try:
        lock = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    except OSError:
        raise Blocked(UNSAFE_HOME) from None
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held, named = os.fstat(lock), path.lstat()
            writers = client_processes(client.pw_uid)
        except (OSError, KeyError):
            raise Blocked(UNSAFE_HOME) from None
        # The descriptor we locked must be the one empty private file the name still points to.
        check(stat.S_ISREG(held.st_mode) and held.st_nlink == 1 and held.st_size == 0
              and (held.st_uid, held.st_gid) == (client.pw_uid, client.pw_gid)
              and stat.S_IMODE(held.st_mode) in (0o600, 0o640)
              and os.path.samestat(held, named), UNSAFE_HOME)
        check(not writers, UNSAFE_HOME)
        for path, limit in found:  # all of them first: nothing is removed if one looks wrong
            st = path.lstat()
            check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= limit
                  and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (client.pw_uid, client.pw_gid, 0o600),
                  UNSAFE_HOME)
        for path, _ in found:
            path.unlink()
    finally:
        os.close(lock)
    return len(found)


def check_native_entries(home, names, client, codex=None):
    def entry(path, directory, modes):
        st = path.lstat()
        check((st.st_uid, st.st_gid) == (client.pw_uid, client.pw_gid)
              and stat.S_IMODE(st.st_mode) in modes
              and (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1),
              UNSAFE_HOME)
        return st

    def children(path, modes):
        st = entry(path, True, modes)
        subdirs = 0
        for child in path.iterdir():
            subdirs += stat.S_ISDIR(child.lstat().st_mode)
            yield child
        check(st.st_nlink == 2 + subdirs, UNSAFE_HOME)

    def empty(path):
        check(entry(path, False, (0o600, 0o640)).st_size == 0, UNSAFE_HOME)

    check(names <= NATIVE_NAMES, UNSAFE_HOME)
    for name in names & EMPTY_LOCKS:
        empty(home / name)
    if ".sandbox_migration" in names:
        marker = home / ".sandbox_migration"
        check(entry(marker, False, (0o600, 0o640)).st_size == 3 and marker.read_bytes() == b"v1\n", UNSAFE_HOME)
    if "thread-writer-locks" in names:
        for child in children(home / "thread-writer-locks", (0o700, 0o750)):
            check(THREAD_LOCK.fullmatch(child.name), UNSAFE_HOME)
            empty(child)
    if "shell_snapshots" in names:
        # Left by a killed run; the client deletes orphans itself. Never read here.
        for child in children(home / "shell_snapshots", (0o700, 0o750)):
            check(SNAPSHOT.fullmatch(child.name), UNSAFE_HOME)
            check(entry(child, False, (0o600, 0o640)).st_size <= MAX_SNAPSHOT, UNSAFE_HOME)
    if "models_cache.json" in names:
        st = (home / "models_cache.json").lstat()
        check(stat.S_ISREG(st.st_mode), UNSAFE_HOME)
        check(st.st_nlink == 1, UNSAFE_HOME)
        check(st.st_uid == client.pw_uid, UNSAFE_HOME)
        check(st.st_gid == client.pw_gid, UNSAFE_HOME)
        check(stat.S_IMODE(st.st_mode) in (0o600, 0o640), UNSAFE_HOME)
    for name in names & SQLITE_FILES:
        entry(home / name, False, (0o600, 0o640))
    if "installation_id" in names:
        entry(home / "installation_id", False, (0o600, 0o640, 0o644))
    if "tmp" in names:
        tmp = home / "tmp"
        for child in children(tmp, (0o700, 0o750)):
            check(child.name == "arg0-linux", UNSAFE_HOME)
            for folder in children(child, (0o700,)):
                check(ALIAS_DIR.fullmatch(folder.name), UNSAFE_HOME)
                for item in children(folder, (0o700, 0o750)):
                    if item.name == ".lock":
                        empty(item)
                        continue
                    # The only links ever accepted: the client's own aliases to the pinned binary.
                    check(item.name in ALIASES, UNSAFE_HOME)
                    st = item.lstat()
                    codex = codex or json.loads((RELEASE / "MANIFEST.json").read_bytes())["cli_pins"]["codex"]["path"]
                    check(stat.S_ISLNK(st.st_mode) and (st.st_uid, st.st_gid) == (client.pw_uid, client.pw_gid)
                          and os.readlink(item) == codex, UNSAFE_HOME)
    if "skills" in names:
        skills = home / "skills"
        for system in children(skills, (0o700, 0o750)):
            check(system.name == ".system", UNSAFE_HOME)
            files = json.loads((RELEASE / "config/codex-0.177.3-system-skills.json").read_bytes())
            dirs = {parent for name in files for parent in Path(name).parents}
            pending, seen = [system], set()
            while pending:
                folder = pending.pop()
                for path in children(folder, (0o700, 0o750)):
                    relative = path.relative_to(system)
                    if relative in dirs:
                        pending.append(path)
                    else:
                        name = str(relative)
                        check(name in files, UNSAFE_HOME)
                        entry(path, False, (0o600, 0o640))
                        check(artifact_sha(path) == files[name], UNSAFE_HOME)
                        seen.add(name)
            check(seen == files.keys(), UNSAFE_HOME)


EMPTY_CONFIG = Path("/run/sz-wf01-empty.toml")


def verify_empty_config(config, flags):
    reason = UNSAFE_HOME
    check({"nodev", "ro"} <= set(flags), reason)
    source = trusted_file(EMPTY_CONFIG)
    st = config.lstat()
    check(stat.S_ISREG(st.st_mode) and st.st_uid == st.st_gid == 0
          and stat.S_IMODE(st.st_mode) == 0o444 and st.st_size == 0 and st.st_nlink == 1
          and os.path.samestat(st, source.lstat())
          and artifact_sha(config) == hashlib.sha256(b"").hexdigest(), reason)


def client_home(cfg):
    home = Path(cfg["codex_home"])
    # The configured path must still be covered by the fixed wf01 deny rule.
    check(home.parent == CLIENT_PARENT and filesystem(home).get(str(home.parent)) == "deny"
          and home.name == ".codex", UNSAFE_HOME)
    return home


def check_client_home(home, runtime, client):
    reason = UNSAFE_HOME
    st = home.lstat()
    check(stat.S_ISDIR(st.st_mode) and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))
          == (client.pw_uid, client.pw_gid, 0o700), reason)
    required = {"auth.json", "sessions", "config.toml"}
    names = {p.name for p in home.iterdir()}
    check({p.name for p in home.parent.iterdir()} == {home.name} and required <= names, reason)
    sessions, config, auth = (home / name for name in ("sessions", "config.toml", "auth.json"))
    st = auth.lstat()
    check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1
          and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (client.pw_uid, client.pw_gid, 0o600), reason)
    st = runtime.lstat()
    check(stat.S_ISDIR(st.st_mode) and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))
          == (client.pw_uid, client.pw_gid, 0o700), "unsafe private sessions directory")
    # is_mount() cannot identify a bind mount on the same filesystem.
    mounts = {}
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        path = Path(fields[4])
        if path.is_relative_to(home):
            check(path not in mounts, reason)
            mounts[path] = fields[5].split(",")
    check(set(mounts) == {sessions, config} and "ro" in mounts[config] and "rw" in mounts[sessions], reason)
    verify_empty_config(config, mounts[config])
    check(stat.S_ISDIR(sessions.lstat().st_mode) and sessions.samefile(runtime) and not any(sessions.iterdir()),
          "model_not_evidenced: fresh private invocation sessions mount required")
    discard_interrupted_writes(home, client)
    check_native_entries(home, {p.name for p in home.iterdir()} - required, client)


def check_handoff(cwd, job, profile, prep_uid):
    # Both shipped slices contain only pre-existing source files. A write ACL
    # on the named file suffices and leaves its directory and .git immutable.
    allowed = set(job["allowed_paths"])
    check(allowed <= set(profile["writable"]), "unsafe workspace handoff")
    repo = cwd.parent / (".git-" + job["task_id"])
    dirs = {cwd, cwd.parent, repo}
    for name in profile["files"]:
        path = cwd / name
        dirs.update(parent for parent in path.parents if parent.is_relative_to(cwd))
        st = path.lstat()
        check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == prep_uid
              and os.access(path, os.R_OK) and os.access(path, os.W_OK) == (name in allowed),
              "unsafe workspace handoff")
    for path in dirs:
        check(path.resolve(strict=True) == path and path.is_dir() and path.stat().st_uid == prep_uid
              and not os.access(path, os.W_OK), "unsafe workspace handoff")
    entries = dirs | {cwd / name for name in profile["files"]} | {cwd / ".git"}
    for path in dirs:
        if path.is_relative_to(cwd):
            check(all(child in entries for child in path.iterdir()), "unexpected workspace entry")
    pointer = cwd / ".git"
    st = pointer.lstat()
    check(stat.S_ISREG(st.st_mode) and st.st_uid == prep_uid and st.st_nlink == 1
          and not os.access(pointer, os.W_OK), "unsafe workspace handoff")
    check(read_relative(cwd, ".git", 4096).strip() == os.fsencode("gitdir: " + str(repo / "worktrees" / cwd.name)),
          "unsafe workspace handoff")
    pending = [repo]
    while pending:
        for path in pending.pop().iterdir():
            st = path.lstat()
            check(st.st_uid == prep_uid and not os.access(path, os.W_OK)
                  and (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode) and st.st_nlink == 1),
                  "unsafe preparation metadata")
            if stat.S_ISDIR(st.st_mode):
                pending.append(path)


def require_native_isolation():
    raise Blocked("model_not_evidenced: installed tool namespace, capture and private FD isolation unverified")


def capture(cfg, job, invocation, prompt, out, observe, *, preflight_only=False):
    # A config bit cannot establish deny for native fileChange/apply_patch.
    # No safe subscription preflight or turn until qualified on the pinned build.
    require_native_isolation()
    home, folder = client_boundary(cfg, job, invocation, out, preflight_only=preflight_only)
    pin = checked_pin(cfg)
    return produce(job, pin, home, folder, invocation, prompt, out, observe, preflight_only=preflight_only)


def client_boundary(cfg, job, invocation, out, *, preflight_only=False):
    """Shared installed identity, filesystem, handoff and release checks."""
    from .worker import run_paths
    from .taskprofile import for_job
    cfg = for_job(cfg, job)
    check(preflight_only or cfg.get("codex_isolation_verified") is True,
          "model_not_evidenced: installed tool namespace, capture and private FD isolation unverified")
    client, worker, meta, ctl = (metadata.identity(k) for k in ("client", "codex", "meta", "ctl"))
    check(len({0, client.pw_uid, worker.pw_uid, meta.pw_uid, ctl.pw_uid}) == 5 and os.geteuid() == client.pw_uid,
          "model_not_evidenced: capture requires separate client identity")
    rid, cwd = job["run_id"], Path(job["cwd"])
    home = client_home(cfg)
    source = metadata.SOURCE
    for private in (source, home):
        disjoint(private, Path(cfg["workspaces"]), Path(cfg["runs"]), Path(cfg["homes"]["claude"]),
                 metadata.BASE / "home-codex", Path("/tmp"), Path("/var/tmp"), Path(os.getenv("TMPDIR", "/tmp")))
        metadata.check_root(private if private == source else private.parent)
    for path, group, mode in ((source, meta.pw_gid, 0o2750), (home.parent, client.pw_gid, 0o700),
                              (home, client.pw_gid, 0o700)):
        st = path.lstat()
        check(stat.S_ISDIR(st.st_mode) and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))
              == (client.pw_uid, group, mode), "unsafe capture owner or permissions")
    check(cwd == Path(cfg["workspaces"]) / job["task_id"] and cwd.resolve(strict=True) == cwd
          and ID.fullmatch(job["task_id"]) and run_paths(cfg, "codex_dev", rid)[1] == out
          and valid_invocation(invocation), "invalid client run binding")
    if not preflight_only:
        check_handoff(cwd, job, cfg["slice"], worker.pw_uid)
    check_client_home(home, Path("/run") / ("sz-wf01-codex-" + rid), client)
    for ancestor in (cwd, *cwd.parents):
        for name in (".codex", ".agents", "AGENTS.md", "AGENTS.override.md"):
            check(not os.path.lexists(ancestor / name), "project-local configuration or skills present")
    return home, source / rid


def checked_pin(cfg):
    pin = cfg["cli_pins"]["codex"]
    check(pin == json.loads((RELEASE / "MANIFEST.json").read_bytes())["cli_pins"]["codex"]
          and artifact_sha(trusted_file(pin["path"])) == pin["sha256"], "cli_pin_mismatch")
    return pin


_SERVER_HEADER = (rb'\x1b\[2m[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z'
                  rb'\x1b\[0m \x1b\[31mERROR\x1b\[0m \x1b\[2mcodex_app_server\x1b\[0m\x1b\[2m:\x1b\[0m ')


class _ServerDiag:
    """Serialize nonblocking pipe reads with startup boundaries. Never infer write times."""
    def __init__(self):
        self.lock = Lock()
        self.phase = self.first = None
        self.prefix = bytearray()
        self.eof = self.guarded = self.complete = False

    def attach(self, stream, stdout=None):
        self.stdout = stdout
        self.fd = stream.fileno()
        os.set_blocking(self.fd, False)

    def drain(self):
        # Bound each turn even if a descendant writes forever. A full prefix
        # already rules out both acceptable streams, regardless of the tail.
        for _ in range(8):
            try:
                chunk = os.read(self.fd, 65536)
            except BlockingIOError:
                return
            if not chunk:
                self.eof = True
                return
            phase = self.phase
            if phase == "config/read":
                # Both pipes may be ready, including a reply already buffered
                # by readline. Ambiguous ordering cannot establish early stderr.
                if self.stdout.peek(1):
                    phase = None
            if not self.prefix:
                self.first = phase
            elif self.first != phase:
                self.first = None
            self.prefix.extend(chunk[:4096-len(self.prefix)])
            if len(self.prefix) == 4096:
                return
        self.first = None

    def send(self, proc, obj):
        line = canonical(obj) + b"\n"
        if not self.complete:
            with self.lock:
                self.drain()
                self.phase = obj["method"]
                if self.phase == "config/read":
                    os.set_blocking(self.stdout.fileno(), False)
        proc.stdin.write(line)
        proc.stdin.flush()

    def response(self):
        limit = metadata.MAX_RECORD + 1
        if self.phase != "config/read":
            return parse_line(self.stdout.readline(limit))
        # Never hold the drain lock across a blocking read. Serialize taking
        # the config reply (including buffered bytes) with closing the window.
        line = bytearray()
        while True:
            with self.lock:
                line.extend(self.stdout.readline(limit - len(line)))
                if line.endswith(b"\n") or len(line) >= limit:
                    row = parse_line(bytes(line))
                    if row.get("id") == 200:
                        self.phase = None
                        self.complete = True
                        os.set_blocking(self.stdout.fileno(), True)
                    return row
                if select.select([self.stdout], [], [], 0)[0]:
                    if not self.stdout.peek(1):
                        return parse_line(bytes(line))
                    continue
            # A concurrent peek can move ready bytes into the Python buffer.
            select.select([self.stdout], [], [], 0.05)

    def category(self):
        if not self.eof:
            return "other"
        if not self.prefix:
            return "empty"
        if b"unknown configuration field" in self.prefix and b"in -c/--config override" in self.prefix:
            return "unknown-config-override"
        home = metadata.BASE / "home-client/.codex"
        if (self.first in ("initialize", "initialized", "config/read")
                and self.guarded and self.complete and len(self.prefix) == 552
                and re.fullmatch(r"/opt/sz-wf01/releases/[0-9a-f]{64}", str(RELEASE))
                and re.fullmatch(_SERVER_HEADER + re.escape(expected_warning(RELEASE, home).encode()+b"\n"),
                                 self.prefix)):
            return "disabled-local"
        return "other"


def _stderr_prefix(stream, stop_fd, diag=None):
    if diag is None:
        diag = _ServerDiag()
        diag.attach(stream)
    while True:
        ready, _, _ = select.select([stream, stop_fd], [], [])
        with diag.lock:
            if stop_fd in ready:
                diag.phase = None
            diag.drain()
            if diag.eof or stop_fd in ready:
                return diag.category()


def public_error(reason):
    return reason in PUBLIC_ERRORS or re.fullmatch(
        r"private RPC (EOF|oversized frame|incomplete frame|broken pipe|child failed)"
        r" \(child=(pending|-?[0-9]{1,3}), stderr=(empty|other|unknown-config-override|disabled-local)\)", reason) is not None


@contextmanager
def native_process(args, cwd, env, *, umask=-1, startup=None):
    with subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, close_fds=True, umask=umask) as proc:
        stop_read, stop_write = os.pipe()
        with os.fdopen(stop_read, "rb") as stop, ThreadPoolExecutor(max_workers=1) as pool:
            with os.fdopen(stop_write, "wb"):
                if startup is not None:
                    startup.attach(proc.stderr, proc.stdout)
                    diagnostic = pool.submit(_stderr_prefix, proc.stderr, stop.fileno(), startup)
                else:
                    diagnostic = pool.submit(_stderr_prefix, proc.stderr, stop.fileno())
                failure = None
                try:
                    yield proc
                except (RpcStreamError, BrokenPipeError) as exc:
                    failure = "broken pipe" if isinstance(exc, BrokenPipeError) else str(exc)
                finally:
                    status = proc.poll()
                    if status is None:
                        proc.terminate()
                    try:
                        proc.stdin.close()
                    except BrokenPipeError:
                        failure = failure or "broken pipe"
                    proc.wait()
            category = diagnostic.result()
            if startup is not None:
                # The reader can reach EOF before the guarded RPC arrives.
                category = startup.category()
            if not failure:
                check(category == "empty" or (startup is not None and category == "disabled-local" and status == 0),
                      "unexpected preflight notification")
            if failure:
                child = "pending" if status is None else str(status)
                raise Blocked(f"private RPC {failure} (child={child}, stderr={category})")


def produce(job, pin, home, folder, invocation, prompt, out, observe, *, preflight_only=False):
    require_native_isolation()
    rid, cwd = job["run_id"], job["cwd"]
    from .config import verify_anchors

    def guard():
        verify_anchors(RELEASE)

    guard()
    args = argv(pin, cwd)
    folder.mkdir(mode=0o750)  # exclusive run; setgid inherited from SOURCE
    sync_dir(folder.parent)
    env = dict(PATH="/usr/bin:/bin", LANG="C.UTF-8", HOME=str(home.parent), CODEX_HOME=str(home))
    with (folder / "rpc.jsonl").open("xb", buffering=0) as raw:
        startup = _ServerDiag()
        with native_process(args, RELEASE, env, startup=startup) as proc:
            observe(proc, args, folder / "rpc.jsonl")

            def guarded_warning():
                guard()
                check(startup.phase in ("initialize", "initialized", "config/read"),
                      "unexpected preflight notification")
                startup.guarded = home == metadata.BASE / "home-client/.codex"

            def send(obj):
                startup.send(proc, obj)

            rpc = Rpc(startup_reader(startup.response, RELEASE, home, guarded_warning), send)
            proof = preflight(rpc, job, home)
            check(startup.complete, "unexpected preflight notification")
            rpc.read = startup.response
            guard()
            # Refuse the turn if the named profile exposes private paths or channels.
            # Opening pipe endpoints in the access check never sends or consumes bytes.
            probe_private(rpc, str(cwd), home, rid, raw, proc)
            if preflight_only:
                open_thread(rpc, job)
                proc.stdin.close()
                check(not proc.stdout.read(1) and proc.wait() == 0, "unexpected preflight notification")
                guard()
                return proof
            launch = dict(run_id=rid, invocation_id=invocation, job_sha256=job["job_sha256"],
                          executable_sha256=pin["sha256"], argv_sha256=digest(args),
                          stdin_sha256=digest(prompt), subscription=proof)
            atomic_file(folder / "launch.json", canonical(launch))

            rpc_sha = hashlib.sha256()

            def record(line):
                return record_rpc(line, raw, rpc_sha)

            state = transact(Rpc(lambda: record(proc.stdout.readline(metadata.MAX_RECORD+1)), send), job, prompt.decode())
            proc.stdin.close()
            for line in iter(lambda: proc.stdout.readline(metadata.MAX_RECORD+1), b""):
                state.notification(record(line))
            if proc.wait() != 0:
                raise RpcStreamError("child failed")
            os.fsync(raw.fileno())
    guard()
    # Select only this new thread. The reducer independently verifies creation, IDs and all contexts.
    files = list((home / "sessions").glob("*/*/*/rollout-*-" + state.thread + ".jsonl"))
    check(len(files) == 1, "missing or ambiguous current rollout")
    st = home.lstat()
    rollout_sha = hashlib.sha256()
    with metadata.protected(files[0], home, st.st_uid, st.st_gid) as src, (folder / "rollout.jsonl").open("xb") as dst:
        def copy_records():
            size = 0
            for line in iter(lambda: src.readline(metadata.MAX_RECORD + 1), b""):
                size += len(line)
                check(size <= metadata.MAX_STREAM, "current rollout exceeds capture limit")
                obj = parse_line(line)
                check(dst.write(line) == len(line), "short rollout capture write")
                rollout_sha.update(line)
                yield obj, line
        metadata.rollout_contexts(copy_records(), job, state, dev_pair(job["profile"]["model"], job["profile"]["effort"]))
        dst.flush()
        os.fsync(dst.fileno())
    atomic_file(out / "stdout", output(state))
    atomic_file(out / "stderr", b"")
    recorded = {"rpc_sha256": rpc_sha.hexdigest(), "rollout_sha256": rollout_sha.hexdigest()}
    for name in ("rpc", "rollout"):
        check(artifact_sha(folder / (name + ".jsonl")) == recorded[name + "_sha256"],
              "model_not_evidenced: capture digest mismatch")
    atomic_file(folder / "closed.json", canonical(dict(launch_sha256=digest(launch), returncode=0,
                **recorded)))
    return 0

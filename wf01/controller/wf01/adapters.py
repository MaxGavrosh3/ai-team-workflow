"""Bounded external interfaces. Called only by an explicitly installed runner."""
from __future__ import annotations

import json
import os
import subprocess
import re
import tempfile
from pathlib import Path

from .core import Blocked, digest, safe_rel, snapshot


IMAGE = "sha256:eae7636a3f7926d6cbeb0e58bff9da8745c0ec059bfc7469a60f3311e1369eab"


def minimal_env():
    # Do not inherit API credentials into subprocesses.
    return {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL", "TERM") if k in os.environ}


def command(argv, *, cwd, timeout, input_text=None, runner=None):
    if runner is None:
        runner = subprocess.run
    if not argv or not all(isinstance(x, str) for x in argv):
        raise Blocked("invalid command")
    try:
        return runner(argv, cwd=cwd, input=input_text, text=True, capture_output=True,
                      timeout=timeout, env=minimal_env(), check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Blocked("external command unavailable or timed out") from exc


def codex_command(model, root, prompt_file, *, effort=None):
    """Historical v1 fixture command. Permanent jobs use the private App Server."""
    if model not in ("gpt-6.2-astra", "gpt-6-sol", "gpt-6.1-sol"):
        raise Blocked("unverified Codex model")
    effort = effort or ("high" if model == "gpt-6.2-astra" else "medium")
    return ["codex", "exec", "--sandbox", "workspace-write", "--ignore-user-config",
            "--json", "-m", model, "-c", "model_reasoning_effort=" + json.dumps(effort),
            "-C", str(root), "-"]


def parse_codex_events(text):
    try:
        events = [json.loads(line) for line in text.splitlines() if line.strip()]
    except (ValueError, TypeError) as exc:
        raise Blocked("Codex event JSON invalid") from exc
    if not events or events[-1].get("type") != "turn.completed" or any(e.get("type") == "turn.failed" for e in events):
        raise Blocked("Codex turn incomplete")
    last = next((e.get("item", {}).get("text") for e in reversed(events)
                 if e.get("type") == "item.completed" and e.get("item", {}).get("type") == "agent_message"), None)
    if not last:
        raise Blocked("Codex report absent")
    usage = events[-1].get("usage") or {}
    return {"turn_completed": True, "is_error": False, "report": last, "usage": usage}


def legacy_codex_fixture_profile(text, expected):
    if expected not in ("gpt-6-sol", "gpt-6.1-sol"):
        raise Blocked("unverified Codex model")
    try:
        events = [json.loads(line) for line in text.splitlines() if line.strip()]
    except (ValueError, TypeError) as exc:
        raise Blocked("Codex event JSON invalid") from exc
    models = {event.get("model") for event in events if event.get("model")}
    efforts = {event.get("reasoning_effort", event.get("model_reasoning_effort"))
               for event in events if event.get("reasoning_effort", event.get("model_reasoning_effort"))}
    if models != {expected} or efforts != {"medium"}:
        raise Blocked("actual Codex model or reasoning not evidenced")
    return {"model": expected, "reasoning": "medium", "usage": events[-1].get("usage", {})}


def verify_codex_profile(stream, home, marker, profile):
    from .evidence import codex_model_proof
    return codex_model_proof(stream, home, marker, profile)


def claude_command(model):
    if not model:
        raise Blocked("Claude model pin absent")
    return ["claude", "-p", "--model", model, "--restricted", "--tools", "", "--strict-mcp-config",
            "--no-session-persistence", "--output-format", "stream-json", "--verbose"]


def docker_test_command(profile, mounted, images=()):
    if profile["image_id"] not in {IMAGE, *images} or not profile["operator_verified"]:
        raise Blocked("test image not operator verified")
    if not Path(mounted).is_dir():
        raise Blocked("snapshot absent")
    return ["docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=128",
            "--memory", str(profile["memory"]), "--cpus", str(profile["cpus"]),
            "--user", str(profile["uid"]), "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--env", "PYTHONDONTWRITEBYTECODE=1", "--env", "PYTHONPATH=/review",
            "--volume", f"{Path(mounted).resolve()}:/review:ro", "--workdir", "/review",
            "--entrypoint", profile["command"][0], profile["image_id"], *profile["command"][1:]]


def runner_summary(output, rc, profile):
    """Emit only summaries accepted by the broker wire schema."""
    fallback = f"exit {rc}"
    if rc in (5, 125, 126, 127) or re.search(
            r"permission denied|permissionerror|no tests ran|ran 0 tests", output, re.I):
        return "BLOCKED", fallback
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    match = None
    successful = False
    if len(lines) >= 2 and (lines[-1] == "OK" or lines[-1].startswith("FAILED")):
        match = re.fullmatch(r"(Ran ([1-9][0-9]{0,5}) tests?)(?: in [0-9]+(?:\.[0-9]+)?s)?", lines[-2])
        successful = lines[-1] == "OK"
    elif lines:
        match = re.fullmatch(r"=* *(([1-9][0-9]{0,5}) passed)(?: in [0-9]+(?:\.[0-9]+)?s)? *=*", lines[-1])
        successful = bool(match)
    summary = match[1] if match else fallback
    if match and "expected_test_count" in profile and int(match[2]) != profile["expected_test_count"]:
        return "BLOCKED", summary
    if rc:
        return "FAIL", summary
    # FAIL with rc=0 is forbidden by check_test_result. Preserve the actual rc.
    if not match or not successful or re.search(r"failed|\berrors?\b|errors\s*=", output, re.I):
        return "BLOCKED", fallback
    return "PASS", summary


def run_tests(profile, mounted, sha, paths, *, runner=None):
    if not profile["required_tests"] or not all((Path(mounted) / p).is_file() for p in profile["required_tests"]):
        return {"status": "BLOCKED", "snapshot_sha256": sha, "reason": "required tests absent"}
    current, _ = snapshot(mounted, paths)
    if current != sha:
        return {"status": "BLOCKED", "snapshot_sha256": sha, "reason": "snapshot changed before tests"}
    uid = profile["uid"]
    def readable(path, directory=False):
        mode = Path(path).stat().st_mode
        return bool(mode & (0o001 if directory else 0o004)) or (Path(path).stat().st_uid == uid and bool(mode & (0o100 if directory else 0o400)))
    base = Path(mounted)
    for path in [base, *base.rglob("*")]:
        if not readable(path, path.is_dir()):
            return {"status": "BLOCKED", "snapshot_sha256": sha,
                    "reason": "snapshot unreadable for container UID"}
    if runner is None:
        return {"status":"BLOCKED", "snapshot_sha256":sha, "reason":"broker-owned"}
    argv = docker_test_command(profile, mounted)
    try:
        result = command(argv, cwd=mounted, timeout=profile["timeout_seconds"], runner=runner)
    except Blocked as exc:
        return {"status": "BLOCKED", "snapshot_sha256": sha, "reason": str(exc)}
    after, _ = snapshot(mounted, paths)
    if after != sha:
        return {"status": "BLOCKED", "snapshot_sha256": sha, "reason": "snapshot changed during tests"}
    # A permission failure of the container UID is an environment blocker.
    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    status, _ = runner_summary(combined, result.returncode, profile)
    return {"status": status, "snapshot_sha256": sha, "exit_code": result.returncode,
            "output_sha256": digest(combined.encode()), "reason": combined[-500:]}


def kanban_attach(task_id, body, *, state_dir, runner=None):
    if not isinstance(body, str) or len(body.encode()) > 6000:
        raise Blocked("Kanban attachment invalid")
    try:
        mid = json.loads(body)["message_id"]
    except (ValueError, KeyError, TypeError) as exc:
        raise Blocked("Kanban attachment invalid") from exc
    if not isinstance(mid, str) or not re.fullmatch(r"UPDATE-[0-9A-F]{24}", mid):
        raise Blocked("Kanban attachment invalid")
    with tempfile.TemporaryDirectory(dir=state_dir) as temporary:
        # Named by message ID: the board recognises a repeated delivery and does not store it twice.
        file = Path(temporary) / (mid + ".json")
        file.write_text(body, encoding="utf-8")
        result = command(["hermes", "kanban", "--board", "example", "attach", task_id,
                          str(file), "--content-type", "application/json", "--author", "wf01"],
                         cwd=temporary, timeout=30, runner=runner)
        if result.returncode:
            raise Blocked("Kanban attach failed")


def kanban_task(task_id, *, runner=None):
    result = command(["hermes", "kanban", "--board", "example", "show", task_id, "--json"],
                     cwd=".", timeout=30, runner=runner)
    if result.returncode:
        raise Blocked("Kanban task unavailable")
    try:
        data = json.loads(result.stdout)
    except ValueError as exc:
        raise Blocked("Kanban JSON unavailable") from exc
    task = data.get("task")
    if not isinstance(task, dict) or task.get("id") != task_id:
        raise Blocked("Kanban task mismatch")
    return task


def handoff_comments(*, runner=None, cwd="."):
    result = command(["sz-handoff", "comments"], cwd=cwd, timeout=30, runner=runner)
    if result.returncode:
        raise Blocked("Issue comments unavailable")
    value = json.loads(result.stdout)
    return value["comments"]


def handoff_reply(body, *, runner=None, cwd="."):
    result = command(["sz-handoff", "reply", body], cwd=cwd, timeout=30, runner=runner)
    if result.returncode:
        raise Blocked("Issue reply failed")


def sanitized_review_input(reg, sha, files, tests, developer):
    # Keep private source material and raw logs out of the model prompt.
    return json.dumps({"task_id": reg["task_id"], "requirements": reg["requirements"],
                       "acceptance_criteria": reg["acceptance_criteria"], "code_sha256": sha,
                       "changed_files": files, "independent_tests": tests,
                       "developer_report": developer["report"][:4000]}, ensure_ascii=False)


def git_scope(reg, *, runner=None):
    root = Path(reg["dev_root"])
    for args, expected in ((["rev-parse", "HEAD"], reg["input_version"]),
                           (["branch", "--show-current"], reg["branch"])):
        value = command(["git", "-C", str(root), *args], cwd=root, timeout=15, runner=runner)
        if value.returncode or value.stdout.strip() != expected:
            raise Blocked("Git input version or branch mismatch")
    value = command(["git", "-C", str(root), "status", "--porcelain=v1", "-z", "--untracked-files=all"], cwd=root, timeout=15, runner=runner)
    if value.returncode:
        raise Blocked("Git status unavailable")
    changed = []
    for entry in value.stdout.split("\x00"):
        if not entry:
            continue
        if len(entry) < 4 or entry[:2] in ("R ", " R", "C ", " C"):
            raise Blocked("ambiguous Git change")
        path = entry[3:]
        if path not in reg["allowed_paths"]:
            raise Blocked("changed path outside scope")
        changed.append(path)
    if not changed:
        raise Blocked("no changed files")
    sha, manifest = snapshot(root, sorted(set(changed)))
    return sha, [p[0] for p in manifest]


def freeze_tree(reg, destination, changed, *, runner=None, mirror=None):
    root = Path(reg["dev_root"])
    destination = Path(destination)
    if destination.exists():
        raise Blocked("snapshot destination already exists")
    if mirror is not None:
        paths = sorted(set(trusted_tree(reg,mirror)) | set(changed))
    else:
        value = command(["git", "-C", str(root), "ls-files", "-z", "--cached"], cwd=root, timeout=30, runner=runner)
        if value.returncode:
            raise Blocked("tracked file list unavailable")
        paths = sorted(set(value.stdout.split("\x00")) - {""} | set(changed))
    total = 0
    new_directories = []
    parent = destination
    while not parent.exists():
        new_directories.append(parent)
        parent = parent.parent
    destination.mkdir(mode=0o755, parents=True)
    for directory in new_directories:
        directory.chmod(0o755)
    for path in paths:
        safe_rel(path)
        if sensitive_path(path):
            raise Blocked("sensitive path in snapshot")
        source = root / path
        if source.resolve() != source or source.is_symlink() or not source.is_file() or source.stat().st_size > 1_000_000:
            raise Blocked("unsafe or oversized snapshot file")
        total += source.stat().st_size
        if total > 100_000_000:
            raise Blocked("snapshot size limit")
        target = destination / path
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        current = target.parent
        while current != destination:
            current.chmod(0o755)
            current = current.parent
        from .core import read_relative
        target.write_bytes(read_relative(root, path))
        target.chmod(0o644)
    sha, manifest = snapshot(destination, paths)
    return sha, paths, manifest


def verify_frozen_snapshot(directory, paths, expected_sha):
    base = Path(directory)
    all_files = {str(p.relative_to(base)) for p in base.rglob("*") if not p.is_dir() or p.is_symlink()}
    if all_files != set(paths):
        raise Blocked("review snapshot file set changed")
    actual, _ = snapshot(directory, paths)
    if actual != expected_sha:
        raise Blocked("review snapshot changed")
    return actual


def kanban_create(tag, stage, *, runner=None):
    if stage != "triage" or not re.fullmatch(r"sz-wf01:[A-Za-z0-9_-]{1,64}",tag):
        raise Blocked("Kanban create scope")
    result = command(["hermes","kanban","--board","example","create",tag,"--body",tag,
                      "--idempotency-key",tag,"--triage","--workspace","scratch","--json"],
                     cwd="/", timeout=30, runner=runner)
    if result.returncode:
        raise Blocked("Kanban create uncertain")
    card = json.loads(result.stdout)
    if card.get("body") != tag or card.get("status") != "triage":
        raise Blocked("Kanban create response mismatch")
    return card["id"]


def kanban_search(tag, *, runner=None):
    result = command(["hermes","kanban","--board","example","list","--archived","--json"],
                     cwd="/", timeout=30, runner=runner)
    if result.returncode:
        raise Blocked("Kanban tag search unavailable")
    return [card["id"] for card in json.loads(result.stdout) if tag == card.get("body")]


def trusted_tree(reg, mirror):
    """Only the operator's mirror supplies Git config to the controller."""
    res = command(["git","-c","safe.directory="+str(mirror),"-C",str(mirror),"ls-tree","-r","-z",reg["input_version"]],cwd=mirror,timeout=30)
    if res.returncode:
        raise Blocked("pinned mirror tree unavailable")
    tree = {}
    for entry in res.stdout.split("\0"):
        if not entry:
            continue
        meta, path = entry.split("\t", 1)
        mode, kind, oid = meta.split()
        safe_rel(path)
        if kind != "blob" or mode not in ("100644","100755"):
            raise Blocked("unsupported mirror entry")
        tree[path] = (mode,oid)
    return tree


class OutsideScope(Blocked):
    """The pinned tree comparison proved an unauthorized path change."""


def derived_bytecode(root, path, sources):
    import importlib.util
    import stat
    import sys
    from .core import read_relative

    cache = Path(path)
    if cache.parent.name != "__pycache__":
        return False
    tag = re.escape(sys.implementation.cache_tag)
    match = re.fullmatch(rf"([A-Za-z_]\w*)\.{tag}(?:\.opt-[12])?\.pyc", cache.name)
    if not match:
        return False
    source = cache.parent.parent / (match[1] + ".py")
    if str(source) not in sources or sensitive_path(str(source)):
        return False
    st = (root / path).lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o111 or st.st_size > 1_000_000:
        return False
    data = read_relative(root, path)
    if len(data) <= 16 or data[:4] != importlib.util.MAGIC_NUMBER:
        return False
    flags = int.from_bytes(data[4:8], "little")
    if flags not in (0, 1, 3):
        return False
    source_stat = (root / source).lstat()
    if not stat.S_ISREG(source_stat.st_mode) or source_stat.st_nlink != 1:
        return False
    if flags:
        fresh = data[8:16] == importlib.util.source_hash(read_relative(root, str(source)))
    else:
        fresh = (int.from_bytes(data[8:12], "little") == int(source_stat.st_mtime) % (1 << 32)
                 and int.from_bytes(data[12:16], "little") == source_stat.st_size)
    if not fresh:
        # Editing the source after import leaves a stale cache at the reserved path.
        raise Blocked("bytecode source changed")
    return True


def installed_scope(reg, mirror, *, require_clean=False):
    import hashlib
    import stat
    from .core import read_relative
    root = Path(reg["dev_root"])
    if root.resolve(strict=True) != root or not re.fullmatch("[0-9a-f]{40}", reg["input_version"]):
        raise Blocked("invalid pinned workspace")
    tree = trusted_tree(reg, mirror)
    paths = set()

    def scan_error(exc):
        raise exc

    for folder, dirs, names in os.walk(root, onerror=scan_error):
        # A symlink to a directory is an entry, never a subtree to follow.
        links = [d for d in dirs if (Path(folder) / d).is_symlink()]
        paths.update(str((Path(folder) / p).relative_to(root)) for p in names + links)
    paths.discard(".git")
    allowed = set(reg["allowed_paths"])
    sources = (tree.keys() | allowed) & paths
    changed = []
    unsupported = None
    for path in sorted(paths | tree.keys()):
        if path not in tree and path not in allowed:
            try:
                if not require_clean and derived_bytecode(root, path, sources):
                    continue
            except Blocked as exc:
                unsupported = str(exc)
                continue
            # An untracked artifact is not proof of an unauthorized edit by the
            # model. Reject the result, but keep scanning for proven changes.
            unsupported = "untracked path outside scope"
            continue
        if path not in paths:
            if path not in allowed:
                raise OutsideScope("deleted path outside scope")
            unsupported = "deleted snapshot file"
            continue
        st = (root / path).lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            if path not in allowed:
                raise OutsideScope("changed entry outside scope")
            unsupported = "unsafe snapshot entry"
            continue
        if sensitive_path(path):
            unsupported = "sensitive path in snapshot"
            continue
        data = read_relative(root, path)
        oid = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        mode = "100755" if st.st_mode & 0o100 else "100644"
        if tree.get(path) != (mode, oid):
            if path not in allowed:
                raise OutsideScope("changed path outside scope")
            changed.append(path)
    if unsupported:
        raise Blocked(unsupported)
    # Check metadata after comparing paths. A moved ref cannot mask a scope breach.
    repo = root.parent / (".git-" + reg["task_id"])
    relative = "worktrees/" + root.name
    branch = "refs/heads/" + safe_rel(reg["branch"])
    if (read_relative(root, ".git", 4096).decode().strip() != "gitdir: " + str(repo / relative)
            or read_relative(repo, relative + "/HEAD", 4096).decode().strip() != "ref: " + branch
            or read_relative(repo, branch, 4096).decode().strip() != reg["input_version"]):
        raise Blocked("Git input version or branch mismatch")
    if require_clean:
        if changed:
            raise Blocked("approved workspace has preexisting changes")
        return None, []
    if not changed:
        raise Blocked("no changed files")
    return snapshot(root, changed)[0], changed


def sensitive_path(path):
    lower = path.lower()
    return any(s in lower for s in (".env","secret","token","credential","private",".pem",".key"))

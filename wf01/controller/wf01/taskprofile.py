"""Per-task slice: a derived, minimal mirror built from the approved request (finish9, change 1).

The release still carries one pinned slice. When the installed config names a `task_profiles` directory, a task
whose policy and request are approved gets its own slice instead: the files of the policy's base commit, minus
anything sensitive, in a parentless local mirror, with the tests the request names. The builder runs as its own
unprivileged user and cannot reach state, snapshots, homes or the network. Readers verify what it wrote."""
import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path

from . import baseline
from .adapters import sensitive_path
from .core import Blocked, ID, atomic_file, canonical, digest, safe_rel

TEST_FILE = re.compile(r"(?:[A-Za-z0-9_.-]+/)*test_[A-Za-z0-9_]+\.py")
SAFE_NAME = re.compile(r"[a-zA-Z0-9_./-]+")
MAX_FILES, MAX_FILE, MAX_TOTAL = 20000, 1_000_000, 100_000_000
IMAGE_KEYS = {"name", "image_id", "command_prefix", "path_regex", "dependencies", "uid", "memory", "cpus",
              "timeout_seconds", "operator_verified"}
DOC_KEYS = {"inputs_sha256", "slice", "tests"}


def enabled(cfg):
    return bool(cfg.get("task_profiles"))


def test_files(dependencies):
    return sorted(d for d in set(dependencies) if TEST_FILE.fullmatch(d))


def inputs_for(task, policy):
    """What the slice is derived from. Equal for every stage of one task."""
    request = (task.get("versions") or [{}])[-1].get("request") or {}
    reg = task.get("registration") or {}
    allowed = set(request.get("allowed_paths") or reg.get("allowed_paths") or [])
    deps = set(request.get("dependencies") or []) | set((reg.get("test_profile") or {}).get("required_tests") or [])
    if not policy or not allowed or not test_files(deps):
        raise Blocked("task profile inputs incomplete")
    for path in allowed | deps:
        safe_rel(path)
    return {"base_commit": policy["base_commit"], "allowed_paths": sorted(allowed), "dependencies": sorted(deps)}


def pick_image(images, tests):
    for entry in images:
        if set(entry) != IMAGE_KEYS:
            raise Blocked("test image entry schema")
        if all(re.fullmatch(entry["path_regex"], t) for t in tests):
            return entry
    raise Blocked("no pinned test image accepts these tests")


def test_profile(images, tests):
    """The test profile of the task: fixed image settings, a command that is the pinned prefix plus the test paths."""
    entry = pick_image(images, tests)
    return {"image_id": entry["image_id"], "command": [*entry["command_prefix"], *tests],
            "dependencies": list(entry["dependencies"]), "required_tests": list(tests), "uid": entry["uid"],
            "memory": entry["memory"], "cpus": entry["cpus"], "timeout_seconds": entry["timeout_seconds"],
            "operator_verified": entry["operator_verified"]}


# ---- builder side -------------------------------------------------------------------------------------------------

def derive(upstream, inputs, images):
    """Slice and test profile for the inputs, read from the local upstream clone. No network."""
    commit = inputs["base_commit"]
    try:
        known = bool(re.fullmatch(r"[0-9a-f]{40}", commit)) and baseline.git(upstream, "cat-file", "-t", commit) == b"commit\n"
    except subprocess.CalledProcessError:
        known = False
    if not known:
        raise Blocked("base commit unavailable")
    listing = baseline.git(upstream, "ls-tree", "-r", "-z", "-l", commit).split(b"\0")
    files, total = {}, 0
    for row in filter(None, listing):
        meta, _, raw = row.partition(b"\t")
        mode, kind, oid, size = meta.decode().split()
        path = raw.decode("utf-8", "strict")
        if (mode != "100644" or kind != "blob" or not SAFE_NAME.fullmatch(path) or sensitive_path(path)
                or ".git" in path.split("/") or not 0 <= int(size) <= MAX_FILE):
            continue
        files[path] = {"oid": oid, "size": int(size), "mode": mode}
        total += int(size)
    if not files or len(files) > MAX_FILES or total > MAX_TOTAL:
        raise Blocked("base tree outside size limits")
    tests = test_files(inputs["dependencies"])
    if not tests:
        raise Blocked("no test file declared in the dependencies")
    for path in {*inputs["allowed_paths"], *inputs["dependencies"]}:
        if path not in files:
            raise Blocked("requested file absent from base tree or excluded: " + path)
    tests_profile = test_profile(images, tests)
    return files, tests_profile


def blobs(upstream, files):
    """Read all blobs in one process; verify size and object id against the tree."""
    wanted = [spec["oid"] for spec in files.values()]
    out = baseline.git(upstream, "cat-file", "--batch", data=("\n".join(sorted(set(wanted))) + "\n").encode())
    found, at = {}, 0
    while at < len(out):
        end = out.index(b"\n", at)
        oid, kind, size = out[at:end].decode().split()
        at = end + 1 + int(size) + 1
        found[oid] = out[end + 1:end + 1 + int(size)]
        if kind != "blob":
            raise Blocked("not a blob")
    return found


def build(upstream, inputs, images, mirror):
    files, tests_profile = derive(upstream, inputs, images)
    data = blobs(upstream, files)
    import hashlib
    for path, spec in files.items():
        raw = data[spec["oid"]]
        if len(raw) != spec["size"]:
            raise Blocked("blob size mismatch")
        spec["sha256"] = hashlib.sha256(raw).hexdigest()
    profile = {"dynamic": True, "upstream": inputs["base_commit"], "files": files,
               "writable": list(inputs["allowed_paths"]), "required_tests": tests_profile["required_tests"],
               "command": tests_profile["command"]}
    profile["baseline"] = baseline.materialize(mirror, files, {p: data[s["oid"]] for p, s in files.items()},
                                               "WF01 task baseline\nsource " + inputs["base_commit"] + "\n")
    baseline.verify_mirror(profile, mirror)
    return profile, tests_profile


def paths(cfg):
    return Path(cfg["task_profiles"]), Path(cfg["task_mirrors"]), Path(cfg["task_requests"])


def run_builder(cfg, task_id):
    """Entry of sz-wf01-mirror@<task>.service: request file in, mirror and profile document out."""
    profiles, mirrors, requests = paths(cfg)
    if not ID.fullmatch(task_id):
        raise Blocked("task ID")
    inputs = json.loads((requests / (task_id + ".json")).read_bytes())
    if set(inputs) != {"base_commit", "allowed_paths", "dependencies"}:
        raise Blocked("builder request schema")
    target = mirrors / task_id
    if target.exists() or (profiles / (task_id + ".json")).exists():
        raise Blocked("task profile already built")
    profile, tests_profile = build(Path(cfg["upstream_git"]), inputs, cfg["profiles"]["test_images"], target)
    atomic_file(profiles / (task_id + ".json"), canonical({"inputs_sha256": digest(inputs), "slice": profile,
                                                           "tests": tests_profile}), 0o644)


# ---- reader side --------------------------------------------------------------------------------------------------

def load(cfg, task_id):
    profiles, mirrors, _ = paths(cfg)
    path = profiles / (task_id + ".json")
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o022 or st.st_size > 8_000_000:
        raise Blocked("unsafe task profile file")
    doc = json.loads(path.read_bytes())
    if not isinstance(doc, dict) or set(doc) != DOC_KEYS:
        raise Blocked("task profile schema")
    profile, tests = doc["slice"], doc["tests"]
    if (profile.get("dynamic") is not True or not isinstance(profile.get("files"), dict)
            or set(profile["writable"]) - profile["files"].keys()
            or set(profile["required_tests"]) - profile["files"].keys()
            or tests != test_profile(cfg["profiles"]["test_images"], profile["required_tests"])
            or profile["command"] != tests["command"] or tests["required_tests"] != profile["required_tests"]):
        raise Blocked("task profile inconsistent")
    for path_, spec in profile["files"].items():
        if (set(spec) != {"oid", "size", "mode", "sha256"} or spec["mode"] != "100644"
                or not SAFE_NAME.fullmatch(path_) or sensitive_path(path_)):
            raise Blocked("task profile member")
    return doc


def overlay(cfg, doc, task_id):
    return dict(cfg, slice=doc["slice"], mirror=str(paths(cfg)[1] / task_id), profiles=dict(cfg["profiles"], tests=doc["tests"]))


def for_task(cfg, task_id, task=None):
    """cfg with this task's slice, mirror and tests profile; cfg itself only for a task that never had one."""
    if not enabled(cfg):
        return cfg
    doc = load(cfg, task_id)
    recorded = (task or {}).get("overlay")
    if doc is None:
        if recorded:
            raise Blocked("recorded task profile is missing")     # never fall back to the release slice
        return cfg
    if task is not None and (not recorded or recorded["sha256"] != digest(doc)):
        raise Blocked("task profile differs from the recorded one")
    return overlay(cfg, doc, task_id)


def for_job(cfg, job):
    """cfg for one executor job. The controller binds the digest of the task profile into the job; a job that carries
    one runs on that profile or not at all. Jobs without a digest (release slice, standalone approvals) keep cfg."""
    wanted = job.get("overlay_sha256")
    if wanted is None:
        return cfg
    task_id = job.get("task_id")
    if not enabled(cfg) or not isinstance(task_id, str) or not ID.fullmatch(task_id):
        raise Blocked("task profile unavailable")
    doc = load(cfg, task_id)
    if doc is None or digest(doc) != wanted:
        raise Blocked("task profile differs from the job")
    return overlay(cfg, doc, task_id)


def ensure(store, cfg, task_id, policy, unit, *, clock=time.time, sleep=time.sleep, wait=240):
    """Controller side: build the task's slice once, verify it, record its digest in the task."""
    if not enabled(cfg):
        return cfg
    with store.locked() as state:
        task = state["tasks"][task_id]
        if task.get("overlay"):
            return for_task(cfg, task_id, task)
        inputs = inputs_for(task, policy)
    profiles, mirrors, requests = paths(cfg)
    doc = load(cfg, task_id)
    if doc is None:
        atomic_file(requests / (task_id + ".json"), canonical(inputs), 0o640)
        unit("start", f"sz-wf01-mirror@{task_id}.service")
        deadline = clock() + wait
        while doc is None:
            if clock() > deadline:
                raise Blocked("task profile build timed out")
            sleep(2)
            doc = load(cfg, task_id)
    if doc["inputs_sha256"] != digest(inputs) or doc["slice"]["upstream"] != policy["base_commit"]:
        raise Blocked("task profile built for other inputs")
    baseline.verify_mirror(doc["slice"], mirrors / task_id)
    with store.locked() as state:
        task = state["tasks"][task_id]
        task["overlay"] = {"sha256": digest(doc), "upstream": doc["slice"]["upstream"], "baseline": doc["slice"]["baseline"]}
        return for_task(cfg, task_id, task)


if __name__ == "__main__":
    from .config import installed
    if len(sys.argv) != 3 or sys.argv[1] != "build":
        raise SystemExit("usage: taskprofile build <task_id>")
    run_builder(installed(), sys.argv[2])

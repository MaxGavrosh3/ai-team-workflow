"""Build a parentless local mirror from the exact files in a release profile."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

from .adapters import sensitive_path
from .config import RELEASE
from .core import Blocked, read_relative, safe_rel


def git(repo, *args, data=None):
    env = dict(PATH="/usr/bin:/bin", LC_ALL="C", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL="/dev/null", GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1",
               GIT_AUTHOR_NAME="WF01", GIT_COMMITTER_NAME="WF01",
               GIT_AUTHOR_EMAIL="wf01@invalid", GIT_COMMITTER_EMAIL="wf01@invalid",
               GIT_AUTHOR_DATE="2000-01-01T00:00:00Z", GIT_COMMITTER_DATE="2000-01-01T00:00:00Z")
    return subprocess.run(["/usr/bin/git", "--no-replace-objects", "--git-dir=" + str(repo),
                           "-c", "core.hooksPath=/dev/null", "-c", "safe.directory=" + str(repo), *args], input=data or b"",
                          capture_output=True, check=True, env=env, timeout=30).stdout


def load_profile(route):
    if route not in ("synthetic", "product"):
        raise Blocked("unknown baseline")
    return json.loads((RELEASE / "config" / (route + "-slice.json")).read_bytes())


def base_ok(base_commit, profile):
    """The policy names the upstream commit for a derived task slice, the pinned baseline for the release slice."""
    return base_commit == (profile["upstream"] if profile.get("dynamic") else profile["baseline"])


def check_request(profile, allowed, dependencies, tests):
    if (set(allowed) - set(profile["writable"]) or set(dependencies) - profile["files"].keys()
            or list(tests) != profile["required_tests"]):
        raise Blocked("requested work outside pinned slice")


def required_slice(cfg):
    profile = cfg.get("slice")
    if not isinstance(profile, dict) or "upstream" not in profile or not all(profile.get(k) for k in (
            "baseline", "files", "writable", "required_tests", "command")):
        raise Blocked("pinned slice required")
    tests = cfg["profiles"]["tests"]
    if any(tests[k] != profile[k] for k in ("required_tests", "command")):
        raise Blocked("installed test profile outside pinned slice")
    return profile


def check_task(cfg, task_id, task, policy):
    profile = required_slice(cfg)
    req = task["versions"][-1]["request"]
    if policy is None:
        # task_admission separately consumes the signed registration-bound start.
        if (task.get("task_approval", {}).get("action") != "start" or not task.get("registration")):
            raise Blocked("slice admission missing")
    elif not base_ok(policy.get("base_commit"), profile):
        raise Blocked("policy base outside pinned slice")
    deps = req.get("dependencies")
    if (deps is None and set(req) == {"allowed_paths", "specification"}
            and task.get("task_approval", {}).get("action") == "start" and task.get("registration")):
        deps = []  # Existing v2 standalone registrations predate this explicit empty list.
    if not isinstance(deps, list):
        raise Blocked("slice dependency list missing")
    check_request(profile, req["allowed_paths"], deps, cfg["profiles"]["tests"]["required_tests"])
    if task.get("frozen_path"):
        expected = Path(cfg["snapshots"]) / task_id / task["run_id"]
        if Path(task["frozen_path"]) != expected or expected.resolve(strict=True) != expected:
            raise Blocked("frozen snapshot identity")
    reg = task.get("registration")
    if reg:
        if (reg["task_id"] != task_id or reg["input_version"] != profile["baseline"] or reg["test_profile"] != cfg["profiles"]["tests"]
                or reg["dev_root"] != str(Path(cfg["workspaces"]) / task_id)):
            raise Blocked("registration outside pinned slice")
        check_request(profile, reg["allowed_paths"], [], reg["test_profile"]["required_tests"])


def verify_slice_snapshot(profile, directory, paths, changed):
    if set(paths) != profile["files"].keys() or set(changed) - set(profile["writable"]):
        raise Blocked("snapshot outside pinned slice")
    for path in set(paths) - set(changed):
        data = read_relative(directory, path)
        if hashlib.sha256(data).hexdigest() != profile["files"][path]["sha256"]:
            raise Blocked("frozen dependency differs from pinned blob")


def verify_mirror(profile, mirror):
    # A worker can read the entire mirror, including objects outside the selected ref.
    # Restrict the object store itself, not just the checked-out tree.
    mirror = Path(mirror)
    if (mirror.resolve(strict=True) != mirror or (mirror / "objects/info/alternates").exists()
            or (mirror / "objects/info/http-alternates").exists() or git(mirror, "remote")
            or git(mirror, "rev-parse", "--is-bare-repository").strip() != b"true"):
        raise Blocked("mirror is not a standalone local baseline")
    expected = profile["baseline"].encode()
    refs = git(mirror, "for-each-ref", "--format=%(objectname) %(refname)").splitlines()
    if refs != [expected + b" refs/heads/baseline"] or git(mirror, "rev-parse", "HEAD").strip() != expected:
        raise Blocked("unexpected mirror ref")
    reachable = set(git(mirror, "rev-list", "--objects", "--no-object-names", "HEAD").splitlines())
    objects = set(git(mirror, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)").splitlines())
    if objects != reachable:
        raise Blocked("objects outside baseline")


def materialize(dest, files, blobs, message):
    """Write the blobs and one parentless commit of exactly these files into a fresh bare repository."""
    tree = {}
    dest = Path(dest).absolute()
    dest.mkdir()  # Fresh operator-owned directory. A partial build has no published ref.
    git(dest, "init", "--bare", "--template=", "--object-format=sha1", "-b", "baseline", str(dest))
    for path, data in blobs.items():
        oid = git(dest, "hash-object", "-w", "--stdin", data=data).decode().strip()
        if oid != files[path]["oid"]:
            raise Blocked("baseline blob identity mismatch")
        parts = path.split("/")
        folder = tree
        for part in parts[:-1]:
            folder = folder.setdefault(part, {})
        folder[parts[-1]] = oid

    def write_tree(folder):
        entries = []
        for name, value in folder.items():
            kind = "100644 blob " + value if isinstance(value, str) else "040000 tree " + write_tree(value)
            entries.append(f"{kind}\t{name}\0")
        return git(dest, "mktree", "-z", data="".join(entries).encode()).decode().strip()

    commit = git(dest, "commit-tree", write_tree(tree), data=message.encode()).decode().strip()
    git(dest, "update-ref", "refs/heads/baseline", commit, "0" * 40)
    return commit


def build(route, dest, upstream=None):
    profile = load_profile(route)
    source = profile["upstream"]
    if bool(source) != bool(upstream):
        raise Blocked("baseline source mismatch")
    if upstream and (not upstream.is_absolute() or not upstream.is_dir()
                     or git(upstream, "cat-file", "-t", source) != b"commit\n"):
        raise Blocked("local upstream commit unavailable")
    blobs = {}
    for path, spec in profile["files"].items():
        safe_rel(path)
        if (sensitive_path(path) or not re.fullmatch(r"[a-zA-Z0-9_./-]+", path)
                or ".git" in path.split("/") or spec["mode"] != "100644"
                or not 0 <= spec["size"] <= 1_000_000 or sum(map(len, blobs.values())) + spec["size"] > 100_000_000):
            raise Blocked("unsafe baseline member")
        if upstream:
            entry = git(upstream, "ls-tree", "-lz", source, "--", path)
            expected = f'100644 blob {spec["oid"]} {spec["size"]:7d}\t{path}\0'
            if entry != expected.encode():
                raise Blocked("upstream tree mismatch")
            data = git(upstream, "cat-file", "blob", spec["oid"])
        else:
            data = read_relative(RELEASE / "fixtures/synthetic", path)
        if len(data) != spec["size"] or hashlib.sha256(data).hexdigest() != spec["sha256"]:
            raise Blocked("baseline bytes mismatch")
        blobs[path] = data
    check_request(profile, profile["writable"], profile["writable"] + profile["required_tests"], profile["required_tests"])
    message = "WF01 " + route + " baseline\nsource " + (source or "release fixture") + "\n"
    commit = materialize(dest, profile["files"], blobs, message)
    if commit != profile["baseline"]:
        raise Blocked("derived commit mismatch: " + commit)
    verify_mirror(profile, dest)
    return commit


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("route", choices=("synthetic", "product"))
    parser.add_argument("destination", type=Path)
    parser.add_argument("--upstream-git-dir", type=Path)
    args = parser.parse_args()
    print(build(args.route, args.destination, args.upstream_git_dir))

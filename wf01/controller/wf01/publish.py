"""Publication of an accepted task as a branch and a pull request (finish9, change 2).

The controller prepares a bundle from the frozen, tested snapshot after the owner's signed `publish` command.
A separate unprivileged service sends it to GitHub through the REST Git Data API: no clone, no Git binary, no
shell. The token is a systemd credential of that service only. The service never touches `main`, never merges,
and refuses to run if `main` is unprotected or the token user could bypass the protection."""
import base64
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

from .core import Blocked, ID, atomic_file, canonical, digest, safe_rel, snapshot

REPO = "example-org/example-repo"
API = "https://api.github.com"
MAIN = "main"
BRANCH = re.compile(r"[a-z0-9][a-z0-9/-]{0,40}/[A-Za-z0-9_-]{1,64}\Z")
OID = re.compile(r"[0-9a-f]{40}\Z")
MAX_FILES, MAX_FILE = 40, 1_000_000
BUNDLE_KEYS = {"task_id", "run_id", "repo", "base_commit", "branch", "title", "body", "code_sha256", "files"}
RESULT_KEYS = {"task_id", "run_id", "repo", "branch", "commit", "pull_number", "pull_url", "files"}
PULL_URL = re.compile(r"https://github\.com/" + re.escape(REPO) + r"/pull/[0-9]{1,9}\Z")


def blob_sha(data):
    """The Git object id of a file, computed locally."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


# ---- controller side ----------------------------------------------------------------------------------------------

def make_bundle(task_id, task, policy, upstream_commit):
    """The frozen snapshot, checked once more, as the exact bytes to publish."""
    needed = (task["stage"] == "owner_decision" and (task.get("owner") or {}).get("verdict") == "accepted"
              and (task.get("tests") or {}).get("status") == "PASS" and (task.get("technical") or {}).get("verdict") == "PASS"
              and (task.get("product") or {}).get("verdict") == "PASS" and task.get("frozen_path") and task.get("changed_files"))
    if not needed or task.get("publication") or task_id != task["registration"]["task_id"]:
        raise Blocked("task is not ready for publication")
    reg, directory, changed = task["registration"], Path(task["frozen_path"]), sorted(task["changed_files"])
    if not 0 < len(changed) <= MAX_FILES or not BRANCH.fullmatch(reg["branch"]) or not reg["branch"].startswith(policy["branch_prefix"]):
        raise Blocked("publication scope")
    if snapshot(directory, changed)[0] != task["code_sha256"]:
        raise Blocked("snapshot differs from the verified code")
    files = []
    for path in changed:
        data = (directory / safe_rel(path)).read_bytes()
        if len(data) > MAX_FILE:
            raise Blocked("file too large to publish")
        files.append({"path": path, "sha256": hashlib.sha256(data).hexdigest(), "blob": blob_sha(data),
                      "content": base64.b64encode(data).decode()})
    title = f"{task_id}: {reg['branch']}"
    body = "\n".join([
        f"Task `{task_id}` run `{task['run_id']}`. Code snapshot `{task['code_sha256']}`.",
        "Independent tests PASS, technical review PASS, product review PASS, owner decision: accepted.",
        "Changed files: " + ", ".join(f"`{f['path']}`" for f in files) + ".",
        "Published by WF-01 from the tested snapshot. Not merged and not deployed: the owner decides."])
    return {"task_id": task_id, "run_id": task["run_id"], "repo": REPO, "base_commit": upstream_commit, "branch": reg["branch"],
            "title": title, "body": body, "code_sha256": task["code_sha256"], "files": files}


def check_result(bundle, result):
    """The result must describe exactly the published bytes."""
    if (not isinstance(result, dict) or set(result) != RESULT_KEYS or result["task_id"] != bundle["task_id"]
            or result["run_id"] != bundle["run_id"] or result["repo"] != REPO or result["branch"] != bundle["branch"]
            or not OID.fullmatch(str(result["commit"])) or not PULL_URL.fullmatch(str(result["pull_url"]))
            or result["files"] != {f["path"]: f["blob"] for f in bundle["files"]}):
        raise Blocked("publication result does not match the verified snapshot")
    return result


# ---- publisher side -----------------------------------------------------------------------------------------------

def check_bundle(bundle):
    if (not isinstance(bundle, dict) or set(bundle) != BUNDLE_KEYS or bundle["repo"] != REPO
            or not ID.fullmatch(bundle["task_id"]) or not OID.fullmatch(bundle["base_commit"])
            or not BRANCH.fullmatch(bundle["branch"]) or bundle["branch"] in (MAIN, "master")
            or not 0 < len(bundle["files"]) <= MAX_FILES):
        raise Blocked("publication bundle schema")
    seen = set()
    for f in bundle["files"]:
        data = base64.b64decode(f["content"], validate=True)
        if (set(f) != {"path", "sha256", "blob", "content"} or safe_rel(f["path"]) != f["path"] or f["path"] in seen
                or len(data) > MAX_FILE or hashlib.sha256(data).hexdigest() != f["sha256"] or blob_sha(data) != f["blob"]):
            raise Blocked("publication file does not match its digest")
        seen.add(f["path"])
    return bundle


class GitHub:
    def __init__(self, token, opener=urllib.request.urlopen):
        self.token, self.opener = token, opener

    def __call__(self, method, path, body=None):
        request = urllib.request.Request(API + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                         headers={"Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
                                                  "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "sz-wf01-publisher",
                                                  "Content-Type": "application/json"})
        try:
            with self.opener(request, timeout=30) as response:
                return response.status, json.loads(response.read() or b"null")
        except urllib.error.HTTPError as exc:
            return exc.code, None


def need(status, wanted, what):
    if status not in wanted:
        raise Blocked(f"GitHub refused: {what} ({status})")


def guard(call):
    """Refuse to publish unless main is protected by a pull-request rule and the token user cannot push around it."""
    status, repo = call("GET", f"/repos/{REPO}")
    need(status, (200,), "repository")
    # An App installation token has no role on the repository: GitHub answers without the field or with every flag false
    # (seen on 2026-12-16 with push=false), so `push` says nothing. The write rights of this token are fixed when it is
    # minted (ghapp.mint accepts exactly contents:write and pull_requests:write). Refuse only a token that reports a role.
    perms = repo.get("permissions") or {}
    if repo.get("full_name") != REPO or perms.get("admin") or perms.get("maintain"):
        raise Blocked("token user must have write access only, not admin or maintain")
    status, branch = call("GET", f"/repos/{REPO}/branches/{MAIN}")
    need(status, (200,), "main branch")
    status, rules = call("GET", f"/repos/{REPO}/rules/branches/{MAIN}")
    need(status, (200,), "branch rules")
    by_type = {r.get("type"): (r.get("parameters") or {}) for r in rules}
    if not branch.get("protected") or "pull_request" not in by_type:
        raise Blocked("main is not protected by a pull request rule")
    # Read-only check of the rules; nothing is ever written to main. The empty bypass list is the owner's attestation:
    # the App token cannot see it. The owner's ruleset must also require approval and forbid deletion and force pushes.
    if (by_type["pull_request"].get("required_approving_review_count") or 0) < 1 or not {"deletion", "non_fast_forward"} <= by_type.keys():
        raise Blocked("main rules must require an approving review and forbid deletion and force pushes")


def listing(call, sha):
    """Every file of a tree: path -> (mode, type, object id). The answer of `create a tree` lists only the entries of the root
    directory (a nested file shows up as its top directory), so the whole tree is read back, recursively."""
    status, data = call("GET", f"/repos/{REPO}/git/trees/{sha}?recursive=1")
    need(status, (200,), "tree listing")
    if not isinstance(data, dict) or data.get("truncated") or not isinstance(data.get("tree"), list):
        raise Blocked("GitHub tree listing is incomplete")
    files = {}
    for e in data["tree"]:
        if e.get("type") != "tree":
            files[e["path"]] = (e["mode"], e["type"], e["sha"])
    return files


def verify_tree(call, base_tree, new_tree, bundle):
    """The new tree must be the base tree with exactly the bundled files replaced or added: nothing else may differ."""
    expected = listing(call, base_tree)
    expected.update({f["path"]: ("100644", "blob", f["blob"]) for f in bundle["files"]})
    if listing(call, new_tree) != expected:
        raise Blocked("GitHub tree differs from the verified files")


def publish(bundle, call):
    """Branch from the base commit with exactly the bundled files, then a pull request into main. No merge."""
    check_bundle(bundle)
    guard(call)
    status, base = call("GET", f"/repos/{REPO}/git/commits/{bundle['base_commit']}")
    need(status, (200,), "base commit")
    status, _ = call("GET", f"/repos/{REPO}/git/ref/heads/{bundle['branch']}")
    if status != 404:
        raise Blocked("branch already exists or cannot be checked")
    entries = []
    for f in bundle["files"]:
        status, created = call("POST", f"/repos/{REPO}/git/blobs", {"content": f["content"], "encoding": "base64"})
        need(status, (201,), "blob")
        if created["sha"] != f["blob"]:
            raise Blocked("GitHub blob differs from the verified file")
        entries.append({"path": f["path"], "mode": "100644", "type": "blob", "sha": created["sha"]})
    status, tree = call("POST", f"/repos/{REPO}/git/trees", {"base_tree": base["tree"]["sha"], "tree": entries})
    need(status, (201,), "tree")
    verify_tree(call, base["tree"]["sha"], tree["sha"], bundle)
    status, commit = call("POST", f"/repos/{REPO}/git/commits",
                          {"message": bundle["title"] + "\n\n" + bundle["body"], "tree": tree["sha"], "parents": [bundle["base_commit"]]})
    need(status, (201,), "commit")
    status, _ = call("POST", f"/repos/{REPO}/git/refs", {"ref": "refs/heads/" + bundle["branch"], "sha": commit["sha"]})
    need(status, (201,), "branch")
    status, pull = call("POST", f"/repos/{REPO}/pulls", {"title": bundle["title"], "head": bundle["branch"], "base": MAIN,
                                                        "body": bundle["body"], "maintainer_can_modify": False})
    need(status, (201,), "pull request")
    return {"task_id": bundle["task_id"], "run_id": bundle["run_id"], "repo": REPO, "branch": bundle["branch"],
            "commit": commit["sha"], "pull_number": pull["number"], "pull_url": pull["html_url"],
            "files": {f["path"]: f["blob"] for f in bundle["files"]}}


def run_service(directory, token, call=None):
    """Entry of sz-wf01-publish@<task>.service: bundle in, result or error out. Runs once per task."""
    directory = Path(directory)
    if (directory / "result.json").exists() or (directory / "error.json").exists():
        raise Blocked("publication already attempted")
    try:
        bundle = json.loads((directory / "bundle.json").read_bytes())
        result = publish(bundle, call or GitHub(token))
        answer(directory / "result.json", result)
    except Blocked as exc:
        answer(directory / "error.json", {"error": str(exc)[:300]})
        return 1
    return 0


def answer(path, document):
    """The controller (another user, not in the publisher's group) must read the answer. The unit's umask (0027) would leave
    it 0640; the owner of a file may chmod it, and that does not touch the setgid bit of the directory."""
    atomic_file(path, canonical(document), 0o644)
    os.chmod(path, 0o644)


# ---- controller step ----------------------------------------------------------------------------------------------

def prepare_directory(directory):
    """The publisher (group sz-wf01-pub) must read the bundle and write result.json or error.json in this directory.
    The parent is setgid with that group, so a new directory inherits it; the controller's umask (0027) would remove the
    group's write bit, hence mkdir under umask 0. chmod must not be used: the controller is not a member of the group,
    and the kernel then drops the setgid bit, so new files would get the controller's own group."""
    previous = os.umask(0)
    try:
        directory.mkdir(mode=0o770, exist_ok=True)
    finally:
        os.umask(previous)
    status, parent = directory.stat(), directory.parent.stat()
    if status.st_gid != parent.st_gid or status.st_mode & 0o2070 != 0o2070:
        raise Blocked("publication directory is not writable by the publisher group (setgid, group rwx required)")


def controller_step(store, cfg, task_id, unit, *, clock=None, sleep=None, wait=180):
    """After the owner's signed `publish`: write the bundle, start the publisher once, record what it did."""
    import time
    from . import taskprofile
    from .core import transition
    clock, sleep = clock or time.time, sleep or time.sleep
    if not cfg.get("publish_dir"):
        raise Blocked("publication is not installed")
    with store.locked() as state:
        task = state["tasks"][task_id]
        if not task.get("publish_requested") or task.get("publication"):
            return None
        upstream = taskprofile.for_task(cfg, task_id, task)["slice"]["upstream"]
        directory = Path(cfg["publish_dir"]) / task_id
        if task.pop("publication_retry", False):
            if (directory / "result.json").exists():
                raise Blocked("a publication result exists: nothing is repeated")
            for name in ("bundle.json", "error.json"):           # a retry builds the bundle again from the accepted task
                (directory / name).unlink(missing_ok=True)
        if not (directory / "bundle.json").exists():
            try:
                bundle = make_bundle(task_id, task, state["policy"], upstream)
            except Blocked as exc:
                task["publication"] = {"status": "failed", "error": str(exc)[:300]}
                transition(state, task_id, "publication_failed", "-")
                return task["publication"]
            prepare_directory(directory)
            atomic_file(directory / "bundle.json", canonical(bundle), 0o640)
            if (directory / "bundle.json").stat().st_gid != directory.parent.stat().st_gid:
                (directory / "bundle.json").unlink()
                raise Blocked("bundle would not be readable by the publisher group")
            unit("start", f"sz-wf01-publish@{task_id}.service")
    bundle = json.loads((directory / "bundle.json").read_bytes())
    deadline = clock() + wait
    while not ((directory / "result.json").exists() or (directory / "error.json").exists()):
        if clock() > deadline:
            outcome = {"status": "failed", "error": "publisher gave no answer in time"}
            break
        sleep(2)
    else:
        try:
            if (directory / "result.json").exists():
                result = check_result(bundle, json.loads((directory / "result.json").read_bytes()))
                outcome = {"status": "published", "branch": result["branch"], "commit": result["commit"],
                           "pull_url": result["pull_url"], "code_sha256": bundle["code_sha256"]}
            else:
                outcome = {"status": "failed", "error": str(json.loads((directory / "error.json").read_bytes()).get("error", ""))[:300]}
        except OSError:
            outcome = {"status": "failed", "error": "publisher answer unreadable"}
    with store.locked() as state:
        state["tasks"][task_id]["publication"] = outcome
        transition(state, task_id, "published" if outcome["status"] == "published" else "publication_failed",
                   outcome.get("pull_url", "-"))
    return outcome


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "check":
        # Read and probe only: the same guard the publisher runs, without any bundle. Used before the first connection.
        from .ghapp import mint
        try:
            guard(GitHub(mint(os.environ["CREDENTIALS_DIRECTORY"], "publish")))
        except Blocked as exc:
            print("GUARD REFUSES:", exc)
            raise SystemExit(1)
        print("GUARD OK: main rules are in place (bypass list is attested by the owner)")
        raise SystemExit(0)
    if len(sys.argv) != 3 or sys.argv[1] != "run" or not ID.fullmatch(sys.argv[2]):
        raise SystemExit("usage: publish run <task_id> | check")
    credentials = os.environ.get("CREDENTIALS_DIRECTORY")
    if not credentials:
        raise SystemExit("no systemd credentials")
    from .ghapp import mint
    token = mint(credentials, "publish")
    raise SystemExit(run_service(Path("/var/lib/sz-wf01/publish") / sys.argv[2], token))

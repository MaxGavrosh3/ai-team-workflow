"""A GitHub REST stand-in backed by a real Git repository, with the answers shaped like GitHub's: `create a tree` answers with the
entries of the ROOT directory only (a nested file appears as its top directory), the recursive listing has trees and blobs."""
import base64
import os
import subprocess
import tempfile

from wf01 import publish


class GitBackedGitHub:
    def __init__(self, gitdir, *, truncated=False, extra_file=None, swap=None):
        self.gitdir, self.calls, self.truncated, self.extra_file, self.swap = str(gitdir), [], truncated, extra_file, swap
        self.refs, self.pulls = {}, []

    def git(self, *args, env=None, data=None):
        done = subprocess.run(["git", "--git-dir", self.gitdir, *args], input=data, capture_output=True, check=False,
                              env=dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", **(env or {})))
        if done.returncode:
            raise KeyError(done.stderr.decode()[:200])
        return done.stdout

    def root_entries(self, tree):
        out = []
        for row in self.git("ls-tree", "-z", tree).split(b"\0"):
            if row:
                meta, _, name = row.partition(b"\t")
                mode, kind, sha = meta.decode().split()
                out.append({"path": name.decode(), "mode": mode, "type": kind, "sha": sha})
        return out

    def all_entries(self, tree):
        out = []
        for row in self.git("ls-tree", "-r", "-t", "-z", tree).split(b"\0"):
            if row:
                meta, _, name = row.partition(b"\t")
                mode, kind, sha = meta.decode().split()
                out.append({"path": name.decode(), "mode": mode, "type": kind, "sha": sha})
        return out

    def __call__(self, method, path, body=None):
        self.calls.append((method, path))
        repo = "/repos/" + publish.REPO
        if (method, path) == ("GET", repo):
            return 200, {"full_name": publish.REPO, "permissions": {"admin": False, "maintain": False, "push": False, "triage": False, "pull": False}}
        if path == repo + "/branches/main":
            return 200, {"protected": True}
        if path == repo + "/rules/branches/main":
            return 200, [{"type": "pull_request", "parameters": {"required_approving_review_count": 1}}, {"type": "deletion"}, {"type": "non_fast_forward"}]
        if method == "GET" and path.startswith(repo + "/git/commits/"):
            try:
                return 200, {"tree": {"sha": self.git("rev-parse", path.rsplit("/", 1)[1] + "^{tree}").decode().strip()}}
            except KeyError:
                return 404, None
        if method == "GET" and path.startswith(repo + "/git/ref/heads/"):
            return (200, {}) if path.rsplit("heads/", 1)[1] in self.refs else (404, None)
        if path == repo + "/git/blobs":
            sha = self.git("hash-object", "-w", "--stdin", data=base64.b64decode(body["content"])).decode().strip()
            return 201, {"sha": sha}
        if path == repo + "/git/trees" and method == "POST":
            with tempfile.TemporaryDirectory() as tmp:
                env = {"GIT_INDEX_FILE": os.path.join(tmp, "index")}
                self.git("read-tree", body["base_tree"], env=env)
                for e in body["tree"]:
                    sha = self.git("hash-object", "-w", "--stdin", data=b"other\n").decode().strip() if self.swap else e["sha"]
                    self.git("update-index", "--add", "--cacheinfo", f"{e['mode']},{sha},{e['path']}", env=env)
                if self.extra_file:
                    sha = self.git("hash-object", "-w", "--stdin", data=b"extra\n").decode().strip()
                    self.git("update-index", "--add", "--cacheinfo", f"100644,{sha},{self.extra_file}", env=env)
                tree = self.git("write-tree", env=env).decode().strip()
            return 201, {"sha": tree, "tree": self.root_entries(tree)}
        if method == "GET" and path.startswith(repo + "/git/trees/"):
            sha = path.split("/git/trees/")[1].split("?")[0]
            return 200, {"sha": sha, "tree": self.all_entries(sha), "truncated": self.truncated}
        if path == repo + "/git/commits" and method == "POST":
            sha = self.git("commit-tree", body["tree"], *sum((["-p", p] for p in body["parents"]), []), "-m", body["message"],
                           env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}).decode().strip()
            return 201, {"sha": sha}
        if path == repo + "/git/refs" and method == "POST":
            self.refs[body["ref"].split("refs/heads/")[1]] = body["sha"]
            return 201, {}
        if path == repo + "/pulls" and method == "POST":
            self.pulls.append(body)
            return 201, {"number": 78, "html_url": f"https://github.com/{publish.REPO}/pull/78"}
        raise AssertionError((method, path))

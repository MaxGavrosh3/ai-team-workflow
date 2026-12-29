"""The publisher against a Git-backed GitHub with a realistic nested tree: creation, read-back of the whole tree, result."""
import base64
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from gitbacked import GitBackedGitHub
from wf01 import publish
from wf01.core import Blocked

ENV = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t",
           GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
CRON = "async def _tick():\n    try:\n        pass\n    except:\n        pass\n"
CRON_NEW = "async def _tick():\n    try:\n        pass\n    except Exception as e:\n        logger.warning('x %s', type(e).__name__)\n"
TEST = "def test_a():\n    assert True\n"
TEST_NEW = TEST + "\n\ndef test_saved_search_cron_has_no_silent_except():\n    assert True\n"


def run(*args, cwd):
    return subprocess.run(args, cwd=cwd, env=ENV, check=True, capture_output=True, text=True).stdout.strip()


class Tree(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        work = root / "work"
        files = {"backend/app/celery/saved_search_cron.py": CRON, "backend/tests/test_compose_restart_policy_contract.py": TEST,
                 "README.md": "r\n", ".gitattributes": "* text=auto\n*.ps1 text eol=crlf\n", "frontend/src/a.ts": "a\n"}
        files.update({f"scripts/s{i}.ps1": f"x{i}\n" for i in range(300)})
        files.update({f"docs/d{i}/n.md": f"d{i}\n" for i in range(50)})
        for name, text in files.items():
            (work / name).parent.mkdir(parents=True, exist_ok=True)
            (work / name).write_text(text)
        run("git", "init", "-q", "-b", "main", cwd=work)
        run("git", "add", "-A", cwd=work)
        run("git", "commit", "-q", "-m", "base", cwd=work)
        cls.base = run("git", "rev-parse", "HEAD", cwd=work)
        cls.gitdir = root / "gh.git"
        run("git", "clone", "-q", "--bare", str(work), str(cls.gitdir), cwd=root)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def bundle(self):
        files = []
        for path, text in (("backend/app/celery/saved_search_cron.py", CRON_NEW), ("backend/tests/test_compose_restart_policy_contract.py", TEST_NEW)):
            data = text.encode()
            files.append({"path": path, "sha256": __import__("hashlib").sha256(data).hexdigest(), "blob": publish.blob_sha(data),
                          "content": base64.b64encode(data).decode()})
        return {"task_id": "t_d2ed5810", "run_id": "R-1", "repo": publish.REPO, "base_commit": self.base, "branch": "wf01/t_d2ed5810",
                "title": "t", "body": "b", "code_sha256": "0" * 64, "files": files}

    def test_nested_files_publish_and_the_result_matches(self):
        gh = GitBackedGitHub(self.gitdir)
        result = publish.publish(self.bundle(), gh)
        publish.check_result(self.bundle(), result)
        tree = run("git", "--git-dir", str(self.gitdir), "rev-parse", result["commit"] + "^{tree}", cwd=self.tmp.name)
        changed = run("git", "--git-dir", str(self.gitdir), "diff-tree", "-r", "--name-only", self.base, result["commit"], cwd=self.tmp.name).split()
        self.assertEqual(sorted(changed), sorted(f["path"] for f in self.bundle()["files"]))
        self.assertEqual(gh.pulls[0]["base"], "main")
        self.assertTrue(tree)

    def test_the_create_tree_answer_alone_cannot_show_nested_files(self):
        status, base = GitBackedGitHub(self.gitdir)("GET", f"/repos/{publish.REPO}/git/commits/{self.base}")
        gh = GitBackedGitHub(self.gitdir)
        blob = gh("POST", f"/repos/{publish.REPO}/git/blobs", {"content": base64.b64encode(b"z\n").decode(), "encoding": "base64"})[1]["sha"]
        _, tree = gh("POST", f"/repos/{publish.REPO}/git/trees", {"base_tree": base["tree"]["sha"], "tree": [
            {"path": "backend/app/celery/saved_search_cron.py", "mode": "100644", "type": "blob", "sha": blob}]})
        self.assertNotIn("backend/app/celery/saved_search_cron.py", [e["path"] for e in tree["tree"]])   # what broke the first real attempt

    def test_any_other_difference_in_the_new_tree_is_refused(self):
        for name, gh in (("extra file", GitBackedGitHub(self.gitdir, extra_file="scripts/extra.ps1")),
                         ("another blob", GitBackedGitHub(self.gitdir, swap="e" * 40)),
                         ("truncated listing", GitBackedGitHub(self.gitdir, truncated=True))):
            with self.subTest(name), self.assertRaises(Blocked):
                publish.publish(self.bundle(), gh)
            self.assertFalse([1 for m, p in gh.calls if m == "POST" and p.endswith(("/git/commits", "/git/refs", "/pulls"))])   # no branch, no pull request

    def test_a_base_commit_that_github_does_not_have_is_refused(self):
        bundle = self.bundle()
        bundle["base_commit"] = "a" * 40
        with self.assertRaisesRegex(Blocked, "base commit"):
            publish.publish(bundle, GitBackedGitHub(self.gitdir))


if __name__ == "__main__":
    unittest.main()

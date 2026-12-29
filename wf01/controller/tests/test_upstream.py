"""Upstream clone refresh: real local Git for the fetch, a recording runner for the credential handling."""
import base64
import subprocess
import tempfile
import unittest
from pathlib import Path

from wf01 import upstream
from wf01.core import Blocked


def git(*args, cwd):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout.strip()


class Upstream(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.remote = self.root / "remote"
        self.remote.mkdir()
        git("init", "-q", "-b", "main", cwd=self.remote)
        (self.remote / "a.txt").write_text("one\n")
        git("add", "-A", cwd=self.remote)
        git("commit", "-q", "-m", "one", cwd=self.remote)

    def test_clone_then_follow_main(self):
        target = self.root / "up.git"
        first = upstream.sync(target, "file://" + str(self.remote))
        self.assertEqual(first, git("rev-parse", "HEAD", cwd=self.remote))
        (self.remote / "a.txt").write_text("two\n")
        git("commit", "-q", "-am", "two", cwd=self.remote)
        second = upstream.sync(target, "file://" + str(self.remote))
        self.assertEqual(second, git("rev-parse", "HEAD", cwd=self.remote))
        self.assertNotEqual(first, second)
        self.assertEqual(git("--git-dir", str(target), "rev-parse", "--is-bare-repository", cwd=self.root), "true")

    def test_failure_is_an_error_and_does_not_repeat_the_url(self):
        with self.assertRaises(Blocked) as caught:
            upstream.sync(self.root / "up2.git", "file://" + str(self.root / "missing"))
        self.assertNotIn("missing", str(caught.exception))

    def test_token_is_only_in_the_environment_of_the_fetch(self):
        calls = []

        def run(argv, **kw):
            calls.append((argv, kw.get("env", {})))
            return subprocess.CompletedProcess(argv, 0, stdout="a" * 40 + "\n", stderr="")

        target = self.root / "up3.git"
        target.mkdir()
        (target / "HEAD").write_text("ref: refs/heads/main\n")
        upstream.sync(target, "https://example.invalid/x.git", "SECRET-TOKEN", run=run)
        self.assertTrue(all("SECRET-TOKEN" not in " ".join(argv) for argv, _ in calls))
        fetch = [env for argv, env in calls if "fetch" in argv][0]
        self.assertIn(base64.b64encode(b"x-access-token:SECRET-TOKEN").decode(), fetch["GIT_CONFIG_VALUE_0"])
        self.assertEqual(fetch["GIT_ALLOW_PROTOCOL"], "https:file")


if __name__ == "__main__":
    unittest.main()

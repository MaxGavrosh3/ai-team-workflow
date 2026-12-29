"""Offline replay. Recorded paths are data only."""
from pathlib import Path
import sys
import tempfile
import unittest

from test_no_shell_one import FIXTURES, JOB, SHA
from wf01 import devrun as dev

PRODUCER = Path(__file__).resolve().parent/"fixtures/fake_exec.py"


class Handoff(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (FIXTURES/"stdout.jsonl").read_bytes()
        if dev.digest(cls.raw) != SHA:
            raise AssertionError("no-shell-one fixture changed")

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path.cwd())))
        self.cwd, self.out = root/"task", root/"out"
        self.cwd.mkdir()
        self.source = root/"fixture.jsonl"
        prompt = "Синтетический вход\n"
        self.job = dict(cwd=JOB["cwd"], allowed_paths=["acceptance.txt"],
                        prompt=prompt, prompt_sha256=dev.digest(prompt.encode()))

    def replay(self, data=None, *, rc=0, changed=("acceptance.txt",), expected=None):
        data = self.raw if data is None else data
        self.source.write_bytes(data)
        self.job["expected_stdout_sha256"] = expected or dev.digest(data)
        self.job["job_sha256"] = dev.digest(self.job)
        argv = [sys.executable, "-ISB", str(PRODUCER), str(self.source), str(rc)]
        return dev.handoff(self.cwd, self.out, self.job, argv, {}, list(changed), "qualification")

    def blocked(self, reason, *args, **kwargs):
        result = self.replay(*args, **kwargs)
        self.assertEqual(result["returncode"], 74)
        self.assertEqual(result["reason"], reason)
        self.assertNotIn("verified", result)

    def test_qualification(self):
        result = self.replay(expected=SHA)
        self.assertEqual(result["returncode"], 0, result.get("reason"))
        self.assertEqual(result["job_sha256"], self.job["job_sha256"])
        self.assertEqual(result["stdout_sha256"], SHA)
        self.assertEqual(result["stderr_sha256"], dev.digest(b""))
        self.assertEqual(result["verified"]["paths"], ["acceptance.txt"])
        self.assertEqual(result["verified"]["command_count"], 0)
        self.assertEqual(result["verified"]["file_change_count"], 1)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.out/"prompt.txt").read_bytes(), self.job["prompt"].encode())
        self.assertEqual((self.out/"stdout.jsonl").read_bytes(), self.raw)

    def test_truncated(self):
        self.blocked("incomplete exec turn", b"".join(self.raw.splitlines(True)[:-1]))

    def test_after_completion(self):
        self.blocked("model_not_evidenced", self.raw + b'{"type":"turn.started"}\n')

    def test_command(self):
        lines = self.raw.splitlines(True)
        cmd = dict(type="command_execution", id="cmd", command="synthetic", aggregated_output="")
        start = dict(type="item.started", item=dict(cmd, status="in_progress", exit_code=None))
        end = dict(type="item.completed", item=dict(cmd, status="completed", exit_code=0))
        lines[3:3] = [dev.canonical(row) + b"\n" for row in (start, end)]
        self.blocked("model_not_evidenced", b"".join(lines))

    def test_outside_scope(self):
        self.blocked("model_not_evidenced", self.raw.replace(b"acceptance.txt", b"other.txt"))

    def test_changed_paths(self):
        self.job["allowed_paths"].append("other.txt")
        self.blocked("stream paths mismatch", changed=["other.txt"])

    def test_failed_producer(self):
        self.blocked("exec failed", rc=1)
        self.assertEqual(dev.artifact_sha(self.out/"stdout.jsonl"), SHA)

    def test_used_output(self):
        self.out.mkdir()
        self.blocked("FileExistsError")
        self.assertEqual(list(self.out.iterdir()), [])

    def test_wrong_digest(self):
        self.blocked("stdout SHA-256 mismatch", expected="0"*64)

    def test_wrong_prompt(self):
        self.job["prompt"] = "changed"
        self.blocked("prompt mismatch")
        self.assertFalse(self.out.exists())

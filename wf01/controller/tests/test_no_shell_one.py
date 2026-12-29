"""Frozen no-shell-one data. Never access the recorded workspace or execute argv."""
import io
import json
from pathlib import Path
import unittest

from wf01 import core, execjsonl

FIXTURES = Path(__file__).resolve().parents[2] / "refs/no-shell-one"
SHA = "e82661d0f3f196eac9f07264eee2c05de5aef812428a2e850103b96c49bee0bc"
SPENT_SHA = "8d3fbdc30dfc1c4c3db125d6305757a73a1c5fcefe728e0184f8b7660eade3db"
JOB = dict(returncode=0, allowed_paths=["acceptance.txt"],
           cwd="/home/operator/.hermes/example/lab/wf01-final-permanent-02/"
               "permission-completion/no-shell-one/task")


class NoShellOne(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (FIXTURES/"stdout.jsonl").read_bytes()
        if core.digest(cls.raw) != SHA:
            raise AssertionError("no-shell-one fixture changed")
        lines = cls.raw.splitlines(keepends=True)
        cls.prefix = b"".join(lines[:3])
        cls.change = b"".join(lines[3:5])
        cls.suffix = b"".join(lines[5:])

    def test_argv(self):
        spent = (FIXTURES/"spent.json").read_bytes()
        self.assertEqual(core.digest(spent), SPENT_SHA)
        self.assertEqual(json.dumps(execjsonl.exec_argv_dev(no_shell=True)).encode(), spent)

    def test_qualification(self):
        result = execjsonl.verify(io.BytesIO(self.raw), SHA, JOB, ["acceptance.txt"],
                                  mode="qualification")
        self.assertEqual(result["paths"], ["acceptance.txt"])
        self.assertEqual(result["command_count"], 0)
        self.assertEqual(result["file_change_count"], 1)
        self.assertEqual(result["path_evidence"], "file_change")

    def reject(self, items, job=JOB):
        data = self.prefix + items + self.suffix
        with self.assertRaises(core.Blocked):
            execjsonl.verify(io.BytesIO(data), core.digest(data), job, ["acceptance.txt"],
                             mode="qualification")

    def test_command_pair(self):
        command = dict(type="command_execution", id="cmd", command="synthetic", aggregated_output="")
        start = dict(type="item.started", item=dict(command, status="in_progress", exit_code=None))
        end = dict(type="item.completed", item=dict(command, status="completed", exit_code=0))
        self.reject(core.canonical(start) + b"\n" + core.canonical(end) + b"\n" + self.change)

    def test_outside_allowed_paths(self):
        self.reject(self.change.replace(b"acceptance.txt", b"other.txt"))

    def test_missing_change(self):
        self.reject(b"")

    def test_code_mode(self):
        for kind in ("exec", "wait"):
            with self.subTest(kind=kind):
                event = dict(type="item.completed", item=dict(id="code", type=kind))
                self.reject(core.canonical(event) + b"\n" + self.change)

    def test_extra_change(self):
        # Even an allowed file must match the independent list of changed paths.
        extra = self.change.replace(b"item_1", b"extra").replace(b"acceptance.txt", b"other.txt")
        self.reject(self.change + extra, dict(JOB, allowed_paths=["acceptance.txt", "other.txt"]))

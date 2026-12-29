"""Offline replay of a data-only copy and synthetic reserve checks."""
import io
from pathlib import Path
import unittest
from unittest.mock import patch

import test_devrun_reserve as fixture
from wf01 import devrun as dev, execjsonl

COPY = Path(__file__).resolve().parents[2] / "refs/reserve-one.jsonl"
SHA = "091f47c799e08d19c2dc3ba3a88856cb49819dc1790ace128f8aeed6a39497dd"
# External Hermes assertions. Never resolve or access the original cwd.
JOB = dict(mode="DEV-reserve", returncode=0, allowed_paths=[dev.TARGET],
           base="98f5632b85865600190fa4c7a4c88a6137e3bad8",
           cwd="/home/operator/.hermes/example/lab/wf01-final-permanent-02/"
               "permission-completion/reserve-one/task")


def synthetic(command=False, change=None):
    rows = fixture.synthetic_stream().splitlines(keepends=True)
    items = []
    if command:
        item = dict(type="command_execution", id="cmd", command="synthetic", aggregated_output="")
        for phase, status, code in (("started", "in_progress", None), ("completed", "completed", 0)):
            items.append(dev.canonical(dict(type="item."+phase,
                                            item=dict(item, status=status, exit_code=code))) + b"\n")
    if change:
        items.extend(row.replace(dev.TARGET.encode(), change.encode()) for row in rows[2:4])
    return b"".join(rows[:2] + items + rows[4:])


class Stream(unittest.TestCase):
    def replay(self, mode="dev", sha=SHA, job=JOB, **kwargs):
        return execjsonl.verify(COPY.open("rb"), sha, job, job["allowed_paths"], mode, **kwargs)

    def test_external_hermes_evidence(self):
        result = self.replay(reserve_git_checked=True)
        summary = {k: result[k] for k in ("command_count", "paths", "file_change_count", "path_evidence")}
        self.assertEqual(summary, dict(command_count=1, paths=[], file_change_count=0,
                                       path_evidence="git_only"))
        print("Offline reduction only", summary)

    def test_strict_default_even_with_reserve_label(self):
        with self.assertRaisesRegex(dev.Blocked, "^stream paths mismatch$"):
            self.replay()

    def test_run_and_arbitrary_paths(self):
        for job in (dict(JOB, mode="DEV"), dict(JOB, allowed_paths=["other"])):
            with self.assertRaisesRegex(dev.Blocked, "^stream paths mismatch$"):
                self.replay(job=job, reserve_git_checked=True)

    def test_qualification_rejects_command(self):
        with self.assertRaises(dev.Blocked):
            self.replay("qualification", reserve_git_checked=True)

    def test_wrong_digest(self):
        with self.assertRaises(dev.Blocked):
            self.replay(sha="0"*64, reserve_git_checked=True)

    def test_empty_and_foreign_change(self):
        for data in (synthetic(), synthetic(True, "other")):
            with self.assertRaises(dev.Blocked) as blocked:
                execjsonl.verify(io.BytesIO(data), dev.digest(data), JOB, [dev.TARGET],
                                 "dev", reserve_git_checked=True)
            if data == synthetic():
                self.assertEqual(str(blocked.exception), "stream paths mismatch")

    def test_file_change_pair_counted_once(self):
        for mode in ("dev", "qualification"):
            data = synthetic(mode == "dev", dev.TARGET)
            result = execjsonl.verify(io.BytesIO(data), dev.digest(data), JOB, [dev.TARGET],
                                      mode, reserve_git_checked=True)
            self.assertEqual(result["file_change_count"], 1)
            self.assertEqual(result["path_evidence"], "file_change")
            self.assertEqual(result["paths"], [dev.TARGET])


class ReserveCheck(unittest.TestCase):
    def setUp(self):
        case = self.case = fixture.Reserve()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.data = synthetic(command=True)
        case.prepare()

    def test_synthetic_check(self):
        result = self.case.verify()["verified"]
        self.assertEqual(result["path_evidence"], "git_only")
        self.assertEqual(result["paths"], [])

    def blocked_before_verify(self, reason):
        with patch.object(execjsonl, "verify", side_effect=AssertionError("premature verify")):
            self.case.verify(reason)

    def test_diff(self):
        self.case.diff += b"extra"
        self.blocked_before_verify("unexpected diff")

    def test_status(self):
        def extra_status(argv, **kwargs):
            proc = self.case.fake_git(argv, **kwargs)
            if argv[5] == "status":
                proc.stdout += b"?? extra\0"
            return proc
        self.case.git.side_effect = extra_status
        self.blocked_before_verify("unexpected git status")

    def test_bytes(self):
        self.case.target.write_bytes(dev.AFTER + b"extra")
        self.blocked_before_verify("unexpected target mode or bytes")

    def test_head(self):
        self.case.head = "b"*40
        self.blocked_before_verify("HEAD changed")

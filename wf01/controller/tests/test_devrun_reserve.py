"""Offline reserve contract. Only synthetic files and mocked processes."""
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from wf01 import devrun as dev


def synthetic_stream():
    change = dict(id="1", type="file_change", changes=[dict(path=dev.TARGET, kind="update")])
    rows = [
        dict(type="thread.started", thread_id="11111111-1111-4111-8111-111111111111"),
        dict(type="turn.started"),
        dict(type="item.started", item=dict(change, status="in_progress")),
        dict(type="item.completed", item=dict(change, status="completed")),
        dict(type="item.completed", item=dict(id="2", type="agent_message",
                                              phase="final_answer", text="synthetic")),
        dict(type="turn.completed", usage=dict(input_tokens=1, cached_input_tokens=0,
             cache_write_input_tokens=0, output_tokens=1, reasoning_output_tokens=0)),
    ]
    return b"".join(dev.canonical(row) + b"\n" for row in rows)


class Reserve(unittest.TestCase):
    def setUp(self):
        for target in ("subprocess.Popen", "socket.socket.connect"):
            self.enterContext(patch(target, side_effect=AssertionError("external call")))
        lab = Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path.cwd()))).resolve()
        self.enterContext(patch.object(dev, "LAB", lab))
        self.host = Path(dev.execjsonl.BINARY).with_name("codex-code-mode-host")
        self.hashes = {dev.execjsonl.BINARY: dev.BINARY_SHA, self.host: dev.HOST_SHA}
        self.enterContext(patch.object(dev, "file_sha", side_effect=self.hashes.__getitem__))
        self.git = self.enterContext(patch("subprocess.run", side_effect=self.fake_git))
        self.cwd, self.out = lab/"copy", lab/"out"
        (self.cwd/".git").mkdir(parents=True)
        self.config = self.cwd/".git/config"
        self.config.write_bytes(b"[core]\n")
        self.info = self.cwd/".git/info"
        self.info.mkdir()
        self.target = self.cwd/dev.TARGET
        self.target.write_bytes(dev.BEFORE)
        self.head = "a"*40
        self.diff = dev.expected_diff()
        self.data = synthetic_stream()

    def fake_git(self, argv, **kwargs):
        self.assertEqual(argv[0], "/usr/bin/git")
        self.assertEqual(kwargs["cwd"], self.cwd)
        self.assertNotIn("CODEX_HOME", kwargs["env"])
        output = {"rev-parse": (self.head+"\n").encode(), "ls-files": b"acceptance.txt\0",
                  "show": dev.BEFORE, "diff": self.diff,
                  "status": b" M acceptance.txt\0" if self.target.read_bytes() == dev.AFTER else b""}
        return dev.subprocess.CompletedProcess(argv, 0, stdout=output[argv[5]])

    def invoke(self, command, *args):
        with patch.object(sys, "argv", ["devrun", command, "--cwd", str(self.cwd),
                                        "--out", str(self.out), *args]):
            return dev.main()

    def prepare(self, code=0):
        self.assertEqual(self.invoke("prepare", "--prompt", dev.PROMPT.decode(), "--prompt-sha",
                         dev.digest(dev.PROMPT), "--base", self.head, "--allowed-path", dev.TARGET), code)
        if code == 0:
            self.assertEqual((self.out/"prompt.txt").read_bytes(), dev.PROMPT)
            self.target.write_bytes(dev.AFTER)
            (self.out/"stdout.jsonl").write_bytes(self.data)

    def verify(self, reason=None, rc=0, sha="valid"):
        args = [] if sha is None else ["--stdout-sha", dev.digest(self.data) if sha == "valid" else sha]
        self.assertEqual(self.invoke("check", "--rc", str(rc), *args), 74 if reason else 0)
        result = json.loads((self.out/"result.json").read_bytes())
        self.assertEqual(result["mode"], "DEV-reserve")
        self.assertEqual(result["verdict"], "Blocked" if reason else "PASS-reserve")
        self.assertEqual(result.get("reason"), reason)
        return result

    def test_pass_reserve(self):
        self.prepare()
        baseline = json.loads((self.out/"baseline.json").read_bytes())
        self.assertEqual(baseline["binary_sha256"], dev.BINARY_SHA)
        self.assertEqual(baseline["host_sha256"], dev.HOST_SHA)
        result = self.verify()
        for key in ("argv", "env", "binary", "binary_sha256", "rc", "model", "effort", "permissions"):
            self.assertEqual(result[key], dev.UNKNOWN)
        self.assertEqual(result["sha256"]["stdout.jsonl"], dev.digest(self.data))
        self.assertEqual(result["verified"]["paths"], [dev.TARGET])

    def test_no_baseline(self):
        self.out.mkdir()
        self.verify("FileNotFoundError")
        self.git.assert_not_called()

    def test_binary_mismatch(self):
        self.hashes[dev.execjsonl.BINARY] = "0"*64
        self.prepare(74)
        self.assertFalse((self.out/"baseline.json").exists())

    def test_prepare_host_mismatch(self):
        self.hashes[self.host] = "0"*64
        self.prepare(74)
        self.assertFalse((self.out/"baseline.json").exists())
        result = json.loads((self.out/"result.json").read_bytes())
        self.assertEqual((result["verdict"], result["reason"]), ("Blocked", "host mismatch"))

    def test_binary_changed(self):
        self.prepare()
        self.hashes[dev.execjsonl.BINARY] = "0"*64
        self.reject_before_git("binary mismatch")

    def test_host_changed(self):
        self.prepare()
        self.hashes[self.host] = "0"*64
        self.reject_before_git("host mismatch")

    def test_host_pin_removed(self):
        self.prepare()
        path = self.out/"baseline.json"
        record = json.loads(path.read_bytes())
        del record["host_sha256"]
        path.write_bytes(dev.canonical(record) + b"\n")
        self.reject_before_git("baseline mismatch")

    def test_rc(self):
        self.prepare()
        self.verify("exec failed", rc=9)

    def test_extra_file(self):
        self.prepare()
        (self.cwd/"extra").touch()
        self.verify("unexpected workspace entries")

    def test_diff(self):
        self.prepare()
        self.diff += b"extra"
        self.verify("unexpected diff")

    def test_changed_head(self):
        self.prepare()
        self.head = "b"*40
        self.verify("HEAD changed")

    def test_other_cwd(self):
        self.prepare()
        self.cwd = self.cwd.parent/"other"
        self.verify("baseline mismatch")

    def test_missing_sha(self):
        self.prepare()
        self.verify("missing or invalid stdout SHA", sha=None)

    def test_malformed_sha(self):
        self.prepare()
        self.verify("missing or invalid stdout SHA", sha="bad")

    def test_wrong_sha(self):
        self.prepare()
        result = self.verify("stdout SHA-256 mismatch", sha="0"*64)
        self.assertNotIn("synthetic", json.dumps(result))
        self.assertNotIn("0"*64, json.dumps(result))

    def reject_before_git(self, reason):
        self.git.reset_mock()
        with patch.object(dev.execjsonl, "verify", side_effect=AssertionError("premature verify")):
            result = self.verify(reason)
        self.git.assert_not_called()
        self.assertNotIn("synthetic-content", json.dumps(result))

    def test_config_changed(self):
        self.prepare()
        baseline = json.loads((self.out/"baseline.json").read_bytes())
        self.assertEqual(baseline["git_state"]["config_sha256"], dev.digest(self.config.read_bytes()))
        self.config.write_bytes(b"synthetic-content")
        self.reject_before_git(".git/config SHA-256 mismatch")

    def test_config_replaced_with_same_bytes(self):
        self.prepare()
        other = self.out/"copy"
        other.write_bytes(self.config.read_bytes())
        other.replace(self.config)
        self.reject_before_git("git metadata changed")

    def test_config_link(self):
        self.prepare()
        other = self.config.rename(self.out/"copy")
        self.config.symlink_to(other)
        self.reject_before_git("unsafe git metadata")

    def test_config_hardlink(self):
        self.prepare()
        (self.out/"copy").hardlink_to(self.config)
        self.reject_before_git("unsafe artifact")

    def test_config_missing(self):
        self.prepare()
        self.config.rename(self.out/"copy")
        self.reject_before_git("unsafe git metadata")

    def test_info_link(self):
        self.prepare()
        other = self.info.rename(self.out/"info")
        self.info.symlink_to(other)
        self.reject_before_git("unsafe git metadata")

    def test_git_link(self):
        self.prepare()
        folder = self.cwd/".git"
        folder.symlink_to(folder.rename(self.out/"git"))
        self.reject_before_git("invalid git directory")

    def test_git_replaced(self):
        self.prepare()
        folder = self.cwd/".git"
        folder.rename(self.out/"git")
        folder.mkdir()
        (self.out/"git/config").rename(self.config)
        (self.out/"git/info").rename(self.info)
        self.reject_before_git("git metadata changed")

    def test_attributes(self):
        self.prepare()
        (self.info/"attributes").write_bytes(b"synthetic-content")
        self.reject_before_git("unexpected .git/info/attributes")

    def test_dangling_attributes(self):
        self.prepare()
        (self.info/"attributes").symlink_to("missing")
        self.reject_before_git("unexpected .git/info/attributes")

    def test_prepare_attributes(self):
        (self.info/"attributes").touch()
        self.prepare(74)
        self.git.assert_not_called()
        self.assertFalse((self.out/"baseline.json").exists())

    def test_prepare_config_link(self):
        other = self.config.rename(self.info/"copy")
        self.config.symlink_to(other)
        self.prepare(74)
        self.git.assert_not_called()

    def test_missing_pin(self):
        self.prepare()
        path = self.out/"baseline.json"
        record = json.loads(path.read_bytes())
        del record["git_state"]
        path.write_bytes(dev.canonical(record) + b"\n")
        self.reject_before_git("missing git baseline")

    def test_change_between_git_calls(self):
        self.prepare()
        self.git.reset_mock()

        def change_after_status(argv, **kwargs):
            result = self.fake_git(argv, **kwargs)
            (self.info/"attributes").touch()
            return result

        self.git.side_effect = change_after_status
        self.verify("unexpected .git/info/attributes")
        self.git.assert_called_once()

    def test_bad_event_is_not_digest_error(self):
        self.data = self.data.replace(b"turn.started", b"turn.invalid")
        self.prepare()
        self.verify("model_not_evidenced")

    def test_command_scope(self):
        from test_reserve_gitonly import synthetic
        data = synthetic(command=True)
        job = dict(mode="DEV-reserve", cwd=str(self.cwd), allowed_paths=[dev.TARGET], returncode=0)
        for mode, label, target in (("qualification", "DEV-reserve", dev.TARGET),
                                    ("dev", "DEV", dev.TARGET), ("dev", "DEV-reserve", "other")):
            with self.subTest(mode=mode, label=label, target=target), self.assertRaises(dev.Blocked):
                dev.execjsonl.verify(io.BytesIO(data), dev.digest(data),
                                     dict(job, mode=label, allowed_paths=[target]), [target], mode,
                                     reserve_git_checked=True)
        with self.assertRaisesRegex(dev.Blocked, "^stdout SHA-256 mismatch$"):
            dev.execjsonl.verify(io.BytesIO(data), "0"*64, job, [dev.TARGET], "dev",
                                 reserve_git_checked=True)

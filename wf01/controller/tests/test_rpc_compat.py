"""Addressed 0.177.3 checks. No account, catalog, command, thread or turn RPC."""
import copy
import hashlib
import json
import os
import pwd
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace

from wf01 import appserver as app
from wf01.core import Blocked, canonical

PIN = {"path": "/opt/sz-wf01/bin/codex-0.177.3",
       "sha256": "09896056e5ecc23fa753f5bc300cdde6bf0226f5d09aa2fe9f3e7271bfc72d5e"}


class NativeCompatibility(unittest.TestCase):
    def setUp(self):
        self.assertNotEqual(os.geteuid(), 0)
        self.client = pwd.getpwuid(os.geteuid())
        temp = tempfile.TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.home = base / "private" / ".codex"
        self.home.mkdir(mode=0o700, parents=True)
        self.cwd = base / 'проект "WF-01"'
        self.cwd.mkdir()
        (base / "temp").mkdir()
        self.env = dict(HOME=str(self.home.parent), CODEX_HOME=str(self.home), LANG="C.UTF-8",
                        PATH="/usr/bin:/bin", TMPDIR=str(base / "temp"))

    def prepare_pin(self):
        with open(PIN["path"], "rb") as stream:
            self.assertEqual(hashlib.file_digest(stream, "sha256").hexdigest(), PIN["sha256"])
        # A real, empty Git root isolates project discovery from the enclosing checkout.
        subprocess.run(["git", "init", "-q", "--template="], cwd=self.cwd,
                       env=dict(self.env, GIT_CONFIG_NOSYSTEM="1"), check=True)
        return app.argv(PIN, str(self.cwd))

    def native_entries(self):
        names = {path.name for path in self.home.iterdir()}
        app.check_native_entries(self.home, names, self.client)
        return names

    def test_two_starts_and_config(self):
        args = self.prepare_pin()
        self.assertEqual(self.native_entries(), set())
        for _ in range(2):
            self.native_entries()
            with app.native_process(args, self.cwd, self.env, umask=0o027) as proc:
                sent, responses = [], []
                def send(obj):
                    self.assertIn(obj["method"], {"initialize", "initialized", "config/read"})
                    sent.append(obj["method"])
                    proc.stdin.write(canonical(obj) + b"\n")
                    proc.stdin.flush()

                def read():
                    row = app.parse_line(proc.stdout.readline(app.metadata.MAX_RECORD + 1))
                    if row.get("id") == 200 and "result" in row:
                        responses.append(row)
                    return row

                rpc = app.Rpc(read, send)
                app.initialize(rpc, self.home)
                app.check_effective_config(rpc, str(self.cwd))
                self.assertEqual(sent, ["initialize", "initialized", "config/read"])
                self.assertEqual(len(responses), 1)
                proc.stdin.close()
                for line in iter(lambda: proc.stdout.readline(app.metadata.MAX_RECORD + 1), b""):
                    app.quiet(app.parse_line(line))
                self.assertEqual(proc.wait(), 0)
            names = self.native_entries()
            self.assertTrue({"tmp", "skills", "installation_id", "state_5.sqlite"} <= names)
        # Tamper only after both clean starts. Never open account or rollout storage.
        bundled = self.home / "skills/.system/openai-docs/SKILL.md"
        self.assertTrue(bundled.is_file())
        bundled.write_bytes(b"modified")
        with self.assertRaisesRegex(Blocked, "unsafe client home"):
            self.native_entries()

        for method in ("account/rateLimits/updated", "remoteControl/status/changed"):
            notification = dict(method=method, emittedAtMs=1, params={"status": "disabled", "serverName": "x",
                                "installationId": "x", "environmentId": None})
            app.check_effective_config(app.Rpc(iter([notification, responses[0]]).__next__, lambda _: None),
                                       str(self.cwd))
        for field, value in [("projects", {}), ("projects", {str(self.cwd): {"trust_level": "trusted"}}),
                             ("sandbox_mode", "danger-full-access"), ("approval_policy", "on-request"),
                             ("web_search", "live"), ("mcp_servers", {"extra": {}}),
                             ("plugins", {"extra": {}}), ("hooks", {"extra": {}}),
                             ("model_providers", {"other": {}})]:
            row = copy.deepcopy(responses[0])
            row["result"]["config"][field] = value
            self.reject_config(row)
        for field, value in [("network_access", 0), ("exclude_slash_tmp", False),
                             ("exclude_tmpdir_env_var", False), ("writable_roots", ["/"])]:
            row = copy.deepcopy(responses[0])
            row["result"]["config"]["sandbox_workspace_write"][field] = value
            self.reject_config(row)
        for flag in app.DISABLED:
            row = copy.deepcopy(responses[0])
            row["result"]["config"]["features"][flag] = True
            self.reject_config(row)
        row = copy.deepcopy(responses[0])
        del row["result"]["config"]["mcp_servers"]
        self.reject_config(row)
        self.reject_config(dict(responses[0], id=201))
        self.reject_config(dict(notification, params=dict(notification["params"], status="enabled")))
        self.reject_config(dict(method="configWarning", params={}))

    def reject_config(self, row):
        with self.assertRaises(Blocked):
            app.check_effective_config(app.Rpc(iter([row]).__next__, lambda _: None), str(self.cwd))

    def test_closed_home_inventory(self):
        for name in ("extra", "auth.json.lock", ".tmp", "hooks.json", "plugins", "state_6.sqlite",
                     "state_5.sqlite-journal", "installation_id.bak"):
            path = self.home / name
            path.touch()
            with self.subTest(name=name), self.assertRaises(Blocked):
                self.native_entries()
            path.unlink()
        for name, extra in (("skills", "user-skill"), ("tmp", "extra")):
            directory = self.home / name
            directory.mkdir(mode=0o700)
            (directory / extra).mkdir()
            with self.assertRaises(Blocked):
                self.native_entries()
            (directory / extra).rmdir()
        source = self.cwd / "source"
        source.touch(mode=0o600)
        db = self.home / "state_5.sqlite"
        for make in (lambda: db.symlink_to(source), lambda: os.link(source, db),
                     lambda: os.mkfifo(db), lambda: db.touch(mode=0o600)):
            make()
            if db.is_file() and db.lstat().st_nlink == 1 and not db.is_symlink():
                db.chmod(0o660)
            with self.assertRaises(Blocked):
                self.native_entries()
            db.unlink()
        db.touch(mode=0o600)
        for uid, gid in [(self.client.pw_uid + 1, self.client.pw_gid),
                         (self.client.pw_uid, self.client.pw_gid + 1)]:
            with self.assertRaises(Blocked):
                app.check_native_entries(self.home, {db.name}, SimpleNamespace(pw_uid=uid, pw_gid=gid))
        db.unlink()
        (self.home / ".tmp").mkdir(mode=0o700)
        with self.assertRaises(Blocked):
            self.native_entries()
        (self.home / ".tmp").rmdir()
        arg0 = self.home / "tmp/arg0-linux"
        arg0.mkdir(mode=0o700)
        (arg0 / "leftover").symlink_to(source)
        with self.assertRaises(Blocked):
            self.native_entries()
        (arg0 / "leftover").unlink()
        arg0.chmod(0o770)
        with self.assertRaises(Blocked):
            self.native_entries()
        arg0.rmdir()
        (self.home / "skills/.system").symlink_to(self.cwd, target_is_directory=True)
        with self.assertRaises(Blocked):
            self.native_entries()

    def test_legacy_override_diagnostic(self):
        args = self.prepare_pin()
        override = next(i for i, value in enumerate(args) if value.startswith("projects ="))
        args[override] = "projects." + json.dumps(str(self.cwd)) + '.trust_level="untrusted"'
        with self.assertRaises(Blocked) as failure:
            with app.native_process(args, self.cwd, self.env, umask=0o027) as proc:
                line = proc.stdout.readline(app.metadata.MAX_RECORD + 1)
                self.assertEqual(proc.wait(), 1)
                app.parse_line(line)
        self.assertEqual(str(failure.exception), "private RPC EOF (child=1, stderr=unknown-config-override)")
        self.assertTrue(app.public_error(str(failure.exception)))
        self.assertFalse(app.public_error(str(failure.exception) + str(self.cwd)))

    def test_bounded_stderr_classification(self):
        marker = b"unknown configuration field private-value in -c/--config override"
        # Synthetic pipe data only. The classification never contains the value.
        from concurrent.futures import ThreadPoolExecutor
        for data, expected in [(b"", "empty"), (marker, "unknown-config-override"),
                               (b"x" * 32768 + marker, "other")]:
            read, write = os.pipe()
            stop, signal = os.pipe()
            with os.fdopen(read, "rb") as stream, os.fdopen(stop, "rb"), os.fdopen(signal, "wb"):
                with ThreadPoolExecutor(max_workers=1) as pool:
                    result = pool.submit(app._stderr_prefix, stream, stop)
                    with os.fdopen(write, "wb") as writer:
                        writer.write(data)
                    self.assertEqual(result.result(), expected)

    def test_frames_and_toml(self):
        for line, reason in [(b"", "EOF"), (b"a" * (app.metadata.MAX_RECORD + 1), "oversized frame"),
                             (b"{}", "incomplete frame")]:
            with self.assertRaisesRegex(app.RpcStreamError, reason):
                app.parse_line(line)
        self.assertEqual(app.parse_line(b"{}\n"), {})
        for cwd in [str(self.cwd), '/a."b"\\c', "/a\nб"]:
            arg = next(s for s in app.argv(PIN, cwd) if s.startswith("projects ="))
            self.assertEqual(tomllib.loads(arg), {"projects": {cwd: {"trust_level": "untrusted"}}})

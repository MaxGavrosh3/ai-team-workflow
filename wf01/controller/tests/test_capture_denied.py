"""Static qualification only. No workspace or client is created."""
import hashlib
import json
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from wf01 import appserver, execjsonl, metadata
from wf01.core import Blocked


SOURCE = metadata.SOURCE
CWD = metadata.BASE / "workspaces/task"
RID = "fixture"
OUT = SOURCE / RID
CFG = {"runs": str(metadata.BASE / "runs"), "spool": str(metadata.BASE / "spool")}


class CaptureDenied(unittest.TestCase):
    def test_spent_profile_nested_denials(self):
        data = (Path(__file__).parents[2] / "refs/named-once/spent.json").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "3616113b169e33b0fe9c034a93a1ba07e548fd113039fdf84a1f2ebf4ab5e6ba")
        spent = json.loads(data)
        overrides = [v for k, v in zip(spent, spent[1:]) if k == "-c"]
        rules = tomllib.loads("\n".join(overrides))["permissions"]["wf01"]["filesystem"]
        task, = (Path(p) for p, access in rules.items() if access == "write")
        home = Path("/home/operator")
        children = (home / ".codex", task.parent / "out")
        with patch.object(appserver, "argv", return_value=spent), \
                self.assertRaisesRegex(Blocked, "^nested deny$"):
            execjsonl.exec_argv_qualification(CFG, RID, task)
        self.assertEqual(spent, json.loads(data))

        for child in children:
            self.assertEqual(rules[str(child)], "deny")
            single = {p: mode for p, mode in rules.items() if p != str(child)}
            with self.subTest(omitted=child), patch.object(appserver, "filesystem", return_value=single), \
                    self.assertRaisesRegex(Blocked, "^nested deny$"):
                execjsonl.exec_argv_qualification(CFG, RID, task)

        outer = {p: mode for p, mode in rules.items() if Path(p) not in children}
        with patch.object(appserver, "filesystem", return_value=outer.copy()):
            argv = execjsonl.exec_argv_qualification(CFG, RID, task)
        overrides = [v for k, v in zip(argv, argv[1:]) if k == "-c"]
        fs = tomllib.loads("\n".join(overrides))["permissions"]["wf01"]["filesystem"]
        self.assertEqual(fs, outer)
        self.assertEqual(fs[str(task)], "write")
        for child in children:
            nearest = next(p for p in (child, *child.parents) if str(p) in fs)
            self.assertEqual(nearest, home)
            self.assertEqual(fs[str(nearest)], "deny")

    def test_deny_ancestry_uses_components_in_either_order(self):
        rules = {"/ab": "deny", "/a": "deny", **appserver.filesystem(CWD)}
        with patch.object(appserver, "filesystem", return_value=rules):
            execjsonl.exec_argv_qualification(CFG, RID, CWD)
        nested = {"/a/b/c": "deny", **rules}
        with patch.object(appserver, "filesystem", return_value=nested), \
                self.assertRaisesRegex(Blocked, "^nested deny$"):
            execjsonl.exec_argv_qualification(CFG, RID, CWD)

    def blocked(self, cwd=CWD, rid=RID):
        args = CFG, rid, cwd
        self.assertIs(execjsonl.capture_targets_denied(*args), False)
        with self.assertRaisesRegex(Blocked, "^capture not isolated$"):
            execjsonl.exec_argv_qualification(*args)

    def test_run_binding(self):
        self.assertEqual(execjsonl.capture_dir(RID), OUT)
        for rid in ("", ".", "..", "../escape", "/absolute", "a/b", "x"*65, None):
            with self.subTest(rid=rid):
                with self.assertRaisesRegex(Blocked, "^run ID$"):
                    execjsonl.capture_dir(rid)
                self.blocked(rid=rid)

    def test_boundaries(self):
        for cwd in (metadata.BASE, SOURCE, SOURCE / "other", OUT, OUT / "nested",
                    SOURCE / "../workspaces/task", Path("relative")):
            with self.subTest(cwd=cwd):
                self.blocked(cwd)

    def test_prefix_is_not_coverage(self):
        sibling = SOURCE.with_name("native-stream2") / RID
        with patch.object(execjsonl, "capture_dir", return_value=sibling):
            self.blocked()

    def test_deny_required(self):
        rules = appserver.filesystem(CWD)
        del rules[str(SOURCE)]
        with patch.object(appserver, "filesystem", return_value=rules):
            self.blocked()

    def test_more_specific_read(self):
        for path in (OUT, OUT / "stdout.jsonl", OUT / "stderr"):
            rules = {**appserver.filesystem(CWD), str(path): "read"}
            with self.subTest(path=path), patch.object(appserver, "filesystem", return_value=rules):
                self.blocked()

    def test_extra_output_rejected(self):
        argv = execjsonl.exec_argv_dev(no_shell=True)
        argv[1:1] = ["-o", "extra"]
        with patch.object(execjsonl, "exec_argv_dev", return_value=argv), \
                self.assertRaisesRegex(Blocked, "^capture not isolated$"):
            execjsonl.exec_argv_qualification(CFG, RID, CWD)

    def test_current_layout(self):
        args = CFG, RID, str(CWD)
        with patch.object(Path, "resolve", side_effect=AssertionError), \
                patch.object(Path, "stat", side_effect=AssertionError):
            self.assertIs(execjsonl.capture_targets_denied(*args), True)
            argv = execjsonl.exec_argv_qualification(*args)
        overrides = [argv[i+1] for i, arg in enumerate(argv) if arg == "-c"]
        profile = tomllib.loads("\n".join(overrides))
        self.assertEqual(profile["default_permissions"], "wf01")
        fs = profile["permissions"]["wf01"]["filesystem"]
        self.assertEqual(fs, appserver.filesystem(CWD))
        self.assertEqual(profile["permissions"]["wf01"]["network"], {"enabled": False})
        self.assertEqual(fs[":root"], "read")
        self.assertEqual(fs[str(CWD)], "write")
        for root in (appserver.CLIENT_PARENT, SOURCE, "/proc", "/run", "/tmp", "/var/tmp"):
            self.assertEqual(fs[str(root)], "deny")
        self.assertEqual(set(profile), {"default_permissions", "permissions",
                                        "approval_policy", "model_reasoning_effort"})
        self.assertEqual(len(overrides), 5)
        self.assertEqual(argv[:9], [execjsonl.BINARY, "-a", "never", "exec", "--disable",
                                    "shell_tool", "--ignore-user-config", "--ignore-rules",
                                    "--strict-config"])
        self.assertEqual(argv[15:], ["-c", 'approval_policy="never"', "-m", "gpt-6.3-astra",
                                     "-c", 'model_reasoning_effort="medium"', "--json", "-"])
        self.assertNotIn("-o", argv)
        self.assertNotIn("../astra-id-result.md", argv)
        self.assertNotIn("--sandbox", argv)
        self.assertNotIn("sandbox_workspace_write", " ".join(argv))
        # The pinned response includes null for the unset optional field.
        fs["glob_scan_max_depth"] = None
        self.assertTrue(appserver.effective_permissions(profile, CWD))

    def test_missing_profile(self):
        with patch.object(appserver, "argv", return_value=[]), \
                self.assertRaisesRegex(Blocked, "^capture not isolated$"):
            execjsonl.exec_argv_qualification(CFG, RID, CWD)

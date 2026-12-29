import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from permanent_fixture import Lab
from wf01 import baseline, coordinator, core


class Baseline(unittest.TestCase):
    def test_fixture_bytes_and_single_use_destination(self):
        profile = baseline.load_profile("synthetic")
        for path, entry in profile["files"].items():
            data = core.read_relative(baseline.RELEASE/"fixtures/synthetic", path)
            self.assertEqual((core.digest(data), len(data)), (entry["sha256"], entry["size"]))
        with TemporaryDirectory() as tmp, patch.object(baseline, "git") as git:
            with self.assertRaises(FileExistsError):
                baseline.build("synthetic", Path(tmp))
            git.assert_not_called()

    def test_ref_and_unreachable_object_inventory(self):
        profile = baseline.load_profile("synthetic")
        commit = profile["baseline"].encode()
        inventory = {("remote",): b"", ("rev-parse", "--is-bare-repository"): b"true\n",
                     ("for-each-ref", "--format=%(objectname) %(refname)"): commit + b" refs/heads/baseline\n",
                     ("rev-parse", "HEAD"): commit, ("rev-list", "--objects", "--no-object-names", "HEAD"): commit}
        query = ("cat-file", "--batch-all-objects", "--batch-check=%(objectname)")
        inventory[query] = commit
        with TemporaryDirectory() as tmp, patch.object(baseline, "git", lambda repo, *args: inventory[args]):
            baseline.verify_mirror(profile, Path(tmp))
            inventory[query] += b"\n" + b"d"*40
            with self.assertRaisesRegex(core.Blocked, "outside baseline"):
                baseline.verify_mirror(profile, Path(tmp))

    def test_frozen_test_dependency_swapped_after_scope_check(self):
        profile = baseline.load_profile("synthetic")
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in profile["files"]:
                target = root/path
                target.parent.mkdir(exist_ok=True)
                target.write_bytes(core.read_relative(baseline.RELEASE/"fixtures/synthetic", path))
            changed = profile["writable"]
            (root/changed[0]).write_text("edited within scope")
            baseline.verify_slice_snapshot(profile, root, profile["files"], changed)
            (root/profile["required_tests"][0]).write_text("swapped")
            with self.assertRaisesRegex(core.Blocked, "frozen dependency"):
                baseline.verify_slice_snapshot(profile, root, profile["files"], changed)

    def test_only_exact_path_dependencies_and_test_set(self):
        for route in ("synthetic", "product"):
            profile = baseline.load_profile(route)
            baseline.check_request(profile, profile["writable"], list(profile["files"]), profile["required_tests"])
            for edit, deps, tests in ((["outside.py"], [], profile["required_tests"]),
                                      (profile["required_tests"], [], profile["required_tests"]),
                                      (profile["writable"], ["other-module.py"], profile["required_tests"]),
                                      (profile["writable"], [], [])):
                with self.assertRaises(core.Blocked):
                    baseline.check_request(profile, edit, deps, tests)

    def test_unexpected_tree_mode_rejected_before_blob_read(self):
        calls = []
        def source(repo, *args, **kwargs):
            calls.append(args)
            if args[0] == "ls-tree":
                return b"120000 blob fake    10\tfrontend/nginx.conf\0"
            self.assertEqual(args[:2], ("cat-file", "-t"))
            return b"commit\n"
        with TemporaryDirectory() as tmp, patch.object(baseline, "git", source):
            dest = Path(tmp)/"new"
            with self.assertRaisesRegex(core.Blocked, "tree mismatch"):
                baseline.build("product", dest, Path(tmp))
            self.assertFalse(dest.exists())
            self.assertEqual(len(calls), 2)


class Admission(Lab):
    def test_missing_dependency_blocks_spec_before_launch(self):
        msg = self.add()
        profile = baseline.load_profile("synthetic")
        self.cfg["slice"] = profile
        self.pol["base_commit"] = profile["baseline"]
        self.cfg["profiles"]["tests"]["required_tests"] = profile["required_tests"]
        with self.store.locked() as state:
            request = state["tasks"][msg["task_id"]]["versions"][-1]["request"]
            request.update(allowed_paths=profile["writable"], dependencies=["other.py"])
        with self.assertRaisesRegex(core.Blocked, "outside pinned slice"):
            coordinator.prepare_spec_run(self.store, msg["task_id"], "R", self.pol, self.cfg)
        self.assertIsNone(self.state()["active"])
        self.assertFalse((self.root/"spool/claude/R").exists())

"""Derived per-task slice: tree filter, mirror, overlay checks and the pinned test runner, with real local Git."""
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from wf01 import adapters, baseline, policy, taskprofile
from wf01.core import Blocked, StateStore, digest

CONTRACT = """import re
from pathlib import Path


def test_nginx_has_the_directive():
    assert 'proxy_intercept_errors on;' in Path('frontend/nginx.conf').read_text()


def test_second():
    assert True
"""
IMAGES = json.loads((Path(__file__).resolve().parents[1] / "config/profiles.json").read_text())["test_images"]


def run(*args, cwd, env=None):
    return subprocess.run(args, cwd=cwd, check=True, capture_output=True, text=True,
                          env=dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", **(env or {}))).stdout


class Upstream(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        work = cls.root / "work"
        files = {"frontend/nginx.conf": "server {\n  proxy_intercept_errors on;\n}\n",
                 "backend/app/a.py": "x = 1\n",
                 "backend/tests/test_a_contract.py": CONTRACT,
                 "backend/tests/test_other_unit.py": "def test_x():\n    pass\n",
                 ".env.example": "KEY=\n", "backend/app/services/tokens.py": "pass\n",
                 "scripts/run.sh": "#!/bin/sh\n"}
        for name, text in files.items():
            path = work / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        (work / "scripts/run.sh").chmod(0o755)
        (work / "big.txt").write_bytes(b"x" * 1_000_001)
        run("git", "init", "-q", "-b", "main", cwd=work)
        run("git", "add", "-A", cwd=work)
        run("git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "one", cwd=work)
        cls.commit = run("git", "rev-parse", "HEAD", cwd=work).strip()
        cls.upstream = cls.root / "upstream.git"
        run("git", "clone", "-q", "--bare", str(work), str(cls.upstream), cwd=cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def inputs(self, **change):
        base = {"base_commit": self.commit, "allowed_paths": ["frontend/nginx.conf"],
                "dependencies": ["backend/tests/test_a_contract.py", "frontend/nginx.conf"]}
        return dict(base, **change)


class Derive(Upstream):
    def test_tree_filter_and_requested_files(self):
        files, tests = taskprofile.derive(self.upstream, self.inputs(), IMAGES)
        self.assertEqual(sorted(files), ["backend/app/a.py", "backend/tests/test_a_contract.py",
                                         "backend/tests/test_other_unit.py", "frontend/nginx.conf"])
        # sensitive names, the executable file and the oversized file stay out of the slice
        self.assertEqual(tests["required_tests"], ["backend/tests/test_a_contract.py"])
        self.assertEqual(tests["command"][:4], ["python", "-I", "-B", "-c"])

    def test_requests_that_cannot_be_served(self):
        for change, text in ((dict(allowed_paths=["backend/app/services/tokens.py"]), "excluded"),
                             (dict(allowed_paths=["missing.py"]), "absent"),
                             (dict(dependencies=["frontend/nginx.conf"]), "no test file"),
                             (dict(dependencies=["backend/tests/test_other_unit.py"]), "no pinned test image"),
                             (dict(base_commit="1" * 40), "base commit")):
            with self.subTest(change=change), self.assertRaisesRegex(Blocked, text):
                taskprofile.derive(self.upstream, self.inputs(**change), IMAGES)

    def test_mirror_has_only_the_derived_tree_and_a_new_commit(self):
        mirror = self.root / "mirror-1"
        profile, tests = taskprofile.build(self.upstream, self.inputs(), IMAGES, mirror)
        self.assertEqual(profile["upstream"], self.commit)
        self.assertNotEqual(profile["baseline"], self.commit)
        self.assertEqual(profile["writable"], ["frontend/nginx.conf"])
        baseline.verify_mirror(profile, mirror)
        listing = run("git", "--git-dir", str(mirror), "ls-tree", "-r", "--name-only", "baseline", cwd=self.root).split()
        self.assertEqual(sorted(listing), sorted(profile["files"]))
        self.assertEqual(run("git", "--git-dir", str(mirror), "log", "--format=%P", "baseline", cwd=self.root).strip(), "")
        self.assertTrue(baseline.base_ok(self.commit, profile))
        self.assertFalse(baseline.base_ok(profile["baseline"], profile))

    def test_pinned_runner_produces_the_summary_the_broker_accepts(self):
        mirror = self.root / "mirror-2"
        profile, tests = taskprofile.build(self.upstream, self.inputs(), IMAGES, mirror)
        tree = self.root / "tree-2"
        tree.mkdir()
        archive = self.root / "tree-2.tar"
        run("git", "--git-dir", str(mirror), "archive", "-o", str(archive), "baseline", cwd=self.root)
        with tarfile.open(archive) as tar:
            tar.extractall(tree, filter="data")
        done = subprocess.run([sys.executable, *tests["command"][1:]], cwd=tree, capture_output=True, text=True,
                              env={"PYTHONPATH": str(tree), "PATH": "/usr/bin:/bin"})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(adapters.runner_summary(done.stdout + "\n" + done.stderr, done.returncode, profile),
                         ("PASS", "Ran 2 tests"))
        (tree / "frontend/nginx.conf").write_text("server {}\n")
        failed = subprocess.run([sys.executable, *tests["command"][1:]], cwd=tree, capture_output=True, text=True,
                                env={"PYTHONPATH": str(tree), "PATH": "/usr/bin:/bin"})
        self.assertEqual(adapters.runner_summary(failed.stdout + "\n" + failed.stderr, failed.returncode, profile)[0], "FAIL")


class Overlay(Upstream):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(dir=self.root))
        for name in ("profiles", "mirrors", "requests"):
            (self.base / name).mkdir()
        self.cfg = {"task_profiles": str(self.base / "profiles"), "task_mirrors": str(self.base / "mirrors"),
                    "task_requests": str(self.base / "requests"), "upstream_git": str(self.upstream),
                    "mirror": "/var/lib/sz-wf01/mirror",
                    "slice": {"baseline": "a" * 40, "upstream": "b" * 40}, "profiles": {"tests": {"x": 1}, "test_images": IMAGES}}

    def build(self, task="t_dyn", **change):
        (self.base / "requests" / (task + ".json")).write_bytes(json.dumps(self.inputs(**change)).encode())
        taskprofile.run_builder(self.cfg, task)

    def test_builder_output_becomes_the_task_cfg(self):
        self.build()
        cfg = taskprofile.for_task(self.cfg, "t_dyn")
        self.assertEqual(cfg["mirror"], str(self.base / "mirrors/t_dyn"))
        self.assertEqual(cfg["slice"]["upstream"], self.commit)
        self.assertEqual(cfg["profiles"]["tests"]["required_tests"], ["backend/tests/test_a_contract.py"])
        self.assertEqual(cfg["slice"]["command"], cfg["profiles"]["tests"]["command"])
        self.assertIs(taskprofile.for_task(self.cfg, "t_none"), self.cfg)             # no profile: the release slice
        plain = {"mirror": "x"}
        self.assertIs(taskprofile.for_task(plain, "t_dyn"), plain)                    # feature not installed
        with self.assertRaisesRegex(Blocked, "already built"):
            taskprofile.run_builder(self.cfg, "t_dyn")

    def test_a_changed_file_is_refused_by_the_reader(self):
        self.build()
        path = self.base / "profiles/t_dyn.json"
        doc = json.loads(path.read_text())
        for edit, text in ((lambda d: d["tests"].update(command=["sh", "-c", "id"]), "inconsistent"),
                           (lambda d: d["slice"].update(command=["sh"]), "inconsistent"),
                           (lambda d: d["slice"]["files"].update({".env": dict(doc["slice"]["files"]["backend/app/a.py"])}), "member"),
                           (lambda d: d.update(extra=1), "schema"),
                           (lambda d: d["slice"].update(writable=["nowhere.py"]), "inconsistent")):
            changed = json.loads(json.dumps(doc))
            edit(changed)
            path.write_text(json.dumps(changed))
            with self.subTest(text=text), self.assertRaisesRegex(Blocked, text):
                taskprofile.load(self.cfg, "t_dyn")
        path.write_text(json.dumps(doc))
        path.chmod(0o664)
        with self.assertRaisesRegex(Blocked, "unsafe task profile file"):
            taskprofile.load(self.cfg, "t_dyn")

    def test_ensure_builds_once_records_the_digest_and_rejects_a_swapped_file(self):
        store = StateStore(self.base / "state")
        with store.locked() as state:
            state["tasks"] = {"t_dyn": {"versions": [{"request": {"allowed_paths": ["frontend/nginx.conf"],
                                                                     "dependencies": ["backend/tests/test_a_contract.py"]}}]}}
        pol = {"base_commit": self.commit}
        calls = []

        def unit(action, name):
            calls.append((action, name))
            taskprofile.run_builder(self.cfg, name.split("@")[1].split(".")[0])

        cfg = taskprofile.ensure(store, self.cfg, "t_dyn", pol, unit)
        self.assertEqual(calls, [("start", "sz-wf01-mirror@t_dyn.service")])
        again = taskprofile.ensure(store, self.cfg, "t_dyn", pol, unit)
        self.assertEqual(calls, [("start", "sz-wf01-mirror@t_dyn.service")])          # built once
        self.assertEqual(cfg["slice"], again["slice"])
        with store.locked() as state:
            task = state["tasks"]["t_dyn"]
            self.assertEqual(task["overlay"]["upstream"], self.commit)
            self.assertEqual(policy._bases(task, pol), {self.commit, cfg["slice"]["baseline"]})
            task["overlay"]["sha256"] = "0" * 64
            with self.assertRaisesRegex(Blocked, "differs from the recorded"):
                taskprofile.for_task(self.cfg, "t_dyn", task)

    def test_build_that_never_appears_stops_the_task(self):
        store = StateStore(self.base / "state2")
        with store.locked() as state:
            state["tasks"] = {"t_x": {"versions": [{"request": {"allowed_paths": ["frontend/nginx.conf"],
                                                                  "dependencies": ["backend/tests/test_a_contract.py"]}}]}}
        clock = iter(range(0, 10_000, 100))
        with self.assertRaisesRegex(Blocked, "timed out"):
            taskprofile.ensure(store, self.cfg, "t_x", {"base_commit": self.commit}, lambda *a: None,
                               clock=lambda: next(clock), sleep=lambda s: None, wait=240)

    def test_inputs_need_a_test_and_a_scope(self):
        pol = {"base_commit": self.commit}
        for task in ({"versions": [{"request": {"allowed_paths": [], "dependencies": ["backend/tests/test_a_contract.py"]}}]},
                     {"versions": [{"request": {"allowed_paths": ["a.py"], "dependencies": ["a.py"]}}]}):
            with self.assertRaisesRegex(Blocked, "incomplete"):
                taskprofile.inputs_for(task, pol)
        with self.assertRaisesRegex(Blocked, "incomplete"):
            taskprofile.inputs_for({"versions": [{"request": {}}]}, None)


if __name__ == "__main__":
    unittest.main()

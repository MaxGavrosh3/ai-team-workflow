"""The route of a task with its own derived profile: no step may fall back to the pilot release mirror or slice.
Real Git, the real mirror builder; nothing here starts a model."""
import json
import os
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

import test_taskprofile as tp
from permanent_fixture import Lab
from wf01 import adapters, coordinator, core, taskprofile, worker
from wf01.core import Blocked, digest

run = tp.run
FOREIGN = {"GIT_TEST_ASSUME_DIFFERENT_OWNER": "1"}      # Git treats every repository as owned by someone else


class Route(tp.Upstream):
    build = tp.Overlay.build

    def setUp(self):
        tp.Overlay.setUp(self)
        self.build()
        self.doc = taskprofile.load(self.cfg, "t_dyn")
        self.sha = digest(self.doc)
        self.job = {"task_id": "t_dyn", "overlay_sha256": self.sha}
        self.mirror = str(self.base / "mirrors/t_dyn")

    # ---- the task profile reaches every step, bound by digest
    def test_job_without_a_digest_keeps_the_release_cfg(self):
        self.assertIs(taskprofile.for_job(self.cfg, {"task_id": "t_dyn"}), self.cfg)

    def test_job_with_the_digest_runs_on_the_task_mirror_and_slice(self):
        cfg = taskprofile.for_job(self.cfg, self.job)
        self.assertEqual(cfg["mirror"], self.mirror)
        self.assertEqual(cfg["slice"], self.doc["slice"])
        self.assertEqual(cfg["profiles"]["tests"], self.doc["tests"])
        self.assertNotEqual(cfg["slice"]["baseline"], self.cfg["slice"]["baseline"])

    def test_job_fails_closed_instead_of_falling_back(self):
        for name, job, text in (("wrong digest", dict(self.job, overlay_sha256="0" * 64), "differs from the job"),
                                ("no profile", {"task_id": "t_none", "overlay_sha256": self.sha}, "differs from the job"),
                                ("bad id", {"task_id": "../t", "overlay_sha256": self.sha}, "unavailable"),
                                ("no id", {"overlay_sha256": self.sha}, "unavailable")):
            with self.subTest(name), self.assertRaisesRegex(Blocked, text):
                taskprofile.for_job(self.cfg, job)
        with self.subTest("feature not installed"), self.assertRaisesRegex(Blocked, "unavailable"):
            taskprofile.for_job({"mirror": "x"}, self.job)

    def test_a_swapped_profile_file_is_refused_for_the_job(self):
        path = self.base / "profiles/t_dyn.json"
        changed = json.loads(path.read_text())
        changed["slice"]["writable"] = []
        path.write_text(json.dumps(changed))
        with self.assertRaises(Blocked):
            taskprofile.for_job(self.cfg, self.job)

    def test_recorded_overlay_without_the_file_is_not_the_release_slice(self):
        task = {"overlay": {"sha256": self.sha}}
        (self.base / "profiles/t_dyn.json").unlink()
        with self.assertRaisesRegex(Blocked, "missing"):
            taskprofile.for_task(self.cfg, "t_dyn", task)
        self.assertIs(taskprofile.for_task(self.cfg, "t_dyn", {}), self.cfg)         # a task that never had one

    # ---- workspace_prepare against a mirror that another user owns
    def clone(self, argv, tag):
        repo = self.base / ("ws-" + tag)
        argv = [a.replace("REPO", str(repo)) for a in argv]
        env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", **FOREIGN)
        return subprocess.run(argv, cwd=self.base, env=env, capture_output=True, text=True), repo

    def test_old_clone_form_fails_on_a_foreign_owned_mirror_and_the_new_one_works(self):
        old = ["git", "-c", "safe.directory=" + self.mirror, "clone", "--template=", "--no-local", "--bare", self.mirror, "REPO"]
        done, _ = self.clone(old, "old")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("dubious ownership", done.stderr)
        new = worker.clone_argv(self.mirror, "REPO")
        done, repo = self.clone(new, "new")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue((repo / "HEAD").is_file())

    def test_clone_refuses_a_mirror_path_that_could_carry_options(self):
        for bad in ("relative/mirror", "/a b/mirror", "/a/../mirror", "/a;id", "/a'b"):
            with self.subTest(bad), self.assertRaisesRegex(Blocked, "unsafe"):
                worker.clone_argv(bad, "/r")

    # ---- the later steps read the task's own mirror
    def workspace(self, raw=False, tag="ws", task="t_dyn", doc=None):
        mirror = str(self.base / "mirrors" / task)
        doc = doc or self.doc
        done, repo = self.clone(worker.clone_argv(mirror, "REPO"), tag)
        self.assertEqual(done.returncode, 0, done.stderr)
        if raw:
            worker.raw_checkout(repo)
        # the real worker names the repository .git-<task> beside the worktree
        final = self.base / (".git-" + task)
        repo.rename(final)
        cwd = self.base / task
        baseline = doc["slice"]["baseline"]
        run("git", "-c", "core.hooksPath=/dev/null", "-C", str(final), "worktree", "add", "-b", "wf01/x", str(cwd), baseline, cwd=self.base)
        reg = {"dev_root": str(cwd), "input_version": baseline, "allowed_paths": ["frontend/nginx.conf"],
               "task_id": task, "branch": "wf01/x"}
        return cwd, reg

    def test_scope_is_measured_against_the_task_mirror(self):
        cwd, reg = self.workspace()
        (cwd / "frontend/nginx.conf").write_text("server {\n  proxy_intercept_errors on;\n  # edit\n}\n")
        cfg = taskprofile.for_job(self.cfg, self.job)
        sha, files = adapters.installed_scope(reg, cfg["mirror"])
        self.assertEqual(files, ["frontend/nginx.conf"])
        self.assertEqual(len(sha), 64)
        with self.assertRaisesRegex(Blocked, "pinned mirror tree unavailable"):         # what the release mirror did
            adapters.installed_scope(reg, self.cfg["mirror"])

    def test_checkout_attributes_do_not_look_like_an_edit(self):
        """The real repository has .gitattributes with eol=crlf for *.ps1: its checkout differs from the stored blob."""
        work = self.root / "work"
        (work / ".gitattributes").write_text("* text=auto\n*.ps1 text eol=crlf\n")
        (work / "scripts/run.ps1").write_text("a\nb\n")
        run("git", "add", "-A", cwd=work)
        run("git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "attributes", cwd=work)
        commit = run("git", "rev-parse", "HEAD", cwd=work).strip()
        upstream = self.root / "upstream-attr.git"
        run("git", "clone", "-q", "--bare", str(work), str(upstream), cwd=self.root)
        cfg = dict(self.cfg, upstream_git=str(upstream))
        docs = {}
        for task in ("t_plain", "t_raw"):
            (self.base / "requests" / (task + ".json")).write_bytes(json.dumps(self.inputs(base_commit=commit)).encode())
            taskprofile.run_builder(cfg, task)
            docs[task] = taskprofile.load(cfg, task)
        edit = "server {\n  proxy_intercept_errors on;\n  # e\n}\n"
        for task, raw in (("t_plain", False), ("t_raw", True)):
            cwd, reg = self.workspace(raw=raw, tag=task, task=task, doc=docs[task])
            (cwd / "frontend/nginx.conf").write_text(edit)
            mirror = str(self.base / "mirrors" / task)
            with self.subTest(raw=raw):
                if raw:
                    self.assertEqual((cwd / "scripts/run.ps1").read_bytes(), b"a\nb\n")
                    self.assertEqual(adapters.installed_scope(reg, mirror)[1], ["frontend/nginx.conf"])
                else:                                                          # what the first real run hit
                    self.assertEqual((cwd / "scripts/run.ps1").read_bytes(), b"a\r\nb\r\n")
                    with self.assertRaises(adapters.OutsideScope):
                        adapters.installed_scope(reg, mirror)

    def test_an_edit_outside_the_allowed_files_is_still_caught(self):
        cwd, reg = self.workspace()
        (cwd / "backend/app/a.py").write_text("x = 2\n")
        with self.assertRaises(adapters.OutsideScope):
            adapters.installed_scope(reg, self.mirror)


class JobBinding(Lab):
    """The controller puts the task profile digest into the jobs that touch the workspace."""

    def prepared(self, role):
        self.add()
        with self.store.locked() as state:
            state["tasks"]["t_one"]["registration"] = self.registration()
            state["tasks"]["t_one"]["overlay"] = {"sha256": "c" * 64, "upstream": "b" * 40, "baseline": "d" * 40}
        cfg = dict(self.cfg, task_profiles=str(self.root / "profiles"))
        seen = {}

        def ensure(store, c, task_id, policy, unit):
            seen["ensure"] = task_id
            return self.cfg

        with (patch.object(taskprofile, "ensure", ensure), patch("wf01.policy.check_scope"),
              patch.object(coordinator, "check_task"), patch.object(adapters, "trusted_tree", return_value={}),
              patch.object(core, "admit", return_value={"admission_nonce": "n" * 16}), patch.object(core, "begin_auxiliary")):
            return coordinator.prepare_run(self.store, "t_one", "R-bind", self.pol, cfg, role, unit=lambda *a: None)

    def job(self):
        return json.loads((Path(self.cfg["spool"]) / "prepare" / "R-bind" / "job.json").read_bytes())

    def test_prepare_job_carries_the_digest(self):
        marker = self.prepared("workspace_prepare")
        self.assertEqual(marker["overlay_sha256"], "c" * 64)
        self.assertEqual(self.job()["overlay_sha256"], "c" * 64)


if __name__ == "__main__":
    unittest.main()

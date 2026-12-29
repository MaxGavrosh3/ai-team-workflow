"""Offline role boundary and accepted-stop regressions."""
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from permanent_fixture import Lab, ROOT
from wf01 import appserver, coordinator, core, worker
from wf01.controller import Controller, STOP_CONFIRM_SECONDS


class Boundaries(Lab):
    def test_wrong_unit_rejects_immutable_role_before_start(self):
        for role, wrong, kind in (("workspace_prepare", "codex", "workspace_prepare"),
                                  ("codex_dev", "prepare", "codex_exec")):
            spool, out = worker.run_paths(self.cfg, wrong, "R")
            spool.mkdir()
            job = dict(run_id="R", role=role, kind=kind, prompt_sha256=core.digest(b""))
            job["job_sha256"] = core.digest(job)
            (spool / "job.json").write_bytes(core.canonical(job))
            (spool / "prompt.txt").write_bytes(b"")
            self.assertNotEqual(worker.run_paths(self.cfg, role, "R")[0], spool)
            with self.assertRaisesRegex(core.Blocked, "job binding"):
                worker.execute(self.cfg, wrong, "R")
            self.assertFalse(out.exists())

    def test_prepare_job_grants_only_admitted_file(self):
        self.add()
        reg = self.registration()
        reg["allowed_paths"] = ["docs/example.md"]
        with self.store.locked() as state:
            state["tasks"]["t_one"].update(stage="spec_frozen", registration=reg, registration_sha=core.digest(reg))
        with patch("wf01.adapters.trusted_tree", return_value={}):
            marker = coordinator.prepare_run(self.store, "t_one", "R", self.pol, self.cfg, "workspace_prepare")
        self.assertEqual(marker["unit"], "sz-wf01-prepare@R.service")
        source = Path(reg["dev_root"]) / "docs/example.md"
        calls = []
        def command(argv, **kwargs):
            calls.append(argv)
            if "clone" in argv:
                Path(argv[-1]).mkdir()                         # the cloned repository; the worker adds info/attributes
            if "worktree" in argv:
                source.parent.mkdir(parents=True)
                source.touch()
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch("wf01.adapters.command", side_effect=command):
            rc = worker.execute(self.cfg, "prepare", "R", invocation="a" * 32)
        self.assertEqual(rc, 0)
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[-1], ["/usr/bin/setfacl", "-m", "u:sz-wf01-client:rw-", "--", str(source)])
        self.assertEqual((Path(self.cfg["workspaces"]) / ".git-t_one/info/attributes").read_bytes(), worker.RAW_ATTRIBUTES)
        _, out = worker.run_paths(self.cfg, "prepare", "R")
        self.assertEqual(json.loads((out / "started").read_bytes())["unit"], marker["unit"])

    def test_unit_files_and_workspace_grants(self):
        prep = (ROOT / "systemd/sz-wf01-prepare@.service").read_text()
        client = (ROOT / "systemd/sz-wf01-codex@.service").read_text()
        files = (ROOT / "deploy/tmpfiles.d/sz-wf01.conf").read_text()
        rule = (ROOT / "deploy/polkit/50-sz-wf01.rules").read_text()
        self.assertIn('action.lookup("verb") === "start"', rule)
        self.assertIn("(prepare|codex|claude|mirror|publish)@", rule)
        self.assertIn("User=sz-wf01-codex\n", prep)
        self.assertIn("wf01.worker prepare %i", prep)
        self.assertNotIn("OnSuccess=", prep)
        self.assertIn("PrivateNetwork=yes", prep)
        hidden = prep.split("InaccessiblePaths=")[1].splitlines()[0].split()
        for name in ("home-client", "native-stream", "attestations", "transport-home", "state",
                     "snapshots", "broker", "spool/codex", "runs/codex"):
            self.assertIn("/var/lib/sz-wf01/" + name, hidden)
        self.assertIn("User=sz-wf01-client\n", client)
        self.assertNotIn("SupplementaryGroups=sz-wf01-codex", client)
        for family, uid in (("prepare", "codex"), ("codex", "client")):
            self.assertIn(f"spool/{family} 2750 sz-wf01-ctl sz-wf01-{uid}", files)
            self.assertIn(f"runs/{family} 2750 sz-wf01-{uid} sz-wf01-ctl", files)
        self.assertIn("workspaces 2750 sz-wf01-codex sz-wf01-ctl", files)
        self.assertIn("d:u:sz-wf01-client:r-x", files)

    def test_handoff_requires_writable_source_and_read_only_git(self):
        work = Path(self.cfg["workspaces"])
        cwd = work / "T"
        cwd.mkdir()
        (work / ".git-T").mkdir()
        for name in (".git", "source", "test"):
            (cwd / name).touch()
        (cwd / ".git").write_text(f"gitdir: {work}/.git-T/worktrees/T\n")
        (work / ".git-T" / "HEAD").touch()
        job = dict(task_id="T", allowed_paths=["source"])
        profile = dict(writable=["source"], files=["source", "test"])
        writable = {cwd / "source"}
        with patch.object(os, "access", side_effect=lambda p, mode: mode == os.R_OK or p in writable):
            appserver.check_handoff(cwd, job, profile, os.getuid())
            for path in (cwd, cwd / ".git", work, work / ".git-T", work / ".git-T/HEAD", cwd / "test"):
                writable.add(path)
                with self.assertRaises(core.Blocked):
                    appserver.check_handoff(cwd, job, profile, os.getuid())
                writable.remove(path)
            writable.clear()
            with self.assertRaises(core.Blocked):
                appserver.check_handoff(cwd, job, profile, os.getuid())

    def test_client_home_allowlist_and_mounts(self):
        home = self.root / "private" / ".codex"
        home.mkdir(mode=0o700, parents=True)
        auth, sessions, config = (home / n for n in ("auth.json", "sessions", "config.toml"))
        auth.touch(mode=0o600)
        sessions.mkdir(mode=0o700)
        config.touch()
        client = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
        original = Path.lstat
        def lstat(path):
            if path == config and not stat.S_ISLNK(original(path).st_mode):
                st = original(path)
                return os.stat_result((stat.S_IFREG | 0o444, st.st_ino, st.st_dev, st.st_nlink, 0, 0,
                                       st.st_size, 0, 0, 0))
            return original(path)
        mounts = f"1 0 0:1 / {sessions} rw - tmpfs tmpfs rw\n2 0 0:2 /empty {config} ro,nodev - tmpfs tmpfs ro"
        # Stat only. The fixture never opens account storage.
        with (patch.object(Path, "lstat", lstat), patch.object(appserver, "trusted_file", return_value=config),
              patch.object(Path, "read_text", return_value=mounts) as info):
            appserver.check_client_home(home, sessions, client)
            with self.assertRaises(core.Blocked):
                appserver.check_client_home(home, sessions, SimpleNamespace(pw_uid=os.getuid()+1, pw_gid=os.getgid()))
            config.unlink()
            config.symlink_to(auth)
            with self.assertRaises(core.Blocked):
                appserver.check_client_home(home, sessions, client)
            config.unlink()
            config.touch()
            for name in ("rules", "skills", "plugins", "prompts", "AGENTS.md", "hooks.json", "extra"):
                extra = home / name
                extra.touch()
                with self.assertRaises(core.Blocked):
                    appserver.check_client_home(home, sessions, client)
                extra.unlink()
            for invalid in ("", mounts.replace("ro,nodev", "rw,nodev"), mounts.replace("ro,nodev", "ro"), mounts.replace(str(sessions), "/elsewhere")):
                info.return_value = invalid
                with self.assertRaises(core.Blocked):
                    appserver.check_client_home(home, sessions, client)
            info.return_value = mounts
            with patch.object(appserver, "trusted_file", return_value=auth), self.assertRaises(core.Blocked):
                appserver.check_client_home(home, sessions, client)
            db = home / "state_5.sqlite"
            db.touch(mode=0o600)
            appserver.check_client_home(home, sessions, client)
            for path in (db, home):
                before = stat.S_IMODE(path.stat().st_mode)
                path.chmod(0o750)
                with self.assertRaises(core.Blocked):
                    appserver.check_client_home(home, sessions, client)
                path.chmod(before)
            for path in (sessions / "previous", config):
                path.write_bytes(b"x")
                with self.assertRaises(core.Blocked):
                    appserver.check_client_home(home, sessions, client)
                path.unlink()
            config.touch()
            link = self.root / "linked"
            os.link(auth, link)
            with self.assertRaises(core.Blocked):
                appserver.check_client_home(home, sessions, client)
            link.unlink()
            auth.chmod(0o644)
            with self.assertRaises(core.Blocked):
                appserver.check_client_home(home, sessions, client)
            auth.unlink()
            auth.symlink_to(config)
            with self.assertRaises(core.Blocked):
                appserver.check_client_home(home, sessions, client)

    def test_stop_publication_crash_and_unavailable_manager(self):
        self.add()
        m = coordinator.prepare_spec_run(self.store, "t_one", "R", self.pol, self.cfg)
        self.bind_manager(m)
        spool, _ = worker.run_paths(self.cfg, m["role"], "R")
        core.atomic_file(spool / "stop.json", core.canonical(dict(invocation_id="a" * 32, job_sha256=m["job_sha256"])))
        with self.store.locked() as state:
            state["runs"]["R"].update(status="stopping", stop_reason="owner", stop_requested=True, stop_requested_at=10)
        def unavailable(*args):
            raise OSError("manager unavailable")
        ctl = Controller(self.cfg, clock=lambda: 10 + STOP_CONFIRM_SECONDS, unit=unavailable)
        ctl.startup()
        ctl.tick()
        self.assertEqual(self.state()["runs"]["R"]["stop_accepted_at"], 10)
        self.assertEqual(self.state()["runs"]["R"]["status"], "uncertain")
        self.assertEqual(self.state()["active"], ["t_one", "R"])

    def test_stop_deadline_restart_one_notice_and_late_exit(self):
        self.add()
        marker = coordinator.prepare_spec_run(self.store, "t_one", "R", self.pol, self.cfg)
        self.bind_manager(marker)
        out = self.streams(marker, [])
        exit_path = out / "exit.json"
        record = json.loads(exit_path.read_bytes())
        exit_path.unlink()
        with self.store.locked() as state:
            state["runs"]["R"].update(status="stopping", stop_reason="owner")
        now, starts = [1000], []
        info = self.manager_info(marker["unit"], "active")
        events = self.root / "cgroup" / marker["unit"] / "cgroup.events"
        def manager(action, unit):
            if action != "show":
                starts.append(unit)
            return info
        def controller():
            ctl = Controller(self.cfg, unit=manager, clock=lambda: now[0])
            ctl.startup()
            return ctl
        ctl = controller()
        ctl.tick()
        self.assertTrue(self.stop_received(marker))
        self.assertEqual(self.state()["runs"]["R"]["stop_accepted_at"], now[0])
        self.add("t_queued")
        ctl = controller()
        now[0] += STOP_CONFIRM_SECONDS - 1
        ctl.tick()
        self.assertEqual(self.state()["runs"]["R"]["status"], "stopping")
        info["ActiveState"] = "deactivating"
        now[0] += 1
        ctl.tick()
        ctl = controller()
        ctl.tick()
        def notices():
            return [x for x in self.state()["outbox"].values() if x["kind"] == "blocked"
                    and x["detail"] == "accepted stop unconfirmed"]
        self.assertEqual(len(notices()), 1)
        self.assertEqual(self.state()["runs"]["R"]["status"], "uncertain")
        self.assertEqual(self.state()["active"], ["t_one", "R"])
        with self.store.locked() as state, self.assertRaises(core.Blocked):
            core.record_owner_command(state, dict(task_id="t_one", run_id="R", nonce="N",
                                                  command="relaunch", args={}))
        info.update(ActiveState="failed", InvocationID="", ControlGroup="")
        events.write_text("populated 1\n")
        exit_path.write_bytes(core.canonical(record))
        ctl.tick()
        events.write_text("populated 0\n")
        exit_path.write_bytes(core.canonical(dict(record, invocation_id="b" * 32)))
        ctl.tick()
        self.assertEqual(self.state()["active"], ["t_one", "R"])
        self.assertEqual(starts, [])
        exit_path.write_bytes(core.canonical(record))
        with patch.object(ctl, "dispatch"):
            ctl.tick()
            ctl.tick()
        state = self.state()
        self.assertIsNone(state["active"])
        self.assertEqual(state["runs"]["R"]["status"], "stopped_by_owner")
        self.assertEqual(state["runs"]["R"]["stop_exit_returncode"], 0)
        self.assertEqual(state["tasks"]["t_one"]["stage"], "owner_decision")
        self.assertEqual(len(notices()), 1)


class ExitRelease(Lab):
    def setUp(self):
        super().setUp()
        self.add(kind="review")
        self.marker = coordinator.prepare_review_run(self.store, "t_one", "R", self.pol, self.cfg)
        self.bind_manager(self.marker)
        self.out = self.claude(self.marker, dict(verdict="PASS", reason="ok", confirmed_defects=[]))
        self.info = self.manager_info(self.marker["unit"])
        self.events = self.root / "cgroup" / self.marker["unit"] / "cgroup.events"

    def manager(self, action, unit):
        self.assertEqual((action, unit), ("show", self.marker["unit"]))
        return self.info

    def assert_held(self):
        state = self.state()
        self.assertEqual(state["active"], ["t_one", "R"])
        self.assertEqual(state["runs"]["R"]["status"], "uncertain")
        self.assertEqual(state["tasks"]["t_one"]["stage"], "owner_decision")
        self.assertEqual(list(state["runs"]), ["R"])
        self.assertEqual(sum(event["kind"] == "blocked" for event in state["outbox"].values()), 1)
        self.assertFalse(self.stop_received(self.marker))

    def populated_exit(self):
        self.add("t_queued")
        self.events.write_text("populated 1\n")
        for _ in range(2):
            ctl = Controller(self.cfg, unit=self.manager)
            ctl.startup()
            ctl.tick()
            self.assert_held()

    def test_monitor_populated_exit_holds_slot(self):
        self.populated_exit()

    def test_stop_completion_race_populated_exit_holds_slot(self):
        with self.store.locked() as state:
            state["runs"]["R"].update(status="stopping", stop_reason="critical", completion_race=True)
        self.populated_exit()

    def test_manager_and_cgroup_uncertainty_then_verified_removal(self):
        ctl = Controller(self.cfg, unit=self.manager)
        # Bind the original group to this invocation before the manager clears it.
        with self.store.locked() as state:
            state["runs"]["R"]["control_group"] = self.info["ControlGroup"]
        with patch.object(ctl, "unit", side_effect=OSError("manager unavailable")):
            ctl.tick()
        self.assert_held()
        for key, wrong in (("Id", "other.service"), ("InvocationID", "b" * 32),
                           ("LoadState", "not-found"), ("ActiveState", "active"),
                           ("ControlGroup", "/different/" + self.marker["unit"])):
            for reply in ({key: wrong}, {}):
                with self.subTest(key=key, reply=reply), patch.dict(self.info, reply):
                    if not reply:
                        del self.info[key]
                    ctl.tick()
                    self.assert_held()
        self.info.update(ControlGroup="", InvocationID="")
        for value in ("", "frozen 0\n", "populated unknown\n", "populated 0\npopulated 1\n"):
            self.events.write_text(value)
            ctl.tick()
            self.assert_held()
        self.events.unlink()
        ctl.tick()
        self.assert_held()
        self.events.parent.rmdir()
        root_marker = self.root / "cgroup/cgroup.controllers"
        root_marker.unlink()
        ctl.tick()
        self.assert_held()
        root_marker.touch()
        ctl.tick()
        state = self.state()
        self.assertIsNone(state["active"])
        self.assertEqual(state["tasks"]["t_one"]["stage"], "owner_decision")
        self.assertEqual(state["runs"]["R"]["status"], "uncertain")
        self.assertEqual(list(state["runs"]), ["R"])

    def test_cleared_group_without_bound_path_holds_slot(self):
        self.add("t_queued")
        self.info["ControlGroup"] = ""
        Controller(self.cfg, unit=self.manager).tick()
        self.assert_held()

    def test_direct_owner_stop_with_populated_group_holds_slot(self):
        with self.store.locked() as state:
            state["runs"]["R"].update(status="stopping", stop_reason="owner", completion_race=False)
        self.populated_exit()

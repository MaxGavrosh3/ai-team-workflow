"""Synthetic regressions for both independent reviews."""
import hashlib
import py_compile
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from permanent_fixture import Lab
from test_workflow import registration
from wf01 import adapters, cli, config, controller, coordinator, core, evidence, gate, supervisor


class ReviewFixes(Lab):
    def workspace(self, reg):
        root = Path(reg["dev_root"])
        root.mkdir()
        repo = root.parent / (".git-" + reg["task_id"])
        admin = repo / "worktrees" / root.name
        admin.mkdir(parents=True)
        (root / ".git").write_text("gitdir: " + str(admin))
        branch = repo / "refs/heads" / reg["branch"]
        branch.parent.mkdir(parents=True)
        branch.write_text(reg["input_version"])
        (admin / "HEAD").write_text("ref: refs/heads/" + reg["branch"])
        return root, branch

    def test_cache_ref_and_scope_on_running_worker(self):
        self.add()
        reg = self.registration()
        reg.update(allowed_paths=["docs/example.md", ".gitignore", "docs/token_notes.md", "mod.py"],
                   codex_model="gpt-6.2-astra")
        # Use the approved fixture policy for the run, then exercise the pinned tree
        # comparison on the task's exact paths.
        self.set_slice(reg["allowed_paths"])
        self.pol["allowed_path_prefixes"] = reg["allowed_paths"]
        with self.store.locked() as state:
            state["policy"] = self.pol
            state["tasks"]["t_one"].update(registration=reg, registration_sha=core.digest(reg),
                                           stage="draft", author_session="fixture-author", code_sha256=None, rework_count=0)
        marker = coordinator.prepare_dev_run(self.store, "t_one", "R", self.pol, self.cfg)
        with self.store.locked() as state:
            state["runs"]["R"]["systemd_invocation_id"] = "a"*32
        out = self.streams(marker, [])
        (out/"exit.json").unlink()
        started = supervisor.read_record(out, "started")
        root, branch = self.workspace(reg)
        (root/"mod.py").write_bytes(b"pass")
        tree = {"mod.py": ("100644", hashlib.sha1(b"blob 4\0pass").hexdigest())}
        cache = root/"__pycache__"
        cache.mkdir()
        pyc = cache/("mod." + sys.implementation.cache_tag + ".pyc")
        py_compile.compile(str(root/"mod.py"), cfile=str(pyc), doraise=True)
        (root/".gitignore").write_text("*\n")
        active = []
        instant = [1000]

        def unit(action, name):
            if self.stop_received(marker) and not active:
                active.append("stop")
            return self.manager_info(name, "inactive" if active else "active")

        def observe(marker, directory, info, **kwargs):
            return supervisor.observe(marker, directory, info, proc=lambda _: started, **kwargs)

        ctl = controller.Controller(self.cfg, unit=unit, observer=observe, clock=lambda: instant[0])
        with patch.object(adapters, "trusted_tree", return_value=tree):
            ctl.tick()
            self.assertEqual(self.state()["runs"]["R"]["status"], "running")
            self.assertEqual(adapters.installed_scope(reg, self.cfg["mirror"])[1], [".gitignore"])
            with patch.dict(tree, {str(pyc.relative_to(root)): ("100644", "a"*40)}), self.assertRaises(adapters.OutsideScope):
                adapters.installed_scope(reg, self.cfg["mirror"])
            (root/"mod.py").write_text("pass  # changed after import")
            instant[0] += 65
            ctl.tick()
            self.assertEqual(self.state()["runs"]["R"]["liveness"], "supervision_lost")
            (root/"mod.py").write_text("pass")
            py_compile.compile(str(root/"mod.py"), cfile=str(pyc), doraise=True)
            # An unsupported file inside the grant and a moved ref prevent completion.
            (root/"docs").mkdir()
            (root/"docs/token_notes.md").write_text("ordinary text")
            instant[0] += 65
            ctl.tick()
            self.assertEqual(self.state()["runs"]["R"]["liveness"], "supervision_lost")
            (root/"docs/token_notes.md").unlink()
            branch.write_text("c"*40)
            instant[0] += 65
            ctl.tick()
            self.assertEqual(self.state()["runs"]["R"]["liveness"], "supervision_lost")
            self.assertFalse(active)
            (cache/"outside.py").write_text("ordinary text")
            instant[0] += 65
            ctl.tick()
            self.assertEqual(self.state()["runs"]["R"]["liveness"], "supervision_lost")
            self.assertFalse(active)
            # The untracked file and moved ref cannot mask a tracked deletion.
            tree["tracked.py"] = tree["mod.py"]
            instant[0] += 65
            ctl.tick()
            self.assertEqual(self.state()["runs"]["R"]["status"], "stopped_critical")
            self.assertEqual(active, ["stop"])

    def approval(self, ctl, action, sha, scope):
        doc = dict(protocol="sz-approval-v1", task_id="t_one", action=action, code_sha256=sha,
                   scope=scope, nonce="nonce_for_test_1234", signature="synthetic",
                   expires_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat())
        with patch.object(controller, "trusted_file"), patch.object(gate, "verify_signature"):
            ctl.signed(doc)

    def standalone_dev(self, *, extra_file=False):
        calls = []
        active = "active"
        def unit(action, name):
            calls.append(action)
            return self.manager_info(name, active)
        def observe(marker, directory, info, **kwargs):
            started = supervisor.read_record(directory, "started")
            return supervisor.observe(marker, directory, info, proc=lambda _: started, **kwargs)
        self.set_slice(["code.py"])
        ctl = controller.Controller(dict(self.cfg, owner_pub="fixture"), unit=unit,
                                    observer=observe, test_broker=lambda req: self.fail("unexpected broker call"))
        reg = self.registration()
        reg.update(codex_model="gpt-6.2-astra", test_profile=self.cfg["profiles"]["tests"])
        root, _ = self.workspace(reg)
        with self.store.locked() as state:
            core.register(state, reg)
            state["policy"] = None
        self.approval(ctl, "start", core.digest(reg), reg["owner_scope_receipt"])
        with patch.object(adapters, "trusted_tree", return_value={}):
            ctl.dispatch()
            marker, = self.state()["runs"].values()
            (root/"code.py").write_text("pass")
            directory = self.streams(marker, [])
            record = (directory/"exit.json").read_bytes()
            (directory/"exit.json").unlink()
            if extra_file:
                cache = root/".pytest_cache/v/cache"
                cache.mkdir(parents=True)
                (cache/"lastfailed").write_text("{}")
            ctl.tick()
            self.assertEqual(self.state()["runs"][marker["run_id"]]["status"], "running")
            (directory/"exit.json").write_bytes(record)
            active = "inactive"
            proof = dict(model="gpt-6.2-astra", reasoning="high")
            report = '{"status":"done","blocker_kind":null,"report":"Synthetic"}'
            with patch.object(evidence, "attested_codex_result", return_value=(proof, report)) as attested:
                ctl.tick()
                attested.assert_called_once()
            task = self.state()["tasks"]["t_one"]
            self.assertTrue(task["task_approval"]["consumed"])
            self.assertEqual(task["stage"], "owner_decision")
            self.assertIsNone(self.state()["active"])
            self.assertIsNone(task["tests"])
            ctl.startup()
            ctl.tick()
            self.assertEqual(task, self.state()["tasks"]["t_one"])
            self.assertEqual(calls.count("start"), 1)
            self.assertNotIn("stop", calls)
            return task, self.state()["runs"][marker["run_id"]]

    def test_untracked_cache_blocks_completion_without_stop(self):
        task, marker = self.standalone_dev(extra_file=True)
        self.assertEqual(marker["status"], "uncertain")
        self.assertEqual(task["reason"], "untracked path outside scope")
        self.assertIsNone(task["code_sha256"])
        self.assertIsNone(task["developer"])

    def test_consumed_start_without_test_policy_reaches_owner(self):
        task, marker = self.standalone_dev()
        self.assertEqual(marker["status"], "exited")
        self.assertIn("development_finished", [h["stage"] for h in task["history"]])
        self.assertEqual(task["reason"], "task approval consumed; no active policy for development_finished")

    def test_consumed_idea_without_review_route_reaches_owner(self):
        self.add(kind="idea")
        task = self.state()["tasks"]["t_one"]
        calls = []
        def unit(action, name):
            if action == "start":
                marker, = self.state()["runs"].values()
                calls.append(marker["role"])
                self.claude(marker, dict(revised_text="Idea", alternatives=["A"], risks=["B"], rationale="C"))
            return self.manager_info(name)
        ctl = controller.Controller(dict(self.cfg, owner_pub="fixture"), unit=unit)
        self.approval(ctl, "develop_idea", task["versions"][-1]["spec_sha256"], "example:" + task["work_key"])
        with self.store.locked() as state:
            state["policy"]["routes"] = ["development_spec"]
        ctl.tick()
        ctl.tick()
        task = self.state()["tasks"]["t_one"]
        self.assertEqual((task["stage"], task["reason"]), ("owner_decision", "stage outside policy"))
        self.assertTrue(task["idea_report"])
        ctl.tick()
        self.assertEqual(task, self.state()["tasks"]["t_one"])
        self.assertEqual(calls, ["claude_idea"])

    def test_consumed_grant_requires_coverage_at_each_next_stage(self):
        cases = [
            ({"routes": ["review"]}, "stage outside policy"),
            ({"actions": ["technical_review"]}, "stage outside policy"),
            ({"allowed_path_prefixes": ["other"]}, "path outside signed policy"),
            ({"base_commit": "a" * 40}, "approved registration outside signed policy"),
            ({"branch_prefix": "other/"}, "approved registration outside signed policy"),
            ({"profiles_sha256": "a" * 64}, "installed policy scope mismatch"),
            ({"dev_mirror": "/other"}, "installed policy scope mismatch"),
            ({"expires_at": "2000-01-01T00:00:00Z"}, "invalid validity interval"),
            ({}, "no active policy"),  # Revoked.
            ({"actions": ["test"]}, None),
        ]
        self.set_slice(["code.py", "docs/example.md"], ["t.py"])
        for i, (changes, reason) in enumerate(cases):
            with self.subTest(changes=changes):
                tid = f"t_case{i}"
                self.add(tid)
                directory = self.root/"snapshots"/tid/"R"
                directory.mkdir(parents=True)
                (directory/"code.py").write_text("pass")
                sha, _ = core.snapshot(directory, ["code.py"])
                reg = self.registration(tid)
                (directory/"t.py").write_text("pass")
                (directory/"docs").mkdir()
                (directory/"docs/example.md").write_text("pass")
                paths = list(self.cfg["slice"]["files"])
                full, _ = core.snapshot(directory, paths)
                reg.update(branch="wf01/" + tid, input_version=self.pol["base_commit"])
                with self.store.locked() as state:
                    pol = dict(self.pol, allowed_path_prefixes=["docs", "code.py"])
                    pol.update(changes)
                    state.update(policy=pol, policy_revoked=not changes)
                    state["tasks"][tid].update(stage="development_finished", run_id="R", registration=reg,
                        task_approval={"consumed": True}, frozen_path=str(directory), frozen_paths=paths,
                        code_sha256=sha, full_tree_sha256=full, changed_files=["code.py"])
                broker_calls = []
                def broker(req):
                    broker_calls.append(req)
                    return dict(status="PASS", full_tree_sha256=full, request=req, summary="1 passed", exit_code=0, output_sha256="b"*64)
                ctl = controller.Controller(self.cfg, test_broker=broker, unit=lambda action, _: self.fail(action))
                ctl.dispatch()
                if reason is None:
                    self.assertEqual(self.state()["tasks"][tid]["stage"], "technical_review")
                    ctl.dispatch()
                task = self.state()["tasks"][tid]
                self.assertEqual(task["stage"], "owner_decision")
                self.assertEqual(task["reason"], reason or "stage outside policy")
                ctl.dispatch()
                self.assertEqual(self.state()["tasks"][tid], task)
                self.assertEqual(len(broker_calls), int(reason is None))

    def test_error_progress_and_mutable_child_never_stop(self):
        self.add()
        marker = coordinator.prepare_spec_run(self.store, "t_one", "R", self.pol, self.cfg)
        self.bind_manager(marker)
        out = self.streams(marker, [])
        (out/"exit.json").unlink()
        wrapper = supervisor.read_record(out, "started")
        child = dict(wrapper, pid=1000)
        (out/"child.json").write_bytes(core.canonical(child))
        now = [1000]
        calls = []
        def proc(pid):
            return wrapper if pid == wrapper["pid"] else dict(child, argv_sha256="changed", exe_sha256="changed")
        def observe(m, d, info, **kw):
            return supervisor.observe(m, d, info, proc=proc, **kw)
        def unit(action, name):
            calls.append(action)
            return dict(ActiveState="active", InvocationID="a"*32, Id=name)
        ctl = controller.Controller(self.cfg, unit=unit, clock=lambda: now[0], observer=observe)
        for event, delay in [({"type": "error"}, 0), (None, 65), ({"type": "item.completed"}, 1),
                             ({"type": "turn.failed"}, 1), ({"type": "item.started"}, 10),
                             (None, 86400)]:
            if event:
                with (out/"stdout").open("ab") as stream:
                    stream.write(core.canonical(event) + b"\n")
            now[0] += delay
            ctl.tick()
            self.assertEqual(self.state()["runs"]["R"]["status"], "running")
        self.assertEqual(set(calls), {"show"})
        self.assertEqual(self.state()["runs"]["R"]["liveness"], "supervision_lost")
        with (out/"stdout").open("ab") as f:
            f.write(b'{"type":"result","is_error":true}\n')
        m = self.state()["runs"]["R"]
        m["observed"] = observe(m, out, unit("show", ""), now=100000)
        obs = observe(m, out, unit("show", ""), now=100060)
        self.assertEqual(supervisor.classify(m["observed"], obs), "blocked_confirmed")

    def test_proc_denied_optional_fields_preserves_silence_threshold(self):
        self.add()
        marker = coordinator.prepare_spec_run(self.store, "t_one", "R", self.pol, self.cfg)
        self.bind_manager(marker)
        out = self.streams(marker, [])
        (out/"exit.json").unlink()
        wrapper = supervisor.read_record(out, "started")
        child = dict(wrapper, pid=1000)
        (out/"child.json").write_bytes(core.canonical(child))
        now = [1000]
        ctl = controller.Controller(self.cfg, clock=lambda: now[0],
                                    unit=lambda action, name: dict(ActiveState="active", InvocationID="a"*32, Id=name)
                                    if action == "show" else self.fail(action))
        threshold = self.cfg["limits"]["review_seconds"]
        (out/"stdout").write_text("progress\n")
        beat = dict(wrapper_identity=wrapper, child_identity=child)
        read_text = Path.read_text
        def fake_read(path, *args, **kwargs):
            if str(path) == "/proc/sys/kernel/random/boot_id":
                return wrapper["boot_id"]
            return read_text(path, *args, **kwargs)
        with (patch.object(Path, "read_text", fake_read),
              patch.object(supervisor, "proc_stat", return_value=("S", wrapper["start_ticks"], 0)),
              patch.object(supervisor, "proc_executable_sha", side_effect=PermissionError),
              patch.object(supervisor, "file_sha", side_effect=PermissionError)):
            for seq, delay, live in ((1, 0, "progress"), (2, 1, "idle_silent"),
                                     (3, threshold-1, "idle_silent"), (4, 1, "idle_silent")):
                now[0] += delay
                (out/"heartbeat.json").write_bytes(core.canonical(dict(beat, seq=seq)))
                ctl.tick()
                run = self.state()["runs"]["R"]
                self.assertEqual(run["liveness"], live)
                self.assertTrue(run["observed"]["identity"])
                self.assertEqual(len(run["observed"]["worker_reported_attributes"]), 4)
                self.assertEqual("idle_silent" in run["notified"], seq == 4)
            self.assertNotIn("supervision_lost", [e["kind"] for e in self.state()["outbox"].values()])
            with patch.object(supervisor, "file_sha", return_value="changed"):
                ctl.tick()
                self.assertEqual(self.state()["runs"]["R"]["liveness"], "supervision_lost")
            with patch.object(supervisor, "proc_stat", side_effect=PermissionError):
                ctl.tick()
                self.assertEqual(self.state()["runs"]["R"]["status"], "running")
                self.assertEqual(self.state()["runs"]["R"]["liveness"], "supervision_lost")
        (out/"heartbeat.json").write_text('{"seq":5}')
        def stable(pid):
            return {k: v for k, v in (wrapper if pid == wrapper["pid"] else child).items()
                    if k in ("pid", "start_ticks", "boot_id")}
        obs = supervisor.observe(marker, out, dict(ActiveState="active", InvocationID="a"*32), proc=stable)
        self.assertEqual(supervisor.classify({}, obs), "progress")

    def test_transient_zombie_and_late_exit_complete_once(self):
        self.add(kind="review")
        marker = coordinator.prepare_review_run(self.store, "t_one", "R", self.pol, self.cfg)
        self.bind_manager(marker)
        out = self.claude(marker, dict(verdict="PASS", reason="ok", confirmed_defects=[]))
        record = (out/"exit.json").read_bytes()
        (out/"exit.json").unlink()
        wrapper = supervisor.read_record(out, "started")
        child = dict(wrapper, pid=1000)
        (out/"child.json").write_bytes(core.canonical(child))
        (out/"heartbeat.json").write_text('{"seq":1,"child_state":"Z"}')
        now, state = [1000], ["Z"]
        def proc(pid):
            if pid == wrapper["pid"]:
                return wrapper
            if state[0] is None:
                raise ProcessLookupError()
            return dict(child, state=state[0])
        def observe(m, d, info, **kwargs):
            return supervisor.observe(m, d, info, proc=proc, **kwargs)
        def unit(action, name):
            self.assertEqual(action, "show")
            return self.manager_info(name, "inactive" if (out/"exit.json").exists() else "active")
        ctl = controller.Controller(self.cfg, observer=observe, unit=unit, clock=lambda: now[0])
        for instant, child_state in [(1000, "Z"), (1059, "Z"), (1061, None), (1200, None)]:
            now[0], state[0] = instant, child_state
            ctl.tick()
            self.assertEqual(self.state()["runs"]["R"]["status"], "running")
        (out/"exit.json").write_bytes(record)
        ctl.tick()
        ctl.tick()
        self.assertEqual(self.state()["runs"]["R"]["status"], "exited")
        self.assertEqual(self.state()["tasks"]["t_one"]["technical"]["verdict"], "PASS")

    def test_persistent_kernel_zombie_survives_restart_then_stops_once(self):
        self.add()
        marker = coordinator.prepare_spec_run(self.store, "t_one", "R", self.pol, self.cfg)
        self.bind_manager(marker)
        out = self.streams(marker, [])
        (out/"exit.json").unlink()
        wrapper = supervisor.read_record(out, "started")
        child = dict(wrapper, pid=1000)
        (out/"child.json").write_bytes(core.canonical(child))
        stopped, now = [], [1000]
        def unit(action, name):
            if self.stop_received(marker) and not stopped:
                stopped.append(name)
            return self.manager_info(name, "inactive" if stopped else "active")
        def observe(m, d, info, **kwargs):
            return supervisor.observe(m, d, info, proc=lambda pid: wrapper if pid == wrapper["pid"]
                                      else dict(child, state="Z"), **kwargs)
        ctl = controller.Controller(self.cfg, observer=observe, unit=unit, clock=lambda: now[0])
        ctl.tick()
        ctl.startup()
        self.assertFalse(stopped)
        now[0] += 60
        ctl.tick()
        ctl.tick()
        self.assertEqual(stopped, [marker["unit"]])
        self.assertEqual(self.state()["runs"]["R"]["status"], "stopped_critical")

    def test_exit_written_during_proc_read_completes_once(self):
        self.add(kind="review")
        m = coordinator.prepare_review_run(self.store, "t_one", "R", self.pol, self.cfg)
        self.bind_manager(m)
        out = self.claude(m, dict(verdict="PASS", reason="ok", confirmed_defects=[]))
        record = (out/"exit.json").read_bytes()
        (out/"exit.json").unlink()
        def proc(_):
            (out/"exit.json").write_bytes(record)
            raise ProcessLookupError()
        def observe(marker, directory, info, **kw):
            return supervisor.observe(marker, directory, info, proc=proc, **kw)
        calls = []
        def unit(action, name):
            calls.append(action)
            return self.manager_info(name, "active" if len(calls) == 1 else "inactive")
        ctl = controller.Controller(self.cfg, unit=unit, observer=observe)
        ctl.tick()
        ctl.tick()
        self.assertEqual(calls, ["show", "show"])
        self.assertEqual(self.state()["runs"]["R"]["status"], "exited")
        self.assertEqual(self.state()["tasks"]["t_one"]["technical"]["verdict"], "PASS")

    def test_exit_appears_after_observation_before_stop(self):
        self.add(kind="review")
        m = coordinator.prepare_review_run(self.store, "t_one", "R", self.pol, self.cfg)
        self.bind_manager(m)
        out = self.claude(m, dict(verdict="PASS", reason="ok", confirmed_defects=[]))
        record = (out/"exit.json").read_bytes()
        (out/"exit.json").unlink()
        calls = []
        def unit(action, name):
            calls.append(action)
            if len(calls) == 2:
                (out/"exit.json").write_bytes(record)
            return self.manager_info(name, "active" if len(calls) == 1 else "inactive")
        def observe(marker, directory, info, **kw):
            started = supervisor.read_record(directory, "started")
            return supervisor.observe(marker, directory, info,
                                      proc=lambda _: dict(started, start_ticks=456), **kw)
        ctl = controller.Controller(self.cfg, unit=unit, observer=observe)
        ctl.tick()
        self.assertEqual(calls, ["show"] * 3)
        self.assertEqual(self.state()["runs"]["R"]["status"], "exited")

    def test_missing_wrapper_without_exit_is_uncertain(self):
        self.add()
        m = coordinator.prepare_spec_run(self.store, "t_one", "R", self.pol, self.cfg)
        self.bind_manager(m)
        out = self.streams(m, [])
        (out/"exit.json").unlink()
        calls = []
        def unit(action, name):
            calls.append(action)
            return dict(ActiveState="active", InvocationID="a"*32, Id=name)
        def observe(marker, directory, info, **kw):
            with patch("wf01.supervisor.proc_stat", side_effect=ProcessLookupError):
                return supervisor.observe(marker, directory, info, **kw)
        ctl = controller.Controller(self.cfg, observer=observe, unit=unit)
        ctl.tick()
        ctl.tick()
        self.assertEqual(set(calls), {"show"})
        self.assertEqual(self.state()["runs"]["R"]["status"], "uncertain")
        self.assertEqual(self.state()["tasks"]["t_one"]["stage"], "owner_decision")

    def test_nonblocking_stop_waits_for_inactive(self):
        self.add()
        m = coordinator.prepare_spec_run(self.store, "t_one", "R", self.pol, self.cfg)
        self.bind_manager(m)
        self.streams(m, [])
        with self.store.locked() as state:
            state["runs"]["R"].update(status="stopping", stop_reason="owner")
        actions = []
        statuses = iter(["active", "deactivating", "deactivating", "inactive"])
        def command(argv, *, cwd, timeout):
            actions.append(argv[1])
            self.assertEqual(timeout, 15)
            self.assertEqual(argv[1], "show")
            info = self.manager_info(m["unit"], next(statuses))
            output = "\n".join(f"{key}={value}" for key, value in info.items())
            return SimpleNamespace(returncode=0, stdout=output)
        ctl = controller.Controller(self.cfg)
        with patch.object(adapters, "command", side_effect=command):
            for expected in ["stopping", "stopping", "stopped_by_owner"]:
                ctl.tick()
                self.assertEqual(self.state()["runs"]["R"]["status"], expected)
        self.assertEqual(actions.count("stop"), 0)
        self.assertTrue(self.stop_received(m))

    def test_single_use_approval_and_prepared_workspace(self):
        reg = self.registration()
        reg.update(codex_model="gpt-6.2-astra", test_profile=self.cfg["profiles"]["tests"])
        with self.store.locked() as state:
            core.register(state, reg)
            state["policy"] = None
        self.set_slice(["code.py"])
        doc = dict(protocol="sz-approval-v1", task_id="t_one", action="start", code_sha256=core.digest(reg),
                   expires_at=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat(),
                   scope=reg["owner_scope_receipt"], nonce="nonce_for_test_1234", signature="synthetic")
        calls = []
        ctl = controller.Controller(dict(self.cfg, owner_pub="test"), unit=lambda a, u: calls.append(a) or dict(Id=u, InvocationID="a"*32))
        with patch.object(controller, "trusted_file"), patch.object(gate, "verify_signature") as sig:
            with self.assertRaises(core.Blocked):
                ctl.signed(dict(doc, expires_at="2000-01-01T00:00:00Z"))
            self.assertFalse(self.state()["receipts"])
            ctl.signed(doc)
            with self.assertRaisesRegex(core.Blocked, "approval replay"):
                ctl.signed(dict(doc, signature="changed"))
            self.assertEqual(sig.call_count, 1)
        with patch.object(adapters, "trusted_tree", return_value={}):
            ctl.dispatch()
            self.assertFalse(calls)
            root, branch = self.workspace(reg)
            branch.write_text("c"*40)
            ctl.dispatch()
            branch.write_text(reg["input_version"])
            (root/"code.py").touch()
            ctl.dispatch()
            self.assertFalse(calls)
            self.assertFalse(self.state()["runs"])
            self.assertFalse(self.state()["tasks"]["t_one"]["task_approval"].get("consumed"))
            (root/"code.py").unlink()
            ctl.dispatch()
            ctl.dispatch()
        self.assertEqual(calls, ["start", "show"])
        self.assertTrue(self.state()["tasks"]["t_one"]["task_approval"]["consumed"])

    def test_submit_uid_and_inbox_diagnostic(self):
        inbox = self.store.directory/"inbox"
        inbox.mkdir()
        doc = self.root/"doc.json"
        doc.write_text('{"protocol":"sz-owner-v1","signature":"fixture"}')
        with patch.object(cli, "installed", return_value=self.cfg), patch.object(cli.pwd, "getpwuid") as who:
            who.return_value.pw_name = "root"
            with self.assertRaisesRegex(core.Blocked, "sz-wf01-ctl"):
                cli.main(["submit", str(doc)])
            self.assertFalse(list(inbox.iterdir()))
            who.return_value.pw_name = "sz-wf01-ctl"
            with patch("builtins.print"):
                cli.main(["submit", str(doc)])
        path, = inbox.iterdir()
        ctl = controller.Controller(self.cfg)
        with patch.object(ctl, "signed", side_effect=PermissionError()):
            ctl.inputs()
        self.assertTrue(path.with_suffix(".rejected").exists())
        self.assertEqual(self.state()["inbox_rejections"][core.digest(path.name)], "PermissionError")

    def test_strict_manifest_even_in_hidden_directories(self):
        root = self.root/"release"
        (root/"config").mkdir(parents=True)
        (root/"config/profiles.json").write_bytes(b"{}")
        sha = core.digest(b"{}")
        manifest = dict(state_schema=2, readonly_anchors=list(config.ANCHORS), image_digest=adapters.IMAGE, profiles_sha256=sha,
                        files={"config/profiles.json": sha})
        (root/"MANIFEST.json").write_bytes(core.canonical(manifest))
        self.assertEqual(config.verify_manifest(root, dev_checkout=True), manifest)
        with patch.object(config, "verify_anchors") as verify:
            self.assertEqual(config.verify_manifest(root), manifest)
            verify.assert_called_once_with(root)
        for name in (".git", ".agents", ".aws", ".codex"):
            folder = root/name
            folder.mkdir()
            with self.assertRaisesRegex(core.Blocked, "unsafe release anchors"):
                config.verify_manifest(root)
            self.assertEqual(config.verify_manifest(root, dev_checkout=True), manifest)
            folder.rmdir()
        (root/"config/.nested").mkdir()
        for dev in (False, True):
            with patch.object(config, "verify_anchors"), self.assertRaisesRegex(core.Blocked, "unlisted"):
                config.verify_manifest(root, dev_checkout=dev)

    def test_blocked_tests_without_review_grant_reach_owner(self):
        self.add()
        with self.store.locked() as state:
            state["tasks"]["t_one"].update(stage="tests_blocked", tests={"status": "BLOCKED"})
            state["policy_revoked"] = True
        calls = []
        controller.Controller(self.cfg, unit=lambda action, name: calls.append(action)).dispatch()
        self.assertFalse(calls)
        self.assertEqual(self.state()["tasks"]["t_one"]["stage"], "owner_decision")

    def test_legacy_ambiguous_stopping_marker_preserves_active_unit(self):
        self.add()
        coordinator.prepare_spec_run(self.store, "t_one", "R", self.pol, self.cfg)
        with self.store.locked() as state:
            state["runs"]["R"].update(status="stopping", stop_reason="critical")
        calls = []
        def unit(action, name):
            calls.append(action)
            return dict(ActiveState="active", InvocationID="a"*32, Id=name)
        ctl = controller.Controller(self.cfg, unit=unit)
        ctl.startup()
        ctl.tick()
        self.assertEqual(self.state()["runs"]["R"]["status"], "uncertain")
        self.assertEqual(set(calls), {"show"})

    def test_interrupted_stop_submission_does_not_repeat(self):
        self.add()
        coordinator.prepare_spec_run(self.store, "t_one", "R", self.pol, self.cfg)
        with self.store.locked() as state:
            state["runs"]["R"].update(status="stopping", stop_reason="owner", stop_requested=True)
        actions = []
        def unit(action, name):
            actions.append(action)
            return dict(ActiveState="active", InvocationID="a"*32, Id=name)
        ctl = controller.Controller(self.cfg, unit=unit)
        ctl.startup()
        ctl.tick()
        self.assertEqual(self.state()["runs"]["R"]["status"], "uncertain")
        self.assertEqual(set(actions), {"show"})

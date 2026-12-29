"""Release qualification delta. The only subprocesses are local Python fixtures."""
import copy
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from permanent_fixture import Lab
from wf01 import appserver as app
from wf01 import bridge, coordinator, core, evidence, metadata, supervisor, worker
from wf01.controller import Controller


PAIR = {"model": "fixture-astra-6.3", "effort": "high"}
IID = "a" * 32


def lines(records):
    return b"".join(core.canonical(row) + b"\n" for row in records)


def frames(cwd):
    thread, turn = "thread-fixture", "turn-fixture"
    opened = dict(thread={"id": thread, "turns": []}, cwd=cwd, sandbox=app.sandbox(cwd), approvalPolicy="never",
                  activePermissionProfile=dict(id="wf01", extends=None),
                  runtimeWorkspaceRoots=[cwd], modelProvider="openai", model=PAIR["model"], reasoningEffort=PAIR["effort"])
    active = dict(id=turn, status="inProgress", items=[], error=None)
    return [
        {"id": 301, "result": opened},
        {"method": "thread/started", "params": {"thread": opened["thread"]}},
        {"id": 302, "result": {"data": [], "nextCursor": None}},
        {"id": 303, "result": {"turn": active}},
        {"method": "turn/started", "params": {"threadId": thread, "turn": active}},
        {"method": "item/completed", "params": {"threadId": thread, "turnId": turn,
         "item": {"type": "agentMessage", "text": '{"status":"done","blocker_kind":null,"report":"fixture"}'}}},
        {"method": "turn/completed", "params": {"threadId": thread, "turn": dict(active, status="completed")}},
    ]


def selected():
    return dict(id=PAIR["model"], model=PAIR["model"], hidden=False,
                supportedReasoningEfforts=[{"reasoningEffort": PAIR["effort"]}])


def config_layers(cwd):
    return dict(layers=[{"name": {"type": "sessionFlags"}, "config": {}}],
                config=dict(web_search="disabled", mcp_servers={}, plugins={}, hooks=None, model_providers={},
                            features=dict.fromkeys(app.DISABLED, False),
                            projects={cwd: {"trust_level": "untrusted"}}, forced_login_method="chatgpt",
                            approval_policy="never", sandbox_mode=None, sandbox_workspace_write=None,
                            default_permissions="wf01", permissions={"wf01": dict(network=dict(enabled=False),
                                filesystem=dict(app.filesystem(cwd), glob_scan_max_depth=None))}))


class Capture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "private"
        self.out = self.root / "output"
        self.cwd = self.root / "workspace"
        self.home = self.root / "client-home"
        for path in (self.source, self.out, self.cwd, self.home):
            path.mkdir(mode=0o750)
        self.folder = self.source / "R"
        self.pin = {"path": "/test/codex", "sha256": "c" * 64}
        self.job = dict(run_id="R", role="codex_dev", kind="codex_exec", cwd=str(self.cwd), task_id="T",
                        profile=dict(role="codex_dev", selection="subscription_catalog", fallback=None, **PAIR),
                        prompt_sha256=core.digest(b"test"), created_at="2030-01-01T00:00:00Z")
        self.job["job_sha256"] = core.digest(self.job)
        self.marker = dict(self.job, unit="sz-wf01-codex@R.service", systemd_invocation_id=IID)
        self.monitor = dict(MONITOR_UNIT=self.marker["unit"], MONITOR_INVOCATION_ID=IID, MONITOR_SERVICE_RESULT="success")
        # Only the artificial peer below exercises downstream sealing and tamper
        # checks. It is not a sample of the pin's unknown rollout policy.
        self.enterContext(patch.object(metadata, "require_rollout_permissions",
            side_effect=lambda payload: self.assertEqual(payload["model"], PAIR["model"])))
        self.rpc = frames(str(self.cwd))
        self.rollout = [dict(type="session_meta", timestamp=self.job["created_at"], payload=dict(id="thread-fixture")),
                        dict(type="turn_context", payload=dict(turn_id="turn-fixture", cwd=str(self.cwd), **PAIR))]
        self.launch = dict(run_id="R", invocation_id=IID, job_sha256=self.job["job_sha256"],
                           executable_sha256=self.pin["sha256"], argv_sha256=core.digest(app.argv(self.pin, str(self.cwd))),
                           stdin_sha256=self.job["prompt_sha256"],
                           subscription=dict(account_type="chatgpt", **PAIR, catalog_entry_sha256=core.digest(selected())))

    def save(self):
        self.folder.mkdir(exist_ok=True, mode=0o750)
        raw, rollout = lines(self.rpc), lines(self.rollout)
        for name, data in {"launch.json": core.canonical(self.launch), "rpc.jsonl": raw, "rollout.jsonl": rollout,
                           "closed.json": core.canonical(dict(returncode=0, launch_sha256=core.digest(self.launch),
                           rpc_sha256=core.digest(raw), rollout_sha256=core.digest(rollout)))}.items():
            core.atomic_file(self.folder / name, data)

    def project(self):
        return metadata.project(self.job, "R", self.source, os.getuid(), os.getgid(), self.pin, self.monitor)

    def run_synthetic_capture(self, tamper=None):
        # A local Python protocol peer, with no socket, model, credential or CLI.
        transcript = self.root / "synthetic-peer.json"
        transcript.write_text(json.dumps(dict(rpc=self.rpc, rollout=self.rollout, catalog=selected(), config=config_layers(str(self.cwd)))))
        script = self.root / "peer.py"
        script.write_text("""import json, os, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text())
# The parent deliberately marked a sentinel descriptor inheritable.
assert not any(os.path.realpath('/proc/self/fd/'+f) == sys.argv[2] for f in os.listdir('/proc/self/fd'))
assert set(os.environ).issubset({'HOME','CODEX_HOME','PATH','LANG','LC_CTYPE'})
home = Path(os.environ['CODEX_HOME'])
def send(row):
    print(json.dumps(row), flush=True)
for line in sys.stdin:
    q = json.loads(line)
    m = q['method']
    if m == 'initialized':
        continue
    before = {'initialize': {'codexHome': str(home)}, 'account/read': {'account': {'type': 'chatgpt'}},
              'model/list': {'data':[data['catalog']]}, 'config/read': data['config'],
              'command/exec': {'exitCode':0,'stdout':'private\\n','stderr':''}}
    if m in before:
        send({'id':q['id'],'result':before[m]})
    elif m == 'thread/start':
        assert q['params']['allowProviderModelFallback'] is False
        assert q['params']['permissions'] == 'wf01' and 'sandbox' not in q['params']
        for row in data['rpc'][:2]: send(row)
    elif m == 'mcpServerStatus/list':
        send(data['rpc'][2])
    elif m == 'turn/start':
        assert q['params']['permissions'] == 'wf01' and 'sandboxPolicy' not in q['params']
        assert q['params']['input'] == [{'type':'text','text':'test'}]
        folder = home/'sessions/2030/01/01'
        folder.mkdir(parents=True)
        (folder/'rollout-2030-01-01T00-00-00-thread-fixture.jsonl').write_text(
            ''.join(json.dumps(row)+'\\n' for row in data['rollout']))
        for row in data['rpc'][3:]: send(row)
    else:
        sys.exit(3)
""")
        sentinel = self.root / "inheritable"
        with sentinel.open("xb") as fd:
            os.set_inheritable(fd.fileno(), True)
            args = [sys.executable, "-IB", str(script), str(transcript), str(sentinel)]
            with patch.object(app, "argv", return_value=args), patch.object(app, "require_native_isolation"), \
                    patch("wf01.config.verify_anchors"):
                # Match the declared service creation mask for fixture artifacts.
                mask = os.umask(0o027)
                try:
                    diagnostic = self.source / "Q"
                    with patch.object(app, "transact", side_effect=AssertionError("preflight attempted a turn")):
                        self.assertEqual(app.produce(self.job, self.pin, self.home, diagnostic, IID, b"", self.out,
                                                     lambda *_: None, preflight_only=True), self.launch["subscription"])
                    self.assertFalse((diagnostic / "closed.json").exists())
                    self.assertFalse((self.home / "sessions").exists())
                    write = app.atomic_file
                    def write_output(path, data):
                        write(path, data)
                        if tamper and path == self.out / "stderr":
                            target = self.folder / (tamper + ".jsonl")
                            raw = target.read_bytes()
                            changed = raw.replace(b"thread-fixture", b"thread-Fixture", 1)
                            self.assertNotEqual(raw, changed)
                            target.write_bytes(changed)
                    with patch.object(app, "atomic_file", side_effect=write_output):
                        app.produce(self.job, self.pin, self.home, self.folder, IID, b"test", self.out, lambda *_: None)
                finally:
                    os.umask(mask)
                return self.project()

    def assert_tamper_rejected(self, stream):
        with self.assertRaisesRegex(core.Blocked, "capture digest mismatch"):
            self.run_synthetic_capture(tamper=stream)
        self.assertFalse((self.folder / "closed.json").exists())

    def test_rpc_changed_before_seal(self):
        self.assert_tamper_rejected("rpc")

    def test_rollout_changed_before_seal(self):
        self.assert_tamper_rejected("rollout")

    def test_native_client_to_independent_projection_over_private_pipes(self):
        metric = dict(method="telemetry/usage/v2", params={"count": 3})
        self.rpc.insert(5, metric)
        projected = self.run_synthetic_capture()
        records = (self.folder / "rpc.jsonl").read_bytes()
        self.assertIn(metric, [json.loads(line) for line in records.splitlines()])
        self.assertEqual(projected["rpc_sha256"], core.digest(records))
        self.assertEqual(set(p.name for p in self.out.iterdir()), {"stdout", "stderr"})
        self.assertNotIn("payload", core.canonical(projected).decode())
        with patch.object(evidence, "trusted_codex_metadata", return_value=projected):
            proof, report = evidence.attested_codex_result(self.out, self.marker)
            self.assertEqual(json.loads(report)["report"], "fixture")
            self.assertEqual((proof["model"], proof["effort"], proof["turn_ids"], proof["server_confirmed"]),
                             (PAIR["model"], PAIR["effort"], ["turn-fixture"], False))
            (self.out / "stdout").write_text('{"model":"fixture-astra-6.3"}\n')
            with self.assertRaises(core.Blocked):
                evidence.attested_codex_result(self.out, self.marker)

    def test_subscription_catalog_every_page_and_before_turn(self):
        def run(account, pages, layers=None):
            events = [{"id": 1, "result": {"codexHome": str(self.home)}}, {"id": 2, "result": {"account": account}}]
            events += [dict(id=10+i, result=page) for i, page in enumerate(pages)]
            events.insert(1, dict(id=200, result=layers or config_layers(str(self.cwd))))
            sent = []
            result = app.preflight(app.Rpc(iter(events).__next__, sent.append), self.job, self.home)
            return result, [x["method"] for x in sent]
        page = dict(data=[selected()])
        got, methods = run({"type": "chatgpt"}, [dict(data=[], nextCursor="next"), page])
        self.assertEqual(got, self.launch["subscription"])
        self.assertEqual(methods, ["initialize", "initialized", "config/read", "account/read", "model/list", "model/list"])
        for account, pages in [({"type": "apiKey"}, [page]), ({}, [page]), ({"type": "chatgpt"}, [dict(data=[])]),
                ({"type": "chatgpt"}, [dict(data=[selected(), selected()])]),
                ({"type": "chatgpt"}, [dict(data=[dict(selected(), supportedReasoningEfforts=[])])]),
                ({"type": "chatgpt"}, [dict(data=[dict(selected(), hidden=True)])]),
                ({"type": "chatgpt"}, [dict(data=[], nextCursor="loop")]*2)]:
            with self.subTest(account=account, pages=pages), self.assertRaises(core.Blocked):
                run(account, pages)
        for layers in (dict(config_layers(str(self.cwd)), layers=[dict(name=dict(type="project"), config={"model": "other"})]),
                       dict(config_layers(str(self.cwd)), config=dict(web_search="disabled", mcp_servers={"x": {}}))):
            with self.assertRaises(core.Blocked):
                run({"type": "chatgpt"}, [page], layers)

    def test_reroute_foreign_turn_and_unexpected_tools(self):
        row = self.rpc[5]
        for extra in [dict(row, method="model/rerouted"), dict(row, id=900, method="item/tool/call"),
                      dict(row, params=dict(row["params"], threadId="other")),
                      dict(row, params=dict(row["params"], turnId="other")),
                      dict(row, params=dict(row["params"], item={"type": "mcpToolCall"})),
                      self.rpc[4], self.rpc[-1]]:
            with self.subTest(extra=extra):
                sequence = self.rpc[:5] + [extra] + self.rpc[5:]
                with self.assertRaises(core.Blocked):
                    app.replay(io.BytesIO(lines(sequence)), core.digest(lines(sequence)), self.job)
        for extra in (row, self.rpc[-1], dict(row, method="model/rerouted")):
            raw = lines(self.rpc + [extra])
            with self.assertRaises(core.Blocked):
                app.replay(io.BytesIO(raw), core.digest(raw), self.job)

    def test_effective_policy_and_inventory(self):
        for changes in (dict(writableRoots=[str(self.cwd), "/tmp"]), dict(excludeTmpdirEnvVar=False),
                        dict(excludeSlashTmp=False), dict(networkAccess=True), dict(type="externalSandbox")):
            rows = copy.deepcopy(self.rpc)
            rows[0]["result"]["sandbox"].update(changes)
            with self.assertRaises(core.Blocked):
                app.transact(app.Rpc(iter(rows).__next__, lambda _: None), self.job, "")
        for index, key, wrong in ((0,"model","rerouted"), (0,"reasoningEffort",None), (2,"data",[{"name":"ext"}])):
            rows = copy.deepcopy(self.rpc)
            rows[index]["result"][key] = wrong
            with self.assertRaises(core.Blocked):
                app.transact(app.Rpc(iter(rows).__next__, lambda _: None), self.job, "")

    def test_rollout_must_bind_each_turn_and_actual_profile(self):
        for payload in ({"turn_id":"other"}, {"model":"wrong"}, {"effort":"medium"}, {"reasoning_effort":"low"}):
            with self.subTest(payload=payload), patch.dict(self.rollout[1]["payload"], payload):
                self.save()
                with self.assertRaises(core.Blocked):
                    self.project()
        original = self.rollout
        for rows in (original[:1], original+[original[-1]],
                     original+[dict(type="event_msg", payload=dict(type="model_rerouted"))],
                     original+[dict(type="response_item", payload=dict(type="function_call", name="external_tool"))]):
            self.rollout = rows
            self.save()
            with self.assertRaises(core.Blocked):
                self.project()
        self.rollout = original
        with patch.dict(self.rollout[0]["payload"], {"id":"previous"}):
            self.save()
            with self.assertRaises(core.Blocked):
                self.project()

    def test_seal_source_permissions_identity_and_links(self):
        self.save()
        self.project()
        for key in ("MONITOR_INVOCATION_ID", "MONITOR_UNIT", "MONITOR_SERVICE_RESULT"):
            with patch.dict(self.monitor, {key:"other"}), self.assertRaises(core.Blocked):
                self.project()
        for key in ("invocation_id","job_sha256","run_id","argv_sha256","executable_sha256","stdin_sha256"):
            with patch.dict(self.launch, {key:"other"}), self.assertRaises(core.Blocked):
                self.save()
                self.project()
        self.save()
        with self.assertRaises(core.Blocked):
            metadata.project(self.job, "R", self.source, os.getuid()+1, os.getgid(), self.pin, self.monitor)
        rpc_path = self.folder/"rpc.jsonl"
        with rpc_path.open("ab") as stream:
            stream.write(b" ")
        with self.assertRaises(core.Blocked):
            self.project()
        self.save()
        copy_path = self.cwd/"worker.jsonl"
        rpc_path.rename(copy_path)
        rpc_path.symlink_to(copy_path)
        with self.assertRaises(core.Blocked):
            self.project()
        rpc_path.unlink()
        os.link(copy_path, rpc_path)
        with self.assertRaises(core.Blocked):
            self.project()
        (self.folder/"closed.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.project()

    def test_access_diagnostic_and_no_spawn_without_qualification(self):
        blocked = subprocess.run([sys.executable, "-IB", "-c", app.ACCESS_CHECK, "[[],[]]", str(self.cwd)],
                                 stdin=subprocess.DEVNULL, capture_output=True)
        self.assertEqual(blocked.returncode, 1)
        with (self.root/"private-fd").open("xb") as private:
            st = os.fstat(private.fileno())
            args = [sys.executable, "-IB", "-c", app.ACCESS_CHECK, json.dumps([[[st.st_dev,st.st_ino]], []])]
            inherited = subprocess.run(args, pass_fds=(private.fileno(),), capture_output=True)
            self.assertEqual((inherited.returncode, inherited.stdout.strip()), (1, b"inherited"))
            clean = subprocess.run(args, close_fds=True, capture_output=True)
            self.assertEqual((clean.returncode, clean.stdout.strip()), (0, b"private"))
        for rc, stdout in ((1,""), (1,"2 readable"), (0,"unknown")):
            reply = dict(id=201, result=dict(exitCode=rc,stdout=stdout,stderr=""))
            with self.assertRaisesRegex(core.Blocked,"workspace command"):
                app.check_access(app.Rpc(lambda: reply, lambda _: None), str(self.cwd), [self.source])
        app.disjoint(self.source, self.cwd, self.out)
        for path in [self.source, self.root, self.cwd/"link"]:
            if path.name == "link":
                path.symlink_to(self.source)
            with self.assertRaises(core.Blocked):
                app.disjoint(self.source, path)
        with patch.object(subprocess, "Popen", side_effect=AssertionError("spawn")), self.assertRaisesRegex(core.Blocked,"unverified"):
            app.capture({}, self.job, IID, b"test", self.out, lambda *_: None)

    def test_stop_watcher_only_exits_matching_process(self):
        path = self.root / "stop.json"
        script = ("import sys,threading; from pathlib import Path; from wf01.worker import watch_stop; "
                  "done=threading.Event(); t=threading.Thread(target=watch_stop, "
                  "args=(done,Path(sys.argv[1]),sys.argv[2],'job'),daemon=True); "
                  "t.start(); print('ready',flush=True); sys.stdin.readline(); done.set()")
        def child(iid):
            return subprocess.Popen([sys.executable, "-EB", "-c", script, str(path), iid], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        with child(IID) as first, child("b"*32) as replacement:
            try:
                self.assertEqual(first.stdout.readline(), b"ready\n")
                self.assertEqual(replacement.stdout.readline(), b"ready\n")
                core.atomic_file(path, core.canonical(dict(invocation_id=IID, job_sha256="job")))
                self.assertEqual(first.wait(timeout=5), 76)
                self.assertIsNone(replacement.poll())
                replacement.stdin.close()
                self.assertEqual(replacement.wait(timeout=5), 0)
            finally:
                for process in (first, replacement):
                    if process.poll() is None:
                        process.kill()

    def test_legacy_or_forged_source_never_admits(self):
        with self.assertRaises(core.Blocked):
            evidence.codex_model_proof(self.out/"stdout", self.home, self.job, self.job["profile"])
        self.save()
        doc = self.project()
        for key in ("invocation_id", "job_sha256", "run_id"):
            with patch.object(evidence, "trusted_codex_metadata", return_value=dict(doc, **{key:"other"})):
                with self.assertRaises(core.Blocked):
                    evidence.attested_codex_result(self.out, self.marker)


class AdmissionAndDelivery(Lab):
    def test_authored_pair_bound_to_registration_and_job(self):
        self.add()
        spec = coordinator.prepare_spec_run(self.store, "t_one", "S", self.pol, self.cfg)
        report = dict(requirements="Implement change", acceptance_criteria=["works"], allowed_paths=["docs/example.md"],
                      required_tests=["t.py"], rationale="fixture", dev_profile=PAIR)
        with self.store.locked() as state:
            coordinator.complete_spec_run(state, spec, dict(session_id="unique", report=json.dumps(report)), self.cfg)
            task = state["tasks"]["t_one"]
            self.assertFalse(task["registration"]["codex_model_verified"])
            self.assertEqual(task["registration"]["codex_effort"], PAIR["effort"])
            task["stage"] = "draft"  # workspace preparation is outside this delta test
        job = coordinator.prepare_dev_run(self.store, "t_one", "D", self.pol, self.cfg)
        spool, _ = worker.run_paths(self.cfg, "codex_dev", "D")
        self.assertEqual(json.loads((spool/"job.json").read_bytes())["profile"], job["profile"])
        self.assertEqual({k:job["profile"][k] for k in PAIR}, PAIR)
        self.assertIsNone(job["profile"]["fallback"])

    def test_issue_cannot_select_or_self_verify_developer_pair(self):
        self.add()
        reg = self.registration()
        reg.update(allowed_paths=["docs/example.md"], codex_model=PAIR["model"], codex_effort=PAIR["effort"],
                   codex_model_verified=True)
        with self.assertRaises(core.Blocked):
            core.validate_registration(reg)
        reg["codex_model_verified"] = False
        with self.store.locked() as state:
            state["tasks"]["t_one"].update(registration=reg, registration_sha=core.digest(reg), stage="draft")
        with self.assertRaisesRegex(core.Blocked, "authorized registration"):
            coordinator.prepare_dev_run(self.store, "t_one", "D", self.pol, self.cfg)
        self.assertFalse(self.state()["runs"])

    def test_pending_product_blocked_before_delivery_and_reconciliation(self):
        for version in (None, 1, 3, 2.0, "2", True):
            with self.subTest(version=version):
                with self.store.locked() as state:
                    if version is None:
                        state.pop("state_version", None)
                    else:
                        state["state_version"] = version
                    state["outbox"] = {"request": dict(kind="issue_product_request", task_id="T",
                                                      status="pending", attempts=0, body="forged")}
                for comments in ([], [dict(body="forged")]):
                    self.assertFalse(bridge.flush_issue(self.store.directory, comments=comments, reply=lambda _: self.fail("sent")))
                    item = self.state()["outbox"]["request"]
                    self.assertEqual((item["status"], item["attempts"]), ("pending", 0))
                    self.assertIn("migration", item["last_error"])

    def test_every_role_checks_manager_before_supervise_and_stop(self):
        ctl = Controller(self.cfg, unit=lambda action, name: dict(Id=name, ActiveState="active", InvocationID="b"*32),
                         observer=lambda *a, **k: self.fail("observed foreign invocation"))
        for role in coordinator.PROFILES:
            m = dict(run_id="R", role=role, systemd_invocation_id=IID, unit=f"sz-wf01-{worker.family(role)}@R.service")
            with patch.object(ctl, "uncertain") as uncertain:
                ctl.monitor(m)
                uncertain.assert_called_once()
            for iid in ("", "b"*32, "0"*32, "unknown"):
                with patch.object(ctl, "uncertain") as uncertain:
                    ctl.stop(m, self.root, dict(Id=m["unit"], ActiveState="active", InvocationID=iid))
                    uncertain.assert_called_once()

    def test_dispatch_reads_manager_for_each_role(self):
        for i, (role, stage) in enumerate((("claude_spec","received"),("workspace_prepare","spec_frozen"),
                                           ("codex_dev","draft"),("claude_review","technical_review"),
                                           ("claude_idea","idea_draft"))):
            tid = "t_trial" + str(i)
            self.add(tid)
            with self.store.locked() as state:
                state["tasks"][tid]["stage"] = stage
            calls = []
            def prepare(store, task_id, rid, policy, cfg, selected_role):
                self.assertEqual(selected_role, role)
                marker = dict(unit=f"sz-wf01-{worker.family(role)}@{rid}.service")
                with store.locked() as state:
                    state["runs"][rid] = dict(marker, status="exited")
                    state["tasks"][tid]["stage"] = "owner_decision"
                return marker
            def manager(action, unit):
                calls.append(action)
                return dict(Id=unit, InvocationID=IID)
            with patch.object(coordinator, "prepare_run", side_effect=prepare):
                Controller(self.cfg, unit=manager).dispatch()
            self.assertEqual(calls, ["start","show"])
            self.assertTrue(all(m["systemd_invocation_id"] == IID for m in self.state()["runs"].values()))

    def test_replacement_during_stop_cannot_receive_old_request(self):
        self.add()
        marker = coordinator.prepare_spec_run(self.store, "t_one", "R", self.pol, self.cfg)
        marker.update(systemd_invocation_id=IID, stop_reason="owner")
        spool, out = worker.run_paths(self.cfg, "claude_spec", "R")
        out.mkdir()
        (out/"started").write_bytes(core.canonical(dict(invocation_id=IID, unit=marker["unit"],
                                                        job_sha256=marker["job_sha256"])))
        def manager(action, unit):
            self.assertEqual(action, "show")
            return dict(Id=unit, ActiveState="active", InvocationID="b"*32)
        ctl = Controller(self.cfg, unit=manager)
        with patch.object(ctl, "uncertain") as uncertain:
            ctl.stop(marker, out, dict(Id=marker["unit"], ActiveState="active", InvocationID=IID))
            uncertain.assert_called_once()
        self.assertTrue(worker.stop_matches(spool/"stop.json", IID, marker["job_sha256"]))
        self.assertFalse(worker.stop_matches(spool/"stop.json", "b"*32, marker["job_sha256"]))
        self.assertFalse(worker.stop_matches(spool/"stop.json", IID, "different-job"))


class SectionOne(unittest.TestCase):
    def setUp(self):
        self.job = dict(cwd="/project", profile=PAIR, allowed_paths=["src/a", "b"])
        self.ids = dict(threadId="thread-fixture", turnId="turn-fixture")

    def exercise(self, row, accept=False, position=5):
        rows = frames(self.job["cwd"])
        rows.insert(position, row)
        raw = lines(rows)
        for run in (lambda: app.transact(app.Rpc(iter(rows).__next__, lambda _: None), self.job, ""),
                    lambda: app.replay(io.BytesIO(raw), core.digest(raw), self.job)):
            with self.subTest(row=row):
                if accept:
                    self.assertTrue(run().completed)
                else:
                    with self.assertRaises(core.Blocked):
                        run()

    def test_unknown_recorded(self):
        row = dict(method="fixture/observation", params=dict(self.ids, sample={"newCounter": 2}))
        rows = frames(self.job["cwd"])
        rows.insert(5, row)
        stream = io.BytesIO(lines(rows))
        sha = hashlib.sha256()
        with tempfile.TemporaryDirectory() as root:
            journal = Path(root) / "rpc.jsonl"
            with journal.open("xb") as raw:
                rpc = app.Rpc(lambda: app.record_rpc(stream.readline(), raw, sha), lambda _: None)
                self.assertTrue(app.transact(rpc, self.job, "").completed)
            self.assertEqual(journal.read_bytes(), lines(rows))
            with journal.open("rb") as raw:
                self.assertTrue(app.replay(raw, sha.hexdigest(), self.job).completed)

    def test_extended_notifications(self):
        row = dict(method="fixture/observation", params={"sample": 2})
        app.quiet(row)
        self.exercise(dict(method="thread/observation", params=self.ids), True)
        with self.assertRaises(core.Blocked):
            app.quiet(dict(method="account/rateLimits/updated", params=dict(data={"model":"other"})))
        for pos in (0, 5):
            self.exercise(row, True, pos)
        for method in ("item/plan/delta", "thread/tokenUsage/updated", "account/rateLimits/updated"):
            self.exercise(dict(method=method, params=dict(self.ids, extra={"count": 2})), True)

    def test_passive_metrics_and_control(self):
        for pos in (0, 5):
            self.exercise(dict(method="telemetry/usage", params=dict(count=1)), True, pos)
        for method in ("error", "model/rerouted", "telemetry/tool", "telemetry/error",
                       "telemetry/profile", "telemetry/reroute", "model/new", "turn/new",
                       "x/Warning", "x/request", "x/approval", "x/Sandbox", "x/permission",
                       "mcpServer/startupStatus/updated", "hook/started", "thread/settings/updated",
                       "thread/closed", "account/login/completed", "fs/changed", "command/exec/outputDelta", "item/commandExecution/outputDelta"):
            self.exercise(dict(method=method, params=self.ids))
        for extra in (dict(error={}), dict(turnId="other"), dict(threadId="other"),
                      dict(model="other"), dict(data=dict(tool="x")), dict(reroute=True),
                      dict(data=dict(type="function_call")), dict(data=dict(type="warning")),
                      dict(data=dict(status="failed")), dict(data=dict(success=False)),
                      dict(data=dict(type="fileChange")), dict(data=dict(approval_policy="on-request"))):
            self.exercise(dict(method="telemetry/usage", params=dict(self.ids, **extra)))
        for method in ("account/rateLimits/updated", "thread/status/changed", "item/agentMessage/delta"):
            for extra in (dict(turnId="other"), dict(threadId="other"), dict(error="failure"),
                          dict(reroute=True), dict(data={"tool":"x"})):
                self.exercise(dict(method=method, params=dict(self.ids, **extra)))
        self.exercise(dict(method="telemetry/usage", params={}, id=42))

    def test_known_passive_frames_and_nested_control(self):
        for method, params in (
                ("thread/status/changed", dict(threadId=self.ids["threadId"], status=dict(type="idle"))),
                ("thread/tokenUsage/updated", dict(self.ids, tokenUsage=dict(last=dict(inputTokens=5)))),
                ("account/rateLimits/updated", dict(rateLimits=dict(primary=dict(usedPercent=1)))),
                ("item/agentMessage/delta", dict(self.ids, delta="text", itemId="i"))):
            self.exercise(dict(method=method, params=params), True)
            self.exercise(dict(method=method, params=dict(params, item={"type":"commandExecution"})))
        for status in (dict(type="systemError"), dict(type="active", activeFlags=["waitingOnApproval"])):
            self.exercise(dict(method="thread/status/changed", params=dict(threadId=self.ids["threadId"], status=status)))
        for name in ("model", "permissionProfile", "approvalPolicy", "activePermissionProfile", "dynamicTools"):
            self.exercise(dict(method="item/started", params=dict(self.ids, item=dict(type="plan", nested={name:"x"}))))

    def test_configured_home_stays_under_deny(self):
        parent = metadata.BASE / "home-client"
        cfg = json.loads((Path(__file__).resolve().parents[1] / "config/config.example.json").read_bytes())
        self.assertEqual(app.client_home(cfg), parent / ".codex")
        cfg["homes"]["codex"] = str(metadata.BASE / "home-codex")
        self.assertEqual(app.client_home(cfg), parent / ".codex")
        self.assertEqual(app.filesystem("/project")[str(parent)], "deny")
        for path in ("/other/.codex", "/tmp/.codex", str(metadata.SOURCE / ".codex"), str(parent / "../.codex"), str(parent / "untrusted")):
            with self.assertRaises(core.Blocked):
                app.client_home(dict(cfg, codex_home=path))

    def test_items_and_moves(self):
        def item(value, accept=False):
            self.exercise(dict(method="item/started", params=dict(self.ids, item=value)), accept)
        for name in ("reasoning", "userMessage", "agentMessage", "plan"):
            item(dict(type=name), True)
        for name in ("commandExecution", "unknown", "mcpToolCall"):
            item(dict(type=name))
        def change(path, move):
            return dict(path=path, kind=dict(type="update", move_path=move), diff="")
        good = change("/project/src/a", "b")
        def file(*changes):
            return dict(type="fileChange", id="f", status="inProgress", changes=list(changes))
        item(file(good, change("b", None)), True)
        item(file())
        for op in ("add", "delete"):
            item(file(dict(path="b", kind=dict(type=op), diff="")), True)
            item(file(dict(path="b", kind=dict(type=op, move_path="b"), diff="")))
        item(file(dict(good, kind=dict(type="other"))))
        for index in (3, 4, -1):
            rows = copy.deepcopy(frames(self.job["cwd"]))
            rows[index]["result" if index == 3 else "params"]["turn"]["items"] = [file(change("b", "other"))]
            with self.assertRaises(core.Blocked):
                app.replay(io.BytesIO(lines(rows)), core.digest(lines(rows)), self.job)
        for path in ("../b", "/project/../b", "/project2/b", "src//a", "other", "", 0):
            item(file(good, change(path, None)))
            item(file(change("b", path)))
        item(file(dict(good, movePath="other")))
        item(file(dict(good, kind=dict(type="update", movePath="other"))))
        for path, ok in (("b", True), ("other", False)):
            self.exercise(dict(method="item/fileChange/patchUpdated",
                               params=dict(self.ids, itemId="f", changes=[change("src/a", path)])), ok)

    def test_boundaries_and_stops(self):
        for status in ("failed", "interrupted", "inProgress"):
            rows = frames(self.job["cwd"])
            rows[-1]["params"]["turn"]["status"] = status
            with self.assertRaises(core.Blocked):
                app.replay(io.BytesIO(lines(rows)), core.digest(lines(rows)), self.job)
        with patch.object(subprocess, "Popen", side_effect=AssertionError):
            for fn in (app.capture, app.produce):
                with self.assertRaisesRegex(core.Blocked, "unverified"):
                    fn(*([None]*fn.__code__.co_argcount))
        with self.assertRaisesRegex(core.Blocked, "unverified"):
            metadata.require_rollout_permissions({})

    def check_rollout(self, payload, kind="event_msg"):
        turn = app.Turn(self.job)
        turn.thread, turn.turn = self.ids.values()
        self.job["created_at"] = "2030-01-01T00:00:00Z"
        events = [dict(type="session_meta", timestamp=self.job["created_at"], payload=dict(id=turn.thread)),
                  dict(type=kind, payload=payload),
                  dict(type="turn_context", payload=dict(PAIR, cwd="/project", turn_id=turn.turn))]
        try:
            metadata.rollout_contexts([(e, core.canonical(e)) for e in events], self.job, turn, PAIR)
        except core.Blocked as exc:
            if str(exc) != "model_not_evidenced: unverified turn_context permissions":
                raise
        else:
            self.fail("missing permission stop")

    def test_rollout_patch(self):
        call = dict(type="custom_tool_call", name="apply_patch", call_id="c",
                    input="*** Begin Patch\n*** Update File: src/a\n*** Move to: b\n@@\n-x\n+y\n*** End Patch")
        self.check_rollout(call, "response_item")
        self.check_rollout(dict(call, input="*** Begin Patch\n*** Delete File: b\n"
                                "*** Add File: src/a\n+x\n*** End Patch"), "response_item")
        for bad in (call["input"].replace("src/a", "other"), call["input"].replace("to: b", "to: outside"),
                    call["input"].replace("*** End", "*** Delete File: other\n*** End"), "invalid"):
            with self.assertRaises(core.Blocked):
                self.check_rollout(dict(call, input=bad), "response_item")
        for header in (" *** Delete File: other", " *** Add File: other"):
            text = "*** Begin Patch\n*** Delete File: b\n" + header + "\n*** End Patch"
            with self.assertRaises(core.Blocked):
                self.check_rollout(dict(call, input=text), "response_item")
        with self.assertRaises(core.Blocked):
            self.check_rollout(dict(call, type="function_call"), "response_item")
        update = dict(type="update", unified_diff="diff", move_path="b")
        item = dict(type="FileChange", id="c", changes={"src/a": update}, status="completed", stdout="", stderr="")
        completed = dict(type="item_completed", turn_id="turn-fixture", thread_id="thread-fixture", item=item)
        self.check_rollout(completed)
        for bad in (dict(status="failed"), dict(changes={"other": update}), dict(stderr="error")):
            with self.assertRaises(core.Blocked):
                self.check_rollout(dict(completed, item=dict(item, **bad)))
        end = dict(type="patch_apply_end", turn_id="turn-fixture", success=True,
                   status="completed", stdout="", stderr="")
        for event in (dict(type="patch_apply_begin", turn_id="turn-fixture", auto_approved=True),
                      dict(type="patch_apply_updated"), end):
            row = dict(event, call_id="c", changes={"src/a": update, "b": dict(type="add", content="x")})
            self.check_rollout(row)
            for changes in ({"other": update}, {"b": dict(update, move_path="other")}, {}):
                with self.assertRaises(core.Blocked):
                    self.check_rollout(dict(row, changes=changes))
        for bad in (dict(success=False), dict(status="failed"), dict(stderr="error")):
            with self.assertRaises(core.Blocked):
                self.check_rollout(dict(row, **bad))

    def test_rollout_events(self):
        run = self.check_rollout
        run(dict(type="fixture_observation", sample=1))
        run(dict(type="telemetry_usage", count=2))
        run(dict(type="token_count", info=dict(last_token_usage=dict(input_tokens=2))))
        with self.assertRaises(core.Blocked):
            run(dict(type="token_count", info=dict(profileChanged=True)))
        for move in ("b", "outside"):
            item = dict(type="file_change", changes=[dict(path="src/a", kind=dict(type="update", move_path=move), diff="")])
            if move == "b":
                run(dict(type="item_completed", item=item))
            else:
                with self.assertRaises(core.Blocked):
                    run(dict(type="item_completed", item=item))
        for bad in ("error", "model_rerouted", "exec_command_begin", "telemetry_tool", "telemetry_permissions",
                    "turn_aborted", "patch_apply_unknown", "mcp_tool_call_end", "thread_rolled_back", "hook_started"):
            with self.assertRaises(core.Blocked):
                run(dict(type=bad))
        for bad in (dict(error="x"), dict(threadId="other"), dict(tool="x"),
                    dict(data=dict(permissions="x")), dict(reroute=True)):
            with self.assertRaises(core.Blocked):
                run(dict(type="telemetry_usage", **bad))
        for kind in ("command_execution", "file_change"):
            with self.assertRaises(core.Blocked):
                run(dict(type="item_started", item=dict(type=kind, changes=[])))

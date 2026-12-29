import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from permanent_fixture import Lab
from test_qualification import frames
from wf01 import appserver
from wf01 import adapters, coordinator, core, evidence, metadata, supervisor
from wf01.controller import Controller


class ClosedSource(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "source"
        self.run = self.source / "R"
        self.result = self.root / "out"
        for folder in (self.source, self.run, self.result):
            folder.mkdir(mode=0o750)
        self.pin = dict(path="/opt/sz-wf01/bin/codex", sha256="d" * 64)
        self.monitor = dict(MONITOR_UNIT="sz-wf01-codex@R.service", MONITOR_INVOCATION_ID="1"*32,
                            MONITOR_SERVICE_RESULT="success")
        self.ctx = dict(model="gpt-6.2-astra", effort="high", turn_id="turn-fixture", cwd="/synthetic")
        profile = dict(model=self.ctx["model"], effort="high", role="codex_dev", selection="subscription_catalog", fallback=None)
        self.job = dict(run_id="R", role="codex_dev", kind="codex_exec", cwd="/synthetic",
                        profile=profile, prompt_sha256=core.digest(b"example"), created_at="2030-01-01T12:00:00Z")
        self.job["job_sha256"] = core.digest(self.job)
        argv = appserver.argv(self.pin, self.job["cwd"])
        self.launch = dict(run_id="R", job_sha256=self.job["job_sha256"], invocation_id="1" * 32,
                           stdin_sha256=self.job["prompt_sha256"], executable_sha256=self.pin["sha256"],
                           argv_sha256=core.digest(argv), subscription=dict(account_type="chatgpt",
                           model=self.ctx["model"], effort=self.ctx["effort"], catalog_entry_sha256="b"*64))
        self.marker = dict(self.job, unit=self.monitor["MONITOR_UNIT"], systemd_invocation_id="1"*32)
        self.relative = "rollout.jsonl"
        self.rpc = frames(self.job["cwd"])
        self.rpc[0]["result"]["model"] = profile["model"]
        self.rpc[5]["params"]["item"]["text"] = "example report"
        self.stdout = [dict(type="thread.started", thread_id="thread-fixture"),
                       dict(type="turn.started", turn_id="turn-fixture"),
                       dict(type="item.completed", item=dict(type="agent_message", text="example report")),
                       dict(type="turn.completed", turn_id="turn-fixture")]
        self.rollout = [dict(type="session_meta", timestamp=self.job["created_at"], payload=dict(id="thread-fixture")),
                        dict(type="turn_context", payload=self.ctx)]
        # Only synthetic reduction downstream of the unconditional policy stop.
        self.enterContext(patch.object(metadata, "require_rollout_permissions",
            side_effect=lambda ctx: self.assertEqual(ctx["cwd"], self.job["cwd"])))
        self.save()

    def write(self, name, data):
        fd = os.open(self.run / name, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o640)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)

    def save(self):
        def lines(records):
            return b"".join(core.canonical(e) + b"\n" for e in records)
        self.write("launch.json", core.canonical(self.launch))
        self.write("stdout", lines(self.stdout))
        self.write("rpc.jsonl", lines(self.rpc))
        self.write(self.relative, lines(self.rollout))
        self.seal = dict(launch_sha256=core.digest(self.launch), returncode=0, rpc_sha256=core.digest(lines(self.rpc)), rollout_sha256=core.digest(lines(self.rollout)))
        self.write("closed.json", core.canonical(self.seal))

    def project(self):
        return metadata.project(self.job, "R", self.source, os.getuid(), os.getgid(), self.pin, self.monitor)

    def test_closed_before_observer_single_turn_and_exact_consumer(self):
        self.save()
        doc = self.project()
        expected = dict(model=self.ctx["model"], effort=self.ctx["effort"], turn_id=self.ctx["turn_id"],
                        event_sha256=core.digest(core.canonical(self.rollout[1]) + b"\n"))
        self.assertEqual(doc["turn_contexts"], [expected])
        self.assertEqual(doc["rollout_sha256"], self.seal["rollout_sha256"])
        metadata.publish(self.result, "R", doc)
        metadata.publish(self.result, "R", doc)
        with self.assertRaises(core.Blocked):
            metadata.publish(self.result, "R", dict(doc, invocation_id="old"))
        self.write("started", core.canonical(dict(invocation_id=doc["invocation_id"])))
        with patch.object(evidence, "trusted_codex_metadata", return_value=doc):
            proof, report = evidence.attested_codex_result(self.run, self.marker)
            self.assertEqual((proof["server_attestation"], report), ("absent", "example report"))
            self.assertEqual(proof["stdout_sha256"], core.digest((self.run / "stdout").read_bytes()))
            self.write("started", core.canonical(dict(invocation_id="other")))
            self.assertEqual(evidence.attested_codex_result(self.run, self.marker)[1], report)
            self.marker["systemd_invocation_id"] = "2"*32
            with self.assertRaises(core.Blocked):
                evidence.attested_codex_result(self.run, self.marker)
            self.write("started", core.canonical(dict(invocation_id=doc["invocation_id"])))
            self.marker["systemd_invocation_id"] = "1"*32
            self.stdout[2]["item"]["text"] = "forged"
            self.save()
            with self.assertRaises(core.Blocked):
                evidence.attested_codex_result(self.run, self.marker)

    def test_consumer_rejects_malformed_projection_and_cross_run_reuse(self):
        doc = self.project()
        self.write("started", core.canonical(dict(invocation_id=doc["invocation_id"])))
        ctx = doc["turn_contexts"][0]
        for changes in (dict(run_id="old"), dict(job_sha256="a"*64), dict(thread_id="another"),
                        dict(turn_contexts=[]), dict(turn_contexts=[ctx, ctx]),
                        dict(turn_contexts=[dict(ctx, effort="medium")]), dict(stdout_sha256="a"*64),
                        dict(rollout_sha256="short"), dict(extra="unknown")):
            with self.subTest(changes=changes), patch.object(evidence, "trusted_codex_metadata", return_value=dict(doc, **changes)):
                with self.assertRaises(core.Blocked):
                    evidence.attested_codex_result(self.run, self.marker)
        self.write("closed.json", b" " * 16385)
        with self.assertRaises(core.Blocked):
            self.project()

    def test_worker_self_report_never_substitutes_for_service(self):
        self.write("proof.json", core.canonical(self.project()))
        with patch.object(metadata, "check_root", side_effect=FileNotFoundError):
            with self.assertRaises(metadata.Pending):
                evidence.attested_codex_result(self.run, self.marker)

    def test_wrong_owner_links_and_unclosed_source(self):
        with self.assertRaises(core.Blocked):
            metadata.project(self.job, "R", self.source, os.getuid()+1, os.getgid(), self.pin, self.monitor)
        path = self.run / self.relative
        copy = self.root / "worker-copy"
        path.rename(copy)
        path.symlink_to(copy)
        with self.assertRaises(core.Blocked):
            self.project()
        path.unlink()
        os.link(copy, path)
        with self.assertRaises(core.Blocked):
            self.project()
        (self.run / "closed.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.project()

    def test_streams_changed_after_close_and_truncated_frame(self):
        for name in ("rpc.jsonl", self.relative):
            with self.subTest(name=name):
                self.save()
                with (self.run / name).open("ab") as stream:
                    stream.write(b'{"type":"extra"}\n')
                with self.assertRaises(core.Blocked):
                    self.project()
        self.save()
        path = self.run / self.relative
        self.write(self.relative, path.read_bytes().rstrip(b"\n"))
        self.seal["rollout_sha256"] = core.digest(path.read_bytes())
        self.write("closed.json", core.canonical(self.seal))
        with self.assertRaises(core.Blocked):
            self.project()

    def test_mismatch_and_absent_turn(self):
        for field in ("job_sha256", "executable_sha256", "stdin_sha256", "argv_sha256", "run_id"):
            with self.subTest(field=field), patch.dict(self.launch, {field: "different"}):
                self.save()
                with self.assertRaises(core.Blocked):
                    self.project()
        for event, changes in [(self.ctx, {"effort":"medium"}), (self.ctx, {"turn_id":"other"}),
                               (self.rollout[0], {"timestamp":"2020-01-01T00:00:00Z"}),
                               (self.rollout[0]["payload"], {"id":"other"}),
                               (self.rpc[-1], {"method":"turn/failed"})]:
            with patch.dict(event, changes):
                self.save()
                with self.assertRaises(core.Blocked):
                    self.project()
        self.rollout.append(self.rollout[-1])
        self.save()
        with self.assertRaises(core.Blocked):
            self.project()
        self.rollout = self.rollout[:1]
        self.stdout[2]["item"]["text"] = json.dumps(dict(type="turn_context", payload=self.ctx))
        self.save()
        with self.assertRaises(core.Blocked):
            self.project()

    def test_monitor_origin_and_job_are_independent(self):
        for key in self.monitor:
            for replacement in (None, "other"):
                env = self.monitor.copy()
                if replacement is None:
                    del env[key]
                else:
                    env[key] = replacement
                with self.subTest(key=key, replacement=replacement), self.assertRaises(core.Blocked):
                    metadata.project(self.job, "R", self.source, os.getuid(), os.getgid(), self.pin, env)
        for changes in (dict(MONITOR_INVOCATION_ID="2"*32), dict(MONITOR_SERVICE_RESULT="exit-code"),
                        dict(MONITOR_UNIT="sz-wf01-metadata@R.service"), dict(MONITOR_UNIT="sz-wf01-codex@S.service")):
            with patch.dict(self.monitor, changes), self.assertRaises(core.Blocked):
                self.project()
        with patch.dict(self.monitor, INVOCATION_ID="2"*32):
            self.assertEqual(self.project()["invocation_id"], "1"*32)

    def test_synthetic_rpc_is_not_a_completed_profile(self):
        self.rpc = [
            {"id": 8, "result": {"thread": {"id": "example"}, "model": self.ctx["model"], "reasoningEffort": "high"}},
            {"id": 9, "method": "turn/start", "params": {"threadId": "example", "effort": "high", "model": self.ctx["model"]}},
            {"method": "turn/completed", "params": {"threadId": "example", "turn": {"id": "test-turn", "status": "completed"}}},
        ]
        self.save()
        with self.assertRaises(core.Blocked):
            self.project()

    def test_projection_reader_filesystem_checks(self):
        from types import SimpleNamespace
        uid, gid = os.getuid(), os.getgid()
        path = self.result / "R.json"
        def who(name):
            return SimpleNamespace(pw_uid=uid + (name == "meta" and wrong_uid),
                                   pw_gid=gid + (name == "ctl" and wrong_gid))
        with (patch.object(metadata, "RESULTS", self.result), patch.object(metadata, "check_root"),
              patch.object(metadata, "identity", who)):
            def read():
                return evidence.trusted_codex_metadata(self.marker)
            wrong_uid = wrong_gid = False
            metadata.publish(self.result, "R", self.project())
            self.assertEqual(read(), self.project())
            for wrong_uid, wrong_gid in ((True, False), (False, True)):
                with self.assertRaises(core.Blocked):
                    read()
            wrong_uid = wrong_gid = False
            path.write_bytes(b" "*16385)
            with self.assertRaises(core.Blocked):
                read()
            path.write_bytes(b"{}")
            actual_lstat = Path.lstat
            def writable_by_group(entry):
                st = actual_lstat(entry)
                if entry == path:
                    return os.stat_result((st.st_mode | 0o020, *st[1:]))
                return st
            with patch.object(Path, "lstat", writable_by_group), self.assertRaises(core.Blocked):
                read()
            path.unlink()
            path.symlink_to(self.run / "closed.json")
            with self.assertRaises(core.Blocked):
                read()
            path.unlink()
            os.link(self.run / "closed.json", path)
            with self.assertRaises(core.Blocked):
                read()

    def test_exact_unit_and_identity_declarations(self):
        release = metadata.RELEASE
        unit = (release/"systemd/sz-wf01-metadata@.service").read_text().splitlines()
        for line in ("User=sz-wf01-meta", "Type=oneshot", "PrivateNetwork=yes", "CapabilityBoundingSet=",
                     "LoadCredential=job.json:/var/lib/sz-wf01/spool/codex/%i/job.json",
                     "ExecStart=/usr/bin/python3 -EsB -m wf01.metadata %i",
                     "ReadWritePaths=/var/lib/sz-wf01/attestations", "Restart=no"):
            self.assertIn(line, unit)
        tmpfiles = (release/"deploy/tmpfiles.d/sz-wf01.conf").read_text().splitlines()
        self.assertIn("d /var/lib/sz-wf01/native-stream 2750 sz-wf01-client sz-wf01-meta -", tmpfiles)
        self.assertIn("d /var/lib/sz-wf01/attestations 2750 sz-wf01-meta sz-wf01-ctl -", tmpfiles)
        self.assertIn("OnSuccess=sz-wf01-metadata@%i.service",
                      (release/"systemd/sz-wf01-codex@.service").read_text().splitlines())
        self.assertNotIn("metadata@", (release/"deploy/polkit/50-sz-wf01.rules").read_text())
        for unit_name in ("sz-wf01-claude@.service", "sz-wf01-controller.service"):
            props = (release/"systemd"/unit_name).read_text().splitlines()
            hidden = {path for line in props if line.startswith("InaccessiblePaths=")
                      for path in line.split("=", 1)[1].split()}
            self.assertIn(str(metadata.SOURCE), hidden)
        codex = (release/"systemd/sz-wf01-codex@.service").read_text()
        self.assertIn("User=sz-wf01-client", codex)
        self.assertIn(str(metadata.SOURCE), codex.split("ReadWritePaths=")[1].split())



class PublicationRace(Lab):
    def test_post_exit_grace_survives_restart_without_launch(self):
        from test_workflow import registration
        self.add()
        reg = self.registration()
        reg.update(codex_model="gpt-6.2-astra", allowed_paths=["docs/example.md"])
        with self.store.locked() as state:
            state["tasks"]["t_one"].update(author_session="fixture-author", registration=reg, registration_sha=core.digest(reg), stage="draft",
                                           code_sha256=None, rework_count=0)
        m = coordinator.prepare_dev_run(self.store, "t_one", "R", self.pol, self.cfg)
        with self.store.locked() as state:
            state["runs"]["R"]["systemd_invocation_id"] = m["systemd_invocation_id"] = "a"*32
        directory = self.streams(m, [])
        record = supervisor.read_record(directory, "exit.json")
        with patch.object(evidence, "trusted_codex_metadata", side_effect=metadata.Pending("model_not_evidenced")):
            for now in (100, 219, 220):
                def manager(action, unit):
                    self.assertEqual(action, "show")
                    return self.manager_info(unit)
                controller = Controller(self.cfg, clock=lambda: now, unit=manager)
                with patch.object(adapters, "installed_scope", side_effect=core.Blocked("test scope")):
                    controller.finish_exit(m, directory, record, {})
                    controller.dispatch()
                state = self.state()
                self.assertEqual(state["runs"]["R"]["waiting_for_projection_at"], 100)
                if now < 220:
                    self.assertEqual(state["active"], ["t_one", "R"])
                else:
                    self.assertIsNone(state["active"])
                    self.assertEqual(state["tasks"]["t_one"]["stage"], "owner_decision")


class ManagerReadback(Lab):
    def test_new_invocation_never_receives_old_stop(self):
        ctl = Controller(self.cfg, unit=lambda *args: self.fail("unexpected stop"))
        marker = dict(role="codex_dev", unit="sz-wf01-codex@R.service", systemd_invocation_id="1"*32)
        for info in (dict(ActiveState="active", Id=marker["unit"], InvocationID="2"*32),
                     dict(ActiveState="active", Id="other", InvocationID="1"*32)):
            with patch.object(ctl, "uncertain") as uncertain:
                ctl.stop(marker, self.root, info)
                uncertain.assert_called_once()

    def test_only_exact_manager_unit_after_ack_can_bind_job(self):
        for info, expected in (({"Id":"other", "InvocationID":"a"*32}, None),
                               ({"InvocationID":"a"*32}, None),
                               ({"Id":"same", "InvocationID":"0"*32}, None),
                               ({"Id":"same", "InvocationID":"bad"}, None),
                               ({"Id":"same", "InvocationID":"a"*32}, "a"*32)):
            with self.subTest(info=info):
                tid = "t_trial" + str(len(self.state()["tasks"]))
                self.add(tid)
                reg = self.registration(tid)
                reg.update(allowed_paths=["docs/example.md"], codex_model="gpt-6.2-astra")
                with self.store.locked() as state:
                    state["tasks"][tid].update(author_session="fixture-author", registration=reg, registration_sha=core.digest(reg),
                                               stage="draft", code_sha256=None, rework_count=0)
                calls = []
                def unit(action, name):
                    calls.append((action, name))
                    return dict(info, Id=name) if info.get("Id") == "same" else info
                Controller(self.cfg, unit=unit).dispatch()
                with self.store.locked() as state:
                    rid = state["active"][1]
                    m = state["runs"][rid]
                    self.assertEqual(m.get("systemd_invocation_id"), expected)
                    self.assertEqual(calls, [("start", m["unit"]), ("show", m["unit"])])
                    directory = self.streams(m, [])
                    record = supervisor.read_record(directory, "exit.json")
                    if expected:
                        supervisor.verify_exit(m, directory, record)
                    else:
                        with self.assertRaises(core.Blocked):
                            supervisor.verify_exit(m, directory, record)
                    m["status"] = "exited"
                    state["tasks"][tid]["stage"] = "owner_decision"
                    state["active"] = None

import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from permanent_fixture import Lab
from wf01 import baseline, bridge, broker, coordinator, core, evidence


class ProductStage(Lab):
    def stage(self, real=False):
        profile = baseline.load_profile("product" if real else "synthetic")
        tid, rid = "t_stage", "R-fixture"
        reg = self.registration(tid)
        self.cfg["slice"] = profile
        self.cfg["profiles"]["tests"].update(command=profile["command"], required_tests=profile["required_tests"])
        self.pol.update(base_commit=profile["baseline"], allowed_path_prefixes=profile["writable"],
                        profiles_sha256=core.digest(self.cfg["profiles"]))
        self.cfg["profiles_sha256"] = self.pol["profiles_sha256"]
        self.add(tid)
        reg.update(input_version=profile["baseline"], allowed_paths=profile["writable"], branch="wf01/" + tid,
                   requirements="Check the HTTP fallback" if real else "Check line total")
        reg["spec_sha256"] = core.digest(reg["requirements"].encode())
        reg["acceptance_criteria"] = ["SEO fallback retains HTTP 503"] if real else ["Line total is correct"]
        directory = Path(self.cfg["snapshots"])/tid/rid
        source = Path(os.environ["WF01_PRODUCT_SLICE"]) if real else baseline.RELEASE/"fixtures/synthetic"
        for path, spec in profile["files"].items():
            data = core.read_relative(source, path)
            self.assertEqual((core.digest(data), len(data)), (spec["sha256"], spec["size"]))
            target = directory / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        if real:
            self.assertEqual(core.snapshot(directory, list(profile["files"]))[0],
                             "14b988f7b11b353c9f47a1722a8f49d0066e6c0d5598ded5b0b8d83352a9da72")
            path, = profile["writable"]
            original = core.read_relative(directory, path)
            (directory / path).write_bytes(b"# offline review fixture\n" + original)
            self.enterContext(patch.object(baseline, "git", return_value=original))
        code, _ = core.snapshot(directory, profile["writable"])
        full, _ = core.snapshot(directory, list(profile["files"]))
        with self.store.locked() as state:
            state["policy"] = self.pol
            task = state["tasks"][tid]
            task["versions"][-1]["request"].update(allowed_paths=profile["writable"], dependencies=profile["required_tests"])
            task.update(registration=reg, stage="development_finished", run_id=rid, frozen_path=str(directory),
                        full_tree_sha256=full, frozen_paths=sorted(profile["files"]), changed_files=profile["writable"],
                        code_sha256=code, registration_sha=core.digest(reg))
        def fake_container(argv, timeout):
            self.assertIn("--network=none", argv)
            return SimpleNamespace(returncode=0, stdout="", stderr="Ran 2 tests in 0s\nOK\n")
        coordinator.run_test_stage(self.store, tid, lambda req: broker.execute(self.cfg, req, runner=fake_container), self.cfg)
        with self.store.locked() as state:
            task = state["tasks"][tid]
            prompt = coordinator.prompt_for(task, "claude_review", profile, self.cfg["mirror"])
            if real:
                self.assertIn(b"+# offline review fixture", prompt)
            self.assertLess(len(prompt), 1700)
            coordinator.complete_review_run(state, dict(task_id=tid), dict(session_id="fixture-review",
                model="fixture", model_evidence="synthetic", report=json.dumps(dict(
                    verdict="PASS", reason="Synthetic stage fixture", confirmed_defects=[]))))
        return tid, profile

    def test_real_slice_product_request(self):
        if "WF01_PRODUCT_SLICE" not in os.environ:
            self.skipTest("supply the verified two-blob offline slice")
        tid, profile = self.stage(True)
        req = coordinator.build_product_request(self.store, tid, self.cfg)
        wire = core.canonical(req)
        state = self.state()
        task = state["tasks"][tid]
        self.assertEqual(req["evidence"]["full_tree_sha256"],
                         core.snapshot(task["frozen_path"], task["frozen_paths"])[0])
        self.assertEqual(req["evidence"]["files"][0]["excerpt"], "\n".join(profile["excerpt_lines"]["frontend/nginx.conf"]))
        event = state["outbox"][req["message_id"]]
        self.assertEqual((wire, event["status"], event["attempts"]), (event["body"].encode(), "pending", 0))
        self.assertLessEqual(len(wire), 6000)
        print(wire.decode())

    def test_final_scan_and_outbox_body(self):
        tid, _ = self.stage()
        with self.store.locked() as state:
            state["tasks"][tid]["technical"]["model_evidence"] = "reader@example.invalid"
        with self.assertRaisesRegex(core.Blocked, "sanitizer: email"):
            coordinator.build_product_request(self.store, tid, self.cfg)
        with self.store.locked() as state:
            self.assertFalse(any(ev["kind"] == "issue_product_request" for ev in state["outbox"].values()))
            state["tasks"][tid]["technical"]["model_evidence"] = "synthetic"
        req = coordinator.build_product_request(self.store, tid, self.cfg)
        with self.store.locked() as state:
            event = state["outbox"][req["message_id"]]
            state["outbox"] = {req["message_id"]: event}
            event["body"] = event["body"].replace("synthetic", "forged")
        with self.assertRaisesRegex(core.Blocked, "sanitizer: credential"):
            evidence.check_product_payload(dict(req, requirements="password\n=sample"), self.state()["tasks"][tid])
        with self.assertRaisesRegex(core.Blocked, "sanitizer: hex"):
            evidence.check_product_payload(dict(req, requirements=req["code_sha256"]), self.state()["tasks"][tid])
        send = []
        bridge.flush_issue(self.store.directory, comments=[], reply=send.append, cfg=self.cfg)
        self.assertEqual(send, [])
        with self.store.locked() as state:
            self.assertEqual(state["outbox"][req["message_id"]]["attempts"], 0)
            state["outbox"][req["message_id"]]["body"] = core.canonical(req).decode()
        bridge.flush_issue(self.store.directory, comments=[], reply=send.append, cfg=self.cfg)
        self.assertEqual(send, [core.canonical(req).decode()])

    def test_malformed_test_results(self):
        request = dict(snapshot_id="t/R", profile_id="tests", attempt_id="1")
        good = dict(request=request, status="PASS", exit_code=0, full_tree_sha256="b"*64,
                    output_sha256="a"*64, summary="Ran 2 tests")
        profile = baseline.load_profile("product")
        evidence.check_test_result(good, request, profile)
        for changes in (dict(summary="2 passed\nraw"), dict(exit_code=False), dict(output_sha256="x"*64),
                        dict(extra="data"), dict(summary="1 passed"), dict(request=dict(request, attempt_id="2")),
                        dict(summary="0 passed"), dict(exit_code=1), dict(status="FAIL")):
            with self.subTest(changes=changes), self.assertRaises(core.Blocked):
                evidence.check_test_result(dict(good, **changes), request, profile)

    def test_missing_slice_before_every_boundary(self):
        from wf01 import policy
        tid, _ = self.stage()
        del self.cfg["slice"]
        self.add("t_spec")
        with self.assertRaisesRegex(core.Blocked, "slice"):
            coordinator.prepare_spec_run(self.store, "t_spec", "R2", self.pol, self.cfg)
        with self.assertRaisesRegex(core.Blocked, "slice"):
            coordinator.build_product_request(self.store, tid, self.cfg)
        with self.store.locked() as state:
            state["tasks"][tid]["stage"] = "development_finished"
        with self.assertRaisesRegex(core.Blocked, "slice"):
            coordinator.run_test_stage(self.store, tid, lambda req: self.fail("broker reached"), self.cfg)
        state = self.state()
        state["policy"] = None
        with patch.object(policy, "verify_signature"), self.assertRaisesRegex(core.Blocked, "slice"):
            policy.install_policy(state, self.pol, dict(self.cfg, owner_pub="fixture"))


class SubscriptionArtifacts(Lab):
    def test_exact_destinations_and_private_socket(self):
        release = baseline.RELEASE
        config = release / "deploy/claude"
        hosts = dict(line.split() for line in (config / "hosts").read_text().splitlines())
        self.assertEqual(hosts, {"192.0.2.1": "api.anthropic.com", "192.0.2.2": "platform.claude.com"})
        sock = "/run/sz-wf01-claude-egress.sock"
        self.assertEqual((config / "ip2unix.rules").read_text().splitlines(),
                         [*(f"out,tcp,addr={ip},port=443,path={sock}" for ip in hosts), "out,reject", "in,reject"])
        rules = [line.strip() for line in (config / "haproxy.cfg").read_text().splitlines()]
        self.assertEqual([line for line in rules if line.startswith("bind ")], ["bind fd@3"])
        self.assertEqual(set(line.split()[-1] for line in rules if "req.ssl_sni" in line), set(hosts.values()))
        self.assertEqual([line for line in rules if line.startswith("server ")],
                         ['server origin "${WF01_API_V4}:443"', 'server origin "${WF01_OAUTH_V4}:443"'])
        self.assertIn("tcp-request content reject if WAIT_END", rules)
        self.assertFalse(any(line.startswith("default_backend ") for line in rules))
        unit = (release/"systemd/sz-wf01-claude@.service").read_text().splitlines()
        for prop in ("PrivateNetwork=yes", "IPAddressDeny=any", "TemporaryFileSystem=/run:ro",
                     "BindReadOnlyPaths=" + sock, "CapabilityBoundingSet=", "SocketBindDeny=any"):
            self.assertIn(prop, unit)
        self.assertFalse(any(p.startswith("IPAddressAllow=") for p in unit))
        socket_unit = (release/"systemd/sz-wf01-claude-egress.socket").read_text().splitlines()
        self.assertEqual([p for p in socket_unit if p.startswith("Listen")], ["ListenStream=" + sock])
        self.assertIn("SocketGroup=sz-wf01-claude", socket_unit)
        self.assertIn("SocketMode=0660", socket_unit)
        relay = (release/"systemd/sz-wf01-claude-egress.service").read_text().splitlines()
        for prop in ("User=sz-wf01-egress", "IPAddressDeny=any", "SocketBindDeny=any", "CapabilityBoundingSet="):
            self.assertIn(prop, relay)

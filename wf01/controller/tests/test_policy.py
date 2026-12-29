from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from permanent_fixture import Lab
from wf01 import cli, core, policy


class Policy(Lab):
    def test_signature_scope_rotation_and_replay(self):
        state = self.state()
        state["policy"] = None
        cfg = dict(self.cfg,owner_pub="synthetic-verifier")
        with patch.object(policy,"verify_signature",side_effect=core.Blocked("invalid signature")):
            with self.assertRaises(core.Blocked):
                policy.install_policy(state,self.pol,cfg)
        with patch.object(policy,"verify_signature"):
            policy.install_policy(state,self.pol,cfg)
            with self.assertRaisesRegex(core.Blocked,"replay"):
                policy.install_policy(state,self.pol,cfg)
            for args in [dict(actions=["deploy"]),dict(expires_at="2099-12-01T01:00:00+00:00")]:
                with self.assertRaises(core.Blocked):
                    policy.verify_policy(dict(self.pol,**args),"fake")
            revoke = dict(self.pol,nonce="new_nonce_12345678",protocol="sz-policy-revoke-v1",
                          policy_sha256=core.digest(self.pol),expires_at=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat())
            policy.install_policy(state,revoke,cfg)
            self.assertTrue(state["policy_revoked"])
        with self.assertRaises(core.Blocked):
            policy.allowed(["docs_suffix/x"],self.pol)
        with self.assertRaisesRegex(core.Blocked,"controller-owned"):
            cli.main(["authorize","task","document","caller-supplied-key"])

    def test_owner_receipt_once(self):
        self.add()
        state = self.state()
        task = state["tasks"]["t_one"]
        task["stage"] = "owner_decision"
        doc = dict(protocol="sz-owner-v1",task_id="t_one",run_id=None,command="decision",
                   args={"verdict":"accepted","reason":"synthetic"},nonce="synthetic_nonce_0002",signature="synthetic",
                   expires_at=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat())
        with patch.object(policy,"verify_signature"):
            core.record_owner_command(state,policy.verify_owner_command(doc,"fake"))
        with self.assertRaisesRegex(core.Blocked,"replay"):
            core.record_owner_command(state,doc)
        self.assertEqual(task["owner"]["verdict"],"accepted")

    def test_stop_relaunch_new_marker_and_stale_commands(self):
        from wf01 import coordinator
        from wf01.controller import Controller
        self.add()
        old = coordinator.prepare_spec_run(self.store,"t_one","R1",self.pol,self.cfg)
        self.bind_manager(old)
        self.streams(old,[])
        args = dict(task_id="t_one",run_id="R1",args={},command="stop",nonce="synthetic_nonce_0003")
        with self.store.locked() as state:
            core.record_owner_command(state,args)
        calls = []
        def unit(action,name):
            calls.append(action)
            return self.manager_info(name)
        ctl = Controller(self.cfg,unit=unit)
        ctl.tick()
        self.assertEqual(self.state()["runs"]["R1"]["status"],"stopped_by_owner")
        self.assertNotIn("start",calls)
        with self.store.locked() as state:
            core.record_owner_command(state,dict(args,command="relaunch",nonce="synthetic_nonce_0004"))
        with self.assertRaises(core.Blocked):
            coordinator.prepare_spec_run(self.store,"t_one","R1",self.pol,self.cfg)
        new = coordinator.prepare_spec_run(self.store,"t_one","R2",self.pol,self.cfg)
        self.assertEqual(new["prompt_sha256"],old["prompt_sha256"])
        with self.store.locked() as state, self.assertRaises(core.Blocked):
            core.record_owner_command(state,dict(args,nonce="synthetic_nonce_0005"))

    def test_authored_scope_and_expiry_fail_closed(self):
        from wf01 import coordinator
        import json
        self.add()
        m = coordinator.prepare_spec_run(self.store,"t_one","R",self.pol,self.cfg)
        data = dict(requirements="x",allowed_paths=["outside"],required_tests=["t.py"],
                    acceptance_criteria=["works"],rationale="synthetic", dev_profile=dict(model="fixture-model", effort="high"))
        with self.store.locked() as state, self.assertRaisesRegex(core.Blocked,"outside signed"):
            coordinator.complete_spec_run(state,m,dict(session_id="unique",report=json.dumps(data)),self.cfg)
        with self.store.locked() as state:
            state["policy_revoked"] = True
            with self.assertRaises(core.Blocked):
                core.admit(state,"t_one",self.pol,"develop")
            self.assertEqual(state["active"],["t_one","R"])

    def test_signed_bytes_pass_through_common_verifier(self):
        import base64
        from pathlib import Path
        from types import SimpleNamespace
        fixture = self.root/"synthetic-verifier-input"
        fixture.write_text("test double")
        doc = dict(self.pol,signature=base64.b64encode(b"x"*64).decode())
        calls = []
        def check(argv,**kw):
            calls.append(argv[:5])
            self.assertEqual(kw["timeout"],10)
            msg = Path(argv[argv.index("-in")+1]).read_bytes()
            self.assertEqual(msg,core.canonical({k:v for k,v in doc.items() if k != "signature"}))
            return SimpleNamespace(returncode=0)
        policy.verify_policy(doc,fixture,verifier=check)
        self.assertEqual(len(calls),1)
        with self.assertRaisesRegex(core.Blocked,"invalid approval signature"):
            policy.verify_policy(doc,fixture,verifier=lambda *a,**kw: SimpleNamespace(returncode=1))

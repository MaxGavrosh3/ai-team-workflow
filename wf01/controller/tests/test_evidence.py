import json
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from permanent_fixture import Lab, ROOT
from wf01 import core, evidence


class Evidence(Lab):
    def test_worker_owned_codex_evidence_is_ineligible(self):
        with self.assertRaisesRegex(core.Blocked, "independent client projection"):
            evidence.codex_model_proof(self.root/"stdout", self.root, {}, self.cfg["profiles"]["codex_main"])

    def test_claude_and_sanitizer(self):
        p = self.root/"stdout"
        profile = self.cfg["profiles"]["claude_review"]
        init = dict(type="system",subtype="init",session_id="unique",model=profile["model"])
        end = dict(type="result",result="ok",is_error=False,modelUsage={profile["model"]:{"outputTokens":1}})
        p.write_text(json.dumps(init)+"\n"+json.dumps(end))
        self.assertEqual(evidence.claude_model_proof(p,profile)["effort"],"not_evidenced")
        end["modelUsage"]["other"] = {"outputTokens":2}
        p.write_text(json.dumps(init)+"\n"+json.dumps(end))
        with self.assertRaises(core.Blocked):
            evidence.claude_model_proof(p,profile)
        for text in ["password=synthetic","f"*64,"abcdefG/"*9,"example@example.invalid","+1 (555) 1234567","123-456-789 01"]:
            with self.subTest(text=text), self.assertRaises(core.Blocked):
                evidence.sanitize(text)

    def test_compact_evidence_rejects_overflow_and_tree_tamper(self):
        names = ["file"+str(i) for i in range(80)]
        folder = self.root/"frozen"
        folder.mkdir()
        for name in names:
            (folder/name).write_text("bounded excerpt. "*16)
        self.set_slice(names)
        (folder/"t.py").write_text("pass")
        sha,_ = core.snapshot(folder,names)
        full,_ = core.snapshot(folder,[*names, "t.py"])
        task = dict(frozen_paths=[*names, "t.py"],changed_files=names,code_sha256=sha,full_tree_sha256=full,
                    run_id="R", registration={"task_id":"T"}, test_attempts={"R":["1"]},
                    tests=dict(snapshot_sha256=sha, full_tree_sha256=full,request=dict(snapshot_id="T/R",profile_id="tests",attempt_id="1"),status="PASS",summary="1 passed",output_sha256="b"*64,exit_code=0),
                    technical=dict(snapshot_sha256=sha,full_tree_sha256=full,session_id="unique",verdict="PASS",model_evidence="synthetic"))
        with self.assertRaisesRegex(core.Blocked,"compact limit"):
            evidence.product_evidence(task,folder,self.cfg["slice"])
        (folder/"added").write_text("extra")
        with self.assertRaisesRegex(core.Blocked,"file set"):
            evidence.product_evidence(task,folder,self.cfg["slice"])

    def test_codex_worker_refuses_unprotected_cli_before_spawn(self):
        import sys
        from test_workflow import registration
        from wf01 import coordinator,worker
        from wf01.config import file_sha
        self.add()
        reg = self.registration()
        reg.update(codex_model="gpt-6.2-astra",allowed_paths=["docs/example.md"])
        with self.store.locked() as state:
            state["tasks"]["t_one"].update(registration=reg,registration_sha=core.digest(reg),stage="draft", author_session="fixture-author",
                                           code_sha256=None,rework_count=0)
        coordinator.prepare_dev_run(self.store,"t_one","R",self.pol,self.cfg)
        self.cfg["cli_pins"]["codex"] = dict(path=sys.executable,sha256=file_sha(sys.executable))
        spawn = self.denied_spawn
        self.assertEqual(worker.execute(self.cfg,"codex","R",invocation="a"*32,popen=spawn),74)
        _,directory = worker.run_paths(self.cfg,"codex","R")
        self.assertIn("installed tool namespace, capture and private FD isolation unverified", json.loads((directory/"exit.json").read_bytes())["reason"])
        self.assertEqual(worker.execute(self.cfg,"codex","R",invocation="b"*32,popen=spawn),75)
        self.assertFalse((directory/"proof.json").exists())
        self.assertFalse((directory/"stdout").exists())

    def denied_spawn(self, *_args, **_kwargs):
        self.fail("worker launched Codex without protected channel")

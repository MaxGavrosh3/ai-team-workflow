import json
from pathlib import Path
from unittest.mock import patch
from permanent_fixture import Lab
from wf01 import adapters, bridge, core, evidence, supervisor
from wf01.controller import Controller,singleton
from wf01.worker import run_paths


class Routes(Lab):
    def drive(self, verdicts):
        self.add()
        started, tested = [], []
        attestations = {}
        now = [1800000000]
        def unit(action,name):
            if action == "start":
                rid = name.split("@")[1].removesuffix(".service")
                marker = self.state()["runs"][rid]
                self.assertEqual(marker["status"],"launching")
                spool,_ = run_paths(self.cfg,marker["role"],rid)
                self.assertTrue((spool/"job.json").exists())
                started.append(marker["role"])
                task = self.state()["tasks"]["t_one"]
                role = marker["role"]
                if role == "claude_spec":
                    self.claude(marker,dict(requirements="Implement change",acceptance_criteria=["works"],
                                           allowed_paths=["docs/example.md"],required_tests=["t.py"],rationale="Synthetic",
                                           dev_profile=dict(model="gpt-6.2-astra", effort="high")))
                elif role == "workspace_prepare":
                    work = Path(task["registration"]["dev_root"])
                    (work/"docs").mkdir(parents=True)
                    (work/"t.py").write_text("pass")
                    self.streams(marker,[])
                elif role == "codex_dev":
                    work = Path(task["registration"]["dev_root"])
                    (work/"docs/example.md").write_text("Synthetic edit "+rid[:8])
                    if task["rework_count"]:
                        self.assertIn(b"needs change",(spool/"prompt.txt").read_bytes())
                    msg = json.dumps(dict(status="done",blocker_kind=None,report="Synthetic report"))
                    events = [dict(type="thread.started",thread_id=rid),
                              dict(type="item.completed",item={"type":"agent_message","text":msg}),dict(type="turn.completed", turn_id="turn-1")]
                    directory = self.streams(marker,events)
                    proof = dict(thread_id=rid,model="gpt-6.2-astra",effort="high",reasoning="high",
                                 rollout_sha256="b"*64,model_evidence="client_rollout_turn_context",job_sha256=marker["job_sha256"])
                    turns = [dict(turn_id="turn-1", model="gpt-6.2-astra", effort="high", event_sha256="e"*64)]
                    attestations[rid] = dict(run_id=rid, invocation_id="a"*32, job_sha256=marker["job_sha256"], thread_id=rid,
                                             turn_contexts=turns, stdout_sha256=core.digest((directory/"stdout").read_bytes()),
                                             rollout_sha256="b"*64, rpc_sha256="c"*64)
                    proof["turn_ids"] = ["turn-1"]
                    (directory/"proof.json").write_bytes(core.canonical(proof))
                else:
                    verdict = verdicts[started.count("claude_review")-1]
                    defects = [] if verdict=="PASS" else [dict(path="docs/example.md",criterion="works",evidence="needs change")]
                    self.claude(marker,dict(verdict=verdict,reason="checked",confirmed_defects=defects))
            return self.manager_info(name)
        def scope(reg,mirror):
            sha,_ = core.snapshot(reg["dev_root"],reg["allowed_paths"])
            return sha, reg["allowed_paths"]
        def freeze(reg,directory,changed,**kwargs):
            import shutil
            shutil.copytree(reg["dev_root"],directory)
            paths = [*changed,"t.py"]
            return core.snapshot(directory,paths)[0],paths,[]
        def broker(req):
            directory = Path(self.cfg["snapshots"])/req["snapshot_id"]
            full,_ = core.snapshot(directory,["docs/example.md","t.py"])
            tested.append(req)
            return dict(status="PASS",request=req,full_tree_sha256=full,exit_code=0,summary="1 passed",output_sha256="c"*64)
        def observe(marker,directory,info,**kwargs):
            return supervisor.observe(marker,directory,info,proc=lambda _: (_ for _ in ()).throw(ProcessLookupError()),**kwargs)
        opts = dict(unit=unit,clock=lambda:now[0],observer=observe,test_broker=broker)
        ctl = Controller(self.cfg,**opts)
        ctl.startup()
        with (patch.object(adapters, "trusted_tree", return_value={}), patch.object(adapters, "installed_scope", scope),
              patch.object(adapters, "freeze_tree", freeze),
              patch.object(evidence, "trusted_codex_metadata", side_effect=lambda m: attestations[m["run_id"]])):
            for _ in range(25):
                ctl.tick()
                task = self.state()["tasks"]["t_one"]
                if task.get("request") or task["stage"]=="owner_decision":
                    break
            self.assertEqual(started,["claude_spec","workspace_prepare"]+["codex_dev","claude_review"]*len(verdicts))
            self.assertEqual(len(tested),len(verdicts))
            self.assertEqual(len(set(x["snapshot_id"] for x in tested)),len(tested))
            if verdicts[-1]=="PASS":
                self.assertTrue(task["request"])
                count=len(started)
                ctl = Controller(self.cfg,**opts)
                ctl.startup()
                for _ in range(3):
                    now[0]+=86400
                    ctl.tick()
                task=self.state()["tasks"]["t_one"]
                self.assertEqual(task["stage"],"product_review")
                self.assertIsNone(self.state()["active"])
                self.assertEqual(len(started),count)
                req=task["request"]
                reply=dict(protocol="sz-handoff-v1",sender="chatgpt",recipient="hermes",type="knowledge_draft",
                           message_id="SZ-PROD-"+req["message_id"],payload=json.dumps(dict(task_id="t_one",
                           code_sha256=task["code_sha256"],run_id=task["run_id"],verdict="PASS",reason="synthetic")))
                self.assertEqual(bridge.import_product_comments(self.store.directory,comments=[{"body":json.dumps(reply)}]),["t_one"])
            self.assertEqual(self.state()["tasks"]["t_one"]["stage"],"owner_decision")
            return task

    def test_product_wait_survives_restart(self):
        self.drive(["PASS"])

    def test_two_reworks_and_final_fail(self):
        self.assertEqual(self.drive(["FAIL","FAIL","FAIL"])["rework_count"],2)

    def test_fifo_busy_and_lock(self):
        self.add("t_first")
        self.add("t_second")
        calls = []
        ctl = Controller(self.cfg, unit=lambda action,name:calls.append(action) or dict(Id=name, InvocationID="a"*32))
        ctl.dispatch()
        ctl.dispatch()
        self.assertEqual(calls,["start","show"])
        self.assertEqual(self.state()["active"][0],"t_first")
        with singleton(self.store), self.assertRaises(BlockingIOError), singleton(self.store):
            self.fail("second lock acquired")

    def test_document_idea_and_review_without_codex(self):
        self.add(kind="idea")
        calls = []
        def unit(action,name):
            if action == "start":
                m = self.state()["runs"][name.split("@")[1].removesuffix(".service")]
                calls.append(m["role"])
                data = (dict(revised_text="Idea",alternatives=["A"],risks=["risk"],rationale="reason")
                        if m["role"]=="claude_idea" else dict(verdict="PASS",reason="reviewed",confirmed_defects=[]))
                self.claude(m,data)
            return self.manager_info(name)
        ctl = Controller(self.cfg,unit=unit)
        for _ in range(5):
            ctl.tick()
        task = self.state()["tasks"]["t_one"]
        self.assertEqual(task["request"]["result_stage"],"concept_draft")
        self.add("t_review",kind="review")
        for _ in range(2):
            ctl.tick()
        self.assertEqual(calls,["claude_idea","claude_review","claude_review"])
        self.assertEqual(self.state()["tasks"]["t_review"]["stage"],"owner_decision")

    def test_broker_restart_retries_only_the_frozen_snapshot(self):
        from wf01 import coordinator
        from test_workflow import registration
        self.add()
        reg = self.registration()
        reg["allowed_paths"] = ["docs/example.md"]
        rid = "R"
        directory = self.root/"snapshots"/"t_one"/rid
        directory.mkdir(parents=True)
        (directory/"docs").mkdir()
        (directory/"docs/example.md").write_text("same bytes")
        (directory/"t.py").write_text("pass")
        paths = ["docs/example.md", "t.py"]
        full,_ = core.snapshot(directory,paths)
        code,_ = core.snapshot(directory,reg["allowed_paths"])
        with self.store.locked() as state:
            state["tasks"]["t_one"].update(registration=reg,run_id=rid,stage="development_finished",code_sha256=code,
                frozen_path=str(directory),frozen_paths=paths,full_tree_sha256=full,changed_files=reg["allowed_paths"])
        calls = []
        def fake(req):
            calls.append(req)
            return dict(status="BLOCKED",request=req,reason="broker restart",full_tree_sha256=full)
        for _ in range(2):
            coordinator.run_test_stage(self.store,"t_one",fake,self.cfg)
        self.assertEqual([x["attempt_id"] for x in calls],["1","2"])
        self.assertEqual(len(set(x["snapshot_id"] for x in calls)),1)
        self.assertEqual(self.state()["tasks"]["t_one"]["stage"],"tests_blocked")
        reviews = []
        def unit(action, name):
            if action == "start":
                marker = self.state()["runs"][name.split("@")[1].removesuffix(".service")]
                reviews.append(marker["role"])
                self.claude(marker, dict(verdict="PASS", reason="reviewed", confirmed_defects=[]))
            return self.manager_info(name)
        ctl = Controller(self.cfg, unit=unit)
        for _ in range(3):
            ctl.tick()
        task = self.state()["tasks"]["t_one"]
        self.assertEqual((reviews, task["stage"], task["technical"]["verdict"]),
                         (["claude_review"], "owner_decision", "BLOCKED"))
        self.assertEqual(len(calls), 2)

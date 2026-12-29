import json
from types import SimpleNamespace
from permanent_fixture import Lab
from test_workflow import registration
from wf01 import coordinator,core


class Compatibility(Lab):
    def test_old_registration_and_injected_runner(self):
        reg = registration(self.root)
        sha = core.digest(reg)
        self.assertEqual(core.digest(core.validate_registration(reg)),sha)
        store = core.StateStore(self.root/"legacy")
        with store.locked() as s:
            core.register(s,reg,trusted=True)
        prompt = self.root/"prompt"
        prompt.write_text(reg["requirements"])
        declared = json.dumps(dict(status="done",blocker_kind=None,report="Synthetic"))
        lines = [dict(type="item.completed",item={"type":"agent_message","text":declared}),
                 dict(type="turn.completed",model="gpt-6-sol",reasoning_effort="medium")]
        def run(argv,prompt,**kwargs):
            self.assertNotIn("timeout",kwargs)
            return SimpleNamespace(returncode=0,stdout="\n".join(map(json.dumps,lines)))
        coordinator.coordinate_dev(store.directory,reg["task_id"],"R",reg,reg["codex_model"],prompt,
                                   run_codex=run,git_scope=lambda r:("1"*64,["code.py"]))
        with store.locked() as s:
            t = s["tasks"][reg["task_id"]]
            self.assertEqual(t["registration_sha"],sha)
            self.assertEqual((t["developer"]["model"],t["developer"]["reasoning"]),("gpt-6-sol","medium"))

    def test_installed_scope_uses_only_trusted_mirror(self):
        import hashlib
        from wf01 import adapters
        from unittest.mock import patch
        task = "t_dev"
        root = self.root/"workspaces"/task
        root.mkdir()
        repo = root.parent/(".git-"+task)
        admin = repo/"worktrees"/task
        admin.mkdir(parents=True)
        (root/".git").write_text("gitdir: "+str(admin))
        (repo/"refs/heads/wf01").mkdir(parents=True)
        (admin/"HEAD").write_text("ref: refs/heads/wf01/t_dev")
        (repo/"refs/heads/wf01/t_dev").write_text("b"*40)
        reg = dict(task_id=task,branch="wf01/t_dev",allowed_paths=["ok"],input_version="b"*40,dev_root=str(root))
        (root/"ok").write_text("new")
        with patch.object(adapters,"trusted_tree",return_value={}) as tree:
            self.assertEqual(adapters.installed_scope(reg,self.cfg["mirror"])[1],["ok"])
            tree.assert_called_with(reg,self.cfg["mirror"])
            (root/"outside").write_text("synthetic")
            with self.assertRaisesRegex(core.Blocked,"outside scope"):
                adapters.installed_scope(reg,self.cfg["mirror"])

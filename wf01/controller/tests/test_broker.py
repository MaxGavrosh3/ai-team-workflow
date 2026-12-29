import json
import subprocess
from types import SimpleNamespace
from permanent_fixture import Lab
from wf01 import broker, core, adapters


class Broker(Lab):
    def setUp(self):
        super().setUp()
        self.set_slice(["file.py"])

    def test_named_timeout_cleanup_and_cache(self):
        frozen = self.root/"snapshots"/"task"/"R"
        frozen.mkdir(parents=True)
        (frozen/"t.py").write_text("pass")
        (frozen/"file.py").write_text("edit")
        req = dict(snapshot_id="task/R",profile_id="tests",attempt_id="1")
        calls = []
        def run(argv,seconds):
            calls.append(argv)
            if argv[1] == "run":
                raise subprocess.TimeoutExpired(argv,seconds)
            return SimpleNamespace(returncode=0,stdout="",stderr="")
        result = broker.execute(self.cfg,req,runner=run)
        self.assertEqual(result["reason"],"test timeout")
        self.assertEqual(calls[0][:2]+calls[0][6:],adapters.docker_test_command(self.cfg["profiles"]["tests"],frozen))
        self.assertEqual(calls[1:],[["docker","kill","sz-wf01-R-1"],["docker","rm","-f","sz-wf01-R-1"]])
        self.assertEqual(broker.execute(self.cfg,req,runner=run),result)
        self.assertEqual(len(calls),3)
        for bad in ["../R","/absolute","task/../R"]:
            with self.assertRaises(core.Blocked):
                broker.execute(self.cfg,dict(req,snapshot_id=bad),runner=run)

    def test_restart_blocks_unfinished_attempt(self):
        path = self.root/"broker_state"/"sz-wf01-R-1.json"
        path.write_text('{"status":"running"}')
        calls = []
        def run(argv,seconds):
            calls.append(argv)
            return SimpleNamespace(returncode=0,stdout="sz-wf01-R-1\n" if argv[1]=="ps" else "",stderr="")
        broker.restart(self.cfg,runner=run)
        self.assertEqual([x[1] for x in calls],["ps","kill","rm"])
        self.assertEqual(json.loads(path.read_bytes())["reason"],"broker restart")

    def test_completed_attempt_requires_positive_test_count(self):
        for rid, output, status in [("R1","Ran 2 tests in 0.1s\nOK","PASS"),("R2","no evidence","BLOCKED")]:
            directory = self.root/"snapshots"/"task"/rid
            directory.mkdir(parents=True)
            (directory/"t.py").write_text("pass")
            (directory/"file.py").write_text("edit")
            req = dict(snapshot_id="task/"+rid, profile_id="tests", attempt_id="1")
            result = broker.execute(self.cfg,req,runner=lambda *_: SimpleNamespace(returncode=0,stdout=output,stderr=""))
            self.assertEqual(result["status"],status)
            self.assertEqual(result["output_sha256"],core.digest((output+"\n").encode()))

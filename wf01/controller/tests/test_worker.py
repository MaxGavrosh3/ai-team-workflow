import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from permanent_fixture import Lab
from wf01 import core, coordinator, worker
from wf01.config import file_sha


class WorkerTests(Lab):
    def test_child_reaped_while_sampling_has_no_zombie_heartbeat(self):
        from unittest.mock import Mock
        directory = self.root / "sample"
        directory.mkdir()
        prompt = self.root / "prompt"
        prompt.write_text("test")
        child = Mock(pid=999, returncode=0)
        child.poll.side_effect = [None, 0, 0]
        with (patch.object(worker, "identity", return_value={"start_ticks": 1}),
              patch.object(worker, "tree_stats", return_value=(0, 0, 0)),
              patch.object(worker, "proc_stat", return_value=("Z", 1, 0)) as stat):
            rc = worker.stream_child(["fixture"], self.root, {}, prompt, directory, {"boot_id": "boot"},
                                     self.cfg, lambda *args, **kwargs: child)
        stat.assert_called_once_with(child.pid)
        self.assertEqual(rc, 0)
        self.assertFalse((directory / "heartbeat.json").exists())

    def test_streams_marker_identity_and_refusal(self):
        self.add()
        rid = "R-one"
        marker = coordinator.prepare_spec_run(self.store,"t_one",rid,self.pol,self.cfg)
        spool, out = worker.run_paths(self.cfg,"claude",rid)
        self.cfg["cli_pins"]["claude"] = dict(path=sys.executable,sha256=file_sha(sys.executable))
        self.cfg["heartbeat_interval"] = .001
        calls = []
        testcase = self
        class Child:
            pid = os.getpid()
            returncode = 0
            def poll(self):
                if (out/"heartbeat.json").exists():
                    beat = json.loads((out/"heartbeat.json").read_bytes())
                    testcase.assertEqual(beat["stdout_bytes"], 5)
                    return 0
                return None
        def spawn(argv, **kwargs):
            calls.append(argv)
            self.assertEqual(argv[:5], ["/opt/sz-wf01/claude-egress/bin/ip2unix", "-f",
                             "/opt/sz-wf01/current/deploy/claude/ip2unix.rules", "--", sys.executable])
            self.assertEqual(argv[argv.index("--tools")+1], "")
            self.assertIn("--strict-mcp-config", argv)
            self.assertIn("--restricted", argv)
            self.assertEqual(kwargs["env"]["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"], "1")
            self.assertEqual(json.loads((out/"started").read_bytes())["job_sha256"],marker["job_sha256"])
            self.assertNotIn("SYNTHETIC_TRANSPORT",kwargs["env"])
            self.assertEqual(kwargs["env"]["PYTHONDONTWRITEBYTECODE"], "1")
            self.assertEqual(kwargs["stdin"].read(),(spool/"prompt.txt").read_bytes())
            kwargs["stdout"].write(b"first")
            kwargs["stderr"].write(b"second")
            return Child()
        with patch.dict(os.environ, {"SYNTHETIC_TRANSPORT":"fake"}), patch("os.fsync",wraps=os.fsync) as sync:
            self.assertEqual(worker.execute(self.cfg,"claude",rid,popen=spawn,invocation="a"*32),0)
            self.assertGreaterEqual(sync.call_count,7)
        exit_record = (out/"exit.json").read_bytes()
        self.assertEqual(json.loads(exit_record)["stderr_sha256"],core.digest(b"second"))
        self.assertEqual(worker.execute(self.cfg,"claude",rid,popen=spawn,invocation="b"*32),75)
        self.assertEqual((out/"exit.json").read_bytes(),exit_record)
        self.assertEqual(len(calls),1)
        child = json.loads((out/"child.json").read_bytes())
        self.assertEqual(child["launch_argv_sha256"], core.digest(calls[0]))
        self.assertEqual(child["job_sha256"], marker["job_sha256"])

    def test_tamper_before_spawn(self):
        self.add()
        coordinator.prepare_spec_run(self.store,"t_one","R",self.pol,self.cfg)
        spool,out = worker.run_paths(self.cfg,"claude","R")
        for path in (spool/"prompt.txt",spool/"job.json"):
            before = path.read_bytes()
            if path.suffix == ".json":
                job = json.loads(before)
                job["kind"] = "codex_exec"
                path.write_bytes(core.canonical(job))
            else:
                path.write_bytes(b"changed")
            with self.assertRaises(core.Blocked):
                worker.execute(self.cfg,"claude","R",invocation="a"*32)
            self.assertFalse((out/"started").exists())
            path.write_bytes(before)


class LocalProcessTest(unittest.TestCase):
    def test_partial_streams_visible_during_real_synthetic_child(self):
        import subprocess
        import tempfile
        import threading
        import time
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            out = root/"run"
            out.mkdir()
            prompt = root/"prompt"
            prompt.write_text("synthetic input")
            errors = []
            script = ("import sys,time,pathlib\nassert sys.stdin.read() == 'synthetic input'\n"
                      "print('partial',flush=True)\nprint('diagnostic',file=sys.stderr,flush=True)\n"
                      "while not pathlib.Path('continue').exists(): time.sleep(.01)\nprint('complete',flush=True)")
            argv = [sys.executable,"-I","-B","-c",script]
            fail_once = []
            def heartbeat(path,data,*args):
                if path.name=="heartbeat.json" and not fail_once:
                    fail_once.append(True)
                    raise OSError("synthetic heartbeat fault")
                return core.atomic_file(path,data,*args)
            def run():
                try:
                    worker.stream_child(argv,root,{"HOME":temp,"PATH":"/usr/bin:/bin"},prompt,out,
                                        {"boot_id":"synthetic"},{"heartbeat_interval":.01},subprocess.Popen)
                except Exception as exc:
                    errors.append(exc)
            with patch.object(worker,"atomic_file",heartbeat):
                thread = threading.Thread(target=run)
                thread.start()
                try:
                    # Test harness only. The worker has no deadline.
                    until = time.monotonic()+5
                    while time.monotonic()<until:
                        if (out/"heartbeat.json").exists() and (out/"stdout").read_text()=="partial\n":
                            break
                        time.sleep(.01)
                    self.assertTrue(thread.is_alive())
                    self.assertEqual((out/"stdout").read_text(),"partial\n")
                    self.assertEqual((out/"stderr").read_text(),"diagnostic\n")
                    self.assertTrue(fail_once)
                finally:
                    (root/"continue").touch()
                    thread.join(5)
                self.assertFalse(thread.is_alive())
                self.assertEqual(errors,[])
                self.assertEqual((out/"stdout").read_text(),"partial\ncomplete\n")

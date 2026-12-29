"""Explicit offline checks against frozen #36 evidence. Never print its contents."""
import io
import json
import subprocess
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

from wf01 import appserver, core, devrun, execjsonl, worker

REFS = Path(__file__).absolute().parents[2] / "refs"
SHA = "f2f9b944d197f4eb1e4c4b45e7499d3dbefb5ff85799b1ebb173dd273b103b1b"
PATH_SHA = "b636462fbcde19086bf829c1416d62deb568752761d64b72a00a843c0fb0a3c2"
JOB = dict(thread_id="01a26f66-07bf-7e40-a5c3-9a5660556215", returncode=0,
           cwd="/home/operator/.hermes/example/lab/wf01-final-permanent-02/permission-completion/astra-one",
           allowed_paths=["OPERATOR.md"])


class Offline(unittest.TestCase):
    def setUp(self):
        for target in ("subprocess.run", "subprocess.Popen", "socket.socket.connect"):
            self.enterContext(patch(target, side_effect=AssertionError("external call")))


class Evidence(Offline):
    @classmethod
    def setUpClass(cls):
        cls.raw = (REFS / "astra-id-events.jsonl").read_bytes()
        diff = (REFS / "paths.txt").read_bytes()
        if core.digest(cls.raw) != SHA or core.digest(diff) != PATH_SHA:
            raise AssertionError("frozen evidence changed")
        cls.paths = diff.decode().splitlines()
        cls.rows = [json.loads(line) for line in cls.raw.splitlines()]

    def test_real(self):
        result = execjsonl.verify(io.BytesIO(self.raw), SHA, JOB, self.paths, mode="dev")
        self.assertEqual(result["thread_id"], JOB["thread_id"])
        self.assertEqual(result["paths"], JOB["allowed_paths"])
        self.assertEqual(result["final_sha256"], "5d47b683df96357700d6df4860af44e822a56e23ee00521dda6f9d5a8701feb9")
        self.assertTrue(result["usage"] == self.rows[-1]["usage"])

    def reject(self, data, job=JOB, paths=None, sha=None):
        with self.assertRaises(core.Blocked):
            execjsonl.verify(io.BytesIO(data), sha or core.digest(data), job,
                             self.paths if paths is None else paths, mode="dev")

    def test_duplicate_raw_key(self):
        duplicate = self.raw.replace(b'"thread_id":', b'"thread_id":"ignored","thread_id":', 1)
        self.assertNotEqual(duplicate, self.raw)
        self.assertEqual(json.loads(duplicate.splitlines()[0]), self.rows[0])
        self.reject(duplicate)

    def test_modes(self):
        job = dict(JOB)
        del job["thread_id"]
        result = execjsonl.verify(io.BytesIO(self.raw), SHA, job, self.paths, "dev")
        self.assertEqual(result["command_count"], 3)
        for mode in ("qualification", "unknown"):
            with self.assertRaises(core.Blocked):
                execjsonl.verify(io.BytesIO(self.raw), SHA, job, self.paths, mode)
        clean = b"".join(core.canonical(row)+b"\n" for row in self.rows
                         if row.get("item", {}).get("type") != "command_execution")
        self.assertEqual(execjsonl.verify(io.BytesIO(clean), core.digest(clean), job,
                                         self.paths, "qualification")["command_count"], 0)

    def test_binding_and_framing(self):
        self.reject(self.raw, sha="0"*64)
        self.reject(self.raw, paths=[])
        self.reject(self.raw, paths=["other"])
        self.reject(self.raw, job=dict(JOB, allowed_paths=["other"]), paths=["other"])
        self.reject(self.raw, job=dict(JOB, thread_id="0"*8+"-0000-0000-0000-"+"0"*12))
        self.reject(self.raw, job=dict(JOB, cwd=JOB["cwd"]+"-other"))
        for code in (1, False, None):
            self.reject(self.raw, job=dict(JOB, returncode=code))
        self.reject(self.raw[:-1])
        self.reject(self.raw[:-4]+b"\n")
        self.reject(self.raw.replace(b'"usage":{', b'"usage":{"input_tokens":0,', 1))

    def test_mutations(self):
        def changed(index, **fields):
            row = deepcopy(self.rows[index])
            row.get("item", row).update(fields)
            return self.rows[:index] + [row] + self.rows[index+1:]

        def mutations():
            rows = self.rows
            yield "missing completion", rows[:-1]
            yield "missing final", rows[:-2]+rows[-1:]
            yield "missing usage", rows[:-1]+[dict(type="turn.completed")]
            yield "extra turn", rows+rows[1:]
            yield "extra field", changed(1, extra=True)
            yield "extra item field", changed(2, extra=True)
            yield "extra usage field", changed(12, usage=dict(rows[-1]["usage"], extra=0))
            yield "usage type", changed(12, usage=dict(rows[-1]["usage"], output_tokens=False))
            yield "terminal commentary", changed(11, phase="commentary")
            yield "ambiguous phase", changed(11, phase=None)
            yield "two finals", changed(2, phase="final_answer")
            yield "empty final", changed(11, text=" ")
            for event in ("turn.failed", "error", "unknown", "turn.started"):
                yield event, rows[:2]+[dict(type=event)]+rows[2:]
            for kind in ("collab_tool_call", "mcp_tool_call", "web_search", "unknown"):
                yield kind, changed(2, type=kind)
            for path in ("other", "../OPERATOR.md", JOB["cwd"]+"2/OPERATOR.md", "/other/OPERATOR.md"):
                clone = deepcopy(rows)
                for i in (7, 8):
                    clone[i]["item"]["changes"][0]["path"] = path
                yield "path escape", clone
            yield "failed patch", changed(8, status="failed")
            yield "failed command", changed(4, status="failed")
            yield "command exit", changed(4, exit_code=1)
            yield "boolean exit", changed(4, exit_code=False)
            yield "mismatched command", changed(4, id="orphan")
            yield "unfinished", rows[:4]+rows[5:]
            yield "terminal output only", changed(10, aggregated_output=json.dumps(rows[11]))[:11]+rows[12:]
            yield "wrong order", rows[:9]+[rows[11]]+rows[9:11]+rows[12:]

        for name, rows in mutations():
            with self.subTest(case=name):
                self.reject(b"".join(core.canonical(row)+b"\n" for row in rows))


class Plan(Offline):
    def setUp(self):
        super().setUp()
        self.pin = dict(path="/fixture/codex")
        self.profile = dict(role="codex_dev", selection="subscription_catalog", fallback=None)
        self.job = dict(run_id="R", role="codex_dev", kind="codex_exec", cwd="/fixture/work",
                        profile_id="codex_main", prompt_sha256=core.digest(b"fixture prompt"),
                        profile=dict(self.profile, model="gpt-6.3-astra", effort="medium"))

    def test_argv(self):
        source = (REFS/"step2/dev36.txt").read_bytes()
        self.assertEqual(core.digest(source), "23f1e9d52ffe5faed2cf837aad6b13a9187265bbd7574687a9aeb4fe3d2d81fa")
        args = execjsonl.exec_argv_dev()
        self.assertTrue(Path(args[0]).is_absolute())
        self.assertEqual(args[1:12], ["-a", "never", "exec", "--ignore-user-config", "--ignore-rules",
                                      "--strict-config", "--sandbox", "workspace-write",
                                      "-c", 'approval_policy="never"', "-c"])
        self.assertEqual(args[12:], source.decode().split()[9:])
        self.assertNotIn("--disable", args)

    def test_stop(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=".")))
        cfg = dict(spool=root/"spool", runs=root/"runs", profiles={"codex_main": self.profile},
                   cli_pins={"codex": self.pin}, codex_transport="exec_jsonl")
        spool, out = worker.run_paths(cfg, "codex", "R")
        spool.mkdir(parents=True)
        out.parent.mkdir(parents=True)
        (spool/"job.json").write_bytes(core.canonical(dict(self.job, job_sha256=core.digest(self.job))))
        (spool/"prompt.txt").write_bytes(b"fixture prompt")
        with (patch.object(worker, "identity", return_value={}),
              patch.object(worker.adapters, "minimal_env", return_value={}),
              patch.object(worker.threading, "Thread"),
              patch.object(appserver, "capture", side_effect=AssertionError("fallback")),
              patch.object(appserver, "require_native_isolation", wraps=appserver.require_native_isolation) as gate):
            self.assertEqual(worker.execute(cfg, "codex", "R", invocation="a"*32), 74)
            gate.assert_called_once_with()
        self.assertEqual(json.loads((out/"exit.json").read_bytes())["reason"],
                         "model_not_evidenced: installed tool namespace, capture and private FD isolation unverified")


class Runner(Offline):
    def setUp(self):
        super().setUp()
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir="."))).resolve()
        self.enterContext(patch.object(devrun, "LAB", root))
        self.cwd, self.out, self.home = (root/name for name in ("repo", "proof", "client"))
        self.home.mkdir()
        (self.cwd/".git").mkdir(parents=True)
        self.target = self.cwd/"acceptance.txt"
        self.target.write_bytes(b"before\n")
        self.base = "a"*40
        self.binary = self.enterContext(patch.object(devrun, "file_sha", return_value=devrun.BINARY_SHA))
        self.status = b" M acceptance.txt\0"
        self.diff = (b"diff --git a/acceptance.txt b/acceptance.txt\n"
                     b"index 90be1f3056c4f471f977a28497b8d4b392c55a02.."
                     b"294186e497a23bf3fbfde12aacc7f720f668fe9a 100644\n"
                     b"--- a/acceptance.txt\n+++ b/acceptance.txt\n@@ -1 +1 @@\n-before\n+after\n")
        self.after = b"after\n"
        self.logged = str(self.target)
        self.proc = Mock(pid=123, **{"wait.return_value": 0})
        self.started = False
        self.enterContext(patch("subprocess.run", side_effect=self.git))
        self.spawn = self.enterContext(patch("subprocess.Popen", side_effect=self.popen))
        self.kill = self.enterContext(patch("os.killpg"))

    def git(self, argv, **kwargs):
        self.assertEqual(argv[0], "/usr/bin/git")
        self.assertFalse(kwargs["shell"])
        cmd = argv[5:]
        if cmd[0] == "status":
            self.assertEqual(cmd, ["status", "--porcelain=v1", "-z", "--untracked-files=all"])
            data = self.status if self.started else b""
        else:
            data = {"rev-parse": (self.base+"\n").encode(), "ls-files": b"acceptance.txt\0",
                    "show": b"before\n", "diff": self.diff}[cmd[0]]
        return subprocess.CompletedProcess(argv, 0, stdout=data)

    def popen(self, argv, **kw):
        self.started = True
        self.assertEqual(argv, execjsonl.exec_argv_dev())
        self.assertFalse(kw["shell"])
        self.assertTrue(kw["start_new_session"])
        self.assertEqual(kw["cwd"], self.cwd)
        self.assertEqual(set(kw["env"]), {"HOME", "CODEX_HOME", "PATH", "LANG"})
        self.assertEqual(kw["stdin"].read(), devrun.PROMPT)
        self.target.write_bytes(self.after)
        kw["stderr"].write(b"diagnostic")
        raw = (REFS/"astra-id-events.jsonl").read_bytes()
        self.assertEqual(core.digest(raw), SHA)
        for line in raw.splitlines():
            row = json.loads(line)
            if row.get("item", {}).get("type") == "file_change":
                row["item"]["changes"] = [dict(kind="update", path=self.logged)]
            kw["stdout"].write(core.canonical(row)+b"\n")
        return self.proc

    def invoke(self, **overrides):
        args = dict(cwd=self.cwd, out=self.out, codex_home=self.home, prompt=devrun.PROMPT,
                    prompt_sha=core.digest(devrun.PROMPT), base=self.base, allowed_paths=["acceptance.txt"])
        result = devrun.run(**dict(args, **overrides))
        self.assertEqual(json.loads((self.out/"result.json").read_bytes()), result)
        for name, sha in result["sha256"].items():
            self.assertEqual(core.digest((self.out/name).read_bytes()), sha)
        return result

    def test_capture(self):
        result = self.invoke()
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["verified"]["paths"], ["acceptance.txt"])
        self.assertEqual(result["thread_binding"], "не доказано")
        self.assertEqual(set(result["sha256"]), {"prompt.txt", "stdout.jsonl", "stderr", "status.z", "diff.patch"})
        self.spawn.assert_called_once()

    def test_log_mismatch(self):
        self.logged += ".other"
        result = self.invoke()
        self.assertEqual((result["stage"], result["verdict"]), ("verify", "Blocked"))

    def test_wrong_baseline(self):
        self.target.write_bytes(b"after\n")
        self.assertEqual(self.invoke()["verdict"], "Blocked")
        self.spawn.assert_not_called()

    def test_bad_prompt(self):
        self.assertEqual(self.invoke(prompt_sha="0"*64)["verdict"], "Blocked")
        self.spawn.assert_not_called()

    def test_wrong_binary(self):
        self.binary.return_value = "0"*64
        self.assertEqual(self.invoke()["verdict"], "Blocked")
        self.spawn.assert_not_called()

    def test_output_inside_task(self):
        with self.assertRaises(core.Blocked):
            devrun.run(self.cwd, self.cwd/"proof", self.home, b"", "", self.base, [])
        self.spawn.assert_not_called()

    def test_untracked(self):
        self.status += b"?? extra\nfile\0"
        self.assertEqual(self.invoke()["reason"], "unexpected git status")

    def test_empty_status(self):
        self.status = b""
        self.assertEqual(self.invoke()["verdict"], "Blocked")

    def test_wrong_bytes(self):
        self.after = b"after"
        self.assertEqual(self.invoke()["reason"], "unexpected target mode or bytes")

    def test_empty_diff(self):
        self.diff = b""
        self.assertEqual(self.invoke()["reason"], "unexpected diff")

    def test_wrong_diff(self):
        self.diff = self.diff.replace(b"+after", b"+other")
        self.assertEqual(self.invoke()["reason"], "unexpected diff")

    def test_nonzero(self):
        self.proc.wait.return_value = 1
        self.assertEqual(self.invoke()["reason"], "exec failed")

    def test_timeout(self):
        self.proc.wait.side_effect = [subprocess.TimeoutExpired("fixture", 300), 0]
        result = self.invoke()
        self.assertEqual(result["reason"], "exec timeout")
        self.kill.assert_called_once_with(123, devrun.signal.SIGKILL)


class ModelCatalogTests(unittest.TestCase):
    def test_installed_argv_pins_direct_tool_catalog(self):
        job = dict(profile=dict(model="gpt-6.3-astra", effort="medium"), profile_id="codex_main",
                   run_id="R", cwd="/var/lib/sz-wf01/workspaces/T", allowed_paths=["code.py"])
        argv = execjsonl.installed_argv(dict(path="/opt/sz-wf01/bin/codex-0.177.3"), job)
        path = appserver.RELEASE / "config/model-catalog.json"
        self.assertEqual(argv.count("model_catalog_json=" + json.dumps(str(path))), 1)
        entry, = json.loads(path.read_bytes())["models"]
        self.assertEqual((entry["slug"], entry["tool_mode"], entry["multi_agent_version"], entry["shell_type"]),
                         ("gpt-6.3-astra", "direct", None, "disabled"))

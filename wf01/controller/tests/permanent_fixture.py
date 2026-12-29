import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from wf01 import core
from wf01.config import file_sha
from wf01.worker import run_paths
from test_gateway import request

ROOT = Path(__file__).resolve().parents[1]


class Lab(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enterContext(patch("wf01.controller.CGROUP_ROOT", self.root / "cgroup"))
        for target in ("subprocess.run","subprocess.Popen","urllib.request.urlopen","socket.socket.connect"):
            guard = patch(target, side_effect=AssertionError("unexpected external call"))
            guard.start()
            self.addCleanup(guard.stop)
        self.cfg = json.loads((ROOT / "config/config.example.json").read_bytes())
        for k in ("runs","spool","snapshots","workspaces","state","broker_state","mirror"):
            path = self.root / k
            path.mkdir()
            self.cfg[k] = str(path)
        for k in ("runs","spool"):
            for name in ("claude","codex","prepare"):
                (self.root / k / name).mkdir()
        self.cfg["homes"] = {name:str(self.root / name) for name in ("codex","claude")}
        for home in self.cfg["homes"].values():
            Path(home).mkdir()
        self.cfg["codex_home"] = str(self.root / "codex")
        self.cfg["profiles"] = json.loads((ROOT / "config/profiles.json").read_bytes())
        self.cfg["profiles"]["tests"].update(operator_verified=True,required_tests=["t.py"])
        self.cfg["profiles_sha256"] = core.digest(self.cfg["profiles"])
        self.store = core.StateStore(self.cfg["state"])
        core.migrate_state(self.store)
        now = datetime.now(timezone.utc)
        self.pol = json.loads((ROOT / "config/policy.template.json").read_bytes())
        self.pol.update(dev_mirror=self.cfg["mirror"],profiles_sha256=self.cfg["profiles_sha256"],
                        allowed_path_prefixes=["docs/example.md"],issued_at=(now-timedelta(hours=1)).isoformat(),
                        expires_at=(now+timedelta(days=1)).isoformat(),signature="synthetic",nonce="synthetic_nonce_0001")
        self.pol["base_commit"] = "b" * 40
        self.set_slice(["docs/example.md"])
        with self.store.locked() as state:
            state["policy"] = self.pol

    def manager_info(self, unit, active="inactive"):
        """An exact manager reply and a private cgroup v2 fixture for release checks."""
        root = self.root / "cgroup"
        group = root / unit
        group.mkdir(parents=True, exist_ok=True)
        (root / "cgroup.controllers").touch()
        events = group / "cgroup.events"
        if not events.exists():
            events.write_text("populated 0\n")
        return dict(Id=unit, LoadState="loaded", ActiveState=active, InvocationID="a" * 32,
                    ControlGroup="/" + unit)

    def set_slice(self, writable, tests=None):
        required = tests or ["t.py"]
        profile = self.cfg["profiles"]["tests"]
        profile["required_tests"] = required
        self.cfg["slice"] = dict(baseline=self.pol["base_commit"], upstream=None, command=profile["command"],
                                 files={p: {"sha256": core.digest(b"pass")} for p in [*writable, *required]},
                                 writable=writable, required_tests=required)

    def registration(self, tid="t_one"):
        from test_workflow import registration
        reg = registration(self.root/"workspaces"/tid, tid)
        reg.update(codex_effort="high", codex_model_verified=False, input_version=self.cfg["slice"]["baseline"], test_profile=self.cfg["profiles"]["tests"])
        return reg

    def add(self, tid="t_one", kind="development_spec"):
        msg = request("SZ-" + tid.upper().replace("_","-"), kind, tid, tid)
        with self.store.locked() as state:
            core.register_gateway(state,msg,tid)
        return msg

    def state(self):
        return json.loads((self.store.directory / "state.json").read_bytes())

    def bind_manager(self, marker):
        # Tests that inject an already-running invocation skip Controller.dispatch.
        with self.store.locked() as state:
            marker["systemd_invocation_id"] = state["runs"][marker["run_id"]]["systemd_invocation_id"] = "a"*32

    def stop_received(self, marker):
        from wf01.worker import stop_matches
        spool, _ = run_paths(self.cfg, marker["role"], marker["run_id"])
        return stop_matches(spool / "stop.json", "a"*32, marker["job_sha256"])

    def streams(self, marker, events):
        _, directory = run_paths(self.cfg,marker["role"],marker["run_id"])
        directory.mkdir(exist_ok=True)
        iid = "a"*32
        started = dict(job_sha256=marker["job_sha256"],unit=marker["unit"],invocation_id=iid,pid=999,
                       boot_id="fake",start_ticks=123,exe_sha256="e",argv_sha256="a")
        (directory/"started").write_bytes(core.canonical(started))
        (directory/"stdout").write_bytes(b"".join(core.canonical(e)+b"\n" for e in events))
        (directory/"stderr").write_bytes(b"")
        (directory/"exit.json").write_bytes(core.canonical(dict(returncode=0,job_sha256=marker["job_sha256"],
                    invocation_id=iid,stdout_sha256=file_sha(directory/"stdout"),stderr_sha256=file_sha(directory/"stderr"))))
        return directory

    def claude(self, marker, output):
        model = marker["profile"]["model"]
        return self.streams(marker,[dict(type="system",subtype="init",model=model,session_id=marker["run_id"]),
                            dict(type="result",result=json.dumps(output),is_error=False,modelUsage={model:{"outputTokens":1}})])

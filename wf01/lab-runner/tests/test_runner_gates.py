"""Runner start/stop gates, each mechanism on its own (no Docker: the container call is replaced).

REAL: controller (Issue in memory), labx, sz_lab_runner.one_pass with its git workspace.
SUBSTITUTE: run_container (records the call; optionally polls the runner's own watch() like the real loop).
"""
import json
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
import sz_lab_runner as run                     # noqa: E402
import test_lab_cycle as cyc                    # noqa: E402
from wf01 import labx                           # noqa: E402


def later(dt):
    return type("Later", (datetime,), {"now": classmethod(lambda cls, tz=None: dt)})


class Gates(unittest.TestCase):
    def setUp(self):
        self.h = h = cyc.Cycle()
        h.setUp()
        self.addCleanup(h.tmp.cleanup)
        self.addCleanup(lambda: self.assertEqual(h.errors, []))
        h.admit(max_runtime_minutes=10)
        self.args = SimpleNamespace(exchange=h.exchange, state=h.runner_state, lab_root=h.lab_root,
                                    executor_cmd="synthetic", token_file_check=False, network="none", proxy="", image="none")
        self.calls, self.stop_reason = [], None
        self.rid = "LAB-GATE-0001"
        h.chatgpt.request(self.rid, "Gate check", "lab-gate")
        h.drain()
        self.assertIn("dispatched", h.chatgpt.stages(self.rid))

    def fake(self, argv, name, exchange, deadline, log_path, watch=None):
        self.calls.append(name)
        self.stop_reason = watch() if watch else None
        out = self.h.lab_root / "lab-gate" / ".sz-lab" / "out" / self.rid
        (out / "report.md").write_text("r")
        (out / "tests.txt").write_text("t")
        return (137, self.stop_reason) if self.stop_reason else (0, None)

    def execute(self, at=None):
        with patch.object(run, "run_container", self.fake):
            if at is None:
                return run.one_pass(self.args)
            with patch.object(run, "datetime", later(at)), patch.object(run.time, "time", return_value=at.timestamp()):
                return run.one_pass(self.args)

    def final(self):
        return json.loads((self.h.exchange / "outbox" / self.rid / "final.json").read_bytes())

    def control(self, **change):
        p = self.h.exchange / "control.json"
        doc = json.loads(p.read_bytes())
        doc.update(change)
        p.write_bytes(run.canonical(doc))

    def test_start_deadline_alone_refuses(self):
        at = datetime.now(timezone.utc) + labx.START_WINDOW + timedelta(minutes=1)
        self.control(fresh_until=(at + timedelta(minutes=5)).isoformat())       # control still fresh then
        self.assertFalse((self.h.exchange / "inbox" / (self.rid + ".closed")).exists())
        self.execute(at)
        self.assertEqual(self.calls, [])
        self.assertEqual((self.final()["outcome"], self.final()["reason"]), ("failed", "start deadline passed"))
        self.assertEqual(self.execute(), "idle")                                 # and never later

    def test_closed_marker_alone_refuses(self):
        (self.h.exchange / "inbox" / (self.rid + ".closed")).write_bytes(b"{}")
        self.execute()
        self.assertEqual(self.calls, [])
        self.assertEqual(self.final()["reason"], "request closed by controller")

    def test_other_admission_version_refuses(self):
        self.control(admission_sha256="0" * 64)
        self.execute()
        self.assertEqual(self.calls, [])
        self.assertEqual(self.final()["reason"], "admission version changed")

    def test_stale_control_starts_nothing_and_keeps_request(self):
        self.control(fresh_until=(datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat())
        self.assertIn("stale", self.execute())
        self.assertEqual(self.calls, [])
        self.assertFalse((self.h.runner_state / "claims" / self.rid).exists())

    def test_channel_disabled_controller_stops_confirming(self):
        """lab_exchange removed from the config: control.json is left behind and goes stale."""
        self.h.cfg["lab_exchange"] = None
        self.h.ctl = self.h.controller()
        self.h.tick(3)
        at = datetime.now(timezone.utc) + labx.CONTROL_FRESH + timedelta(seconds=5)
        self.assertIn("stale", self.execute(at))
        self.assertEqual(self.calls, [])

    def test_running_executor_stopped_when_request_closed(self):
        def closing_fake(argv, name, exchange, deadline, log_path, watch=None):
            (self.h.exchange / "inbox" / (self.rid + ".closed")).write_bytes(b"{}")
            return self.fake(argv, name, exchange, deadline, log_path, watch)
        with patch.object(run, "run_container", closing_fake):
            run.one_pass(self.args)
        self.assertEqual(self.stop_reason, "request closed by controller")
        self.assertEqual((self.final()["outcome"], self.final()["reason"]), ("failed", "request closed by controller"))

    def test_running_executor_stopped_when_revoked_or_stale(self):
        for change, reason in (({"revoked": True}, "admission revoked"),):
            def revoking(argv, name, exchange, deadline, log_path, watch=None):
                self.control(**change)
                return self.fake(argv, name, exchange, deadline, log_path, watch)
            with patch.object(run, "run_container", revoking):
                run.one_pass(self.args)
            self.assertEqual(self.stop_reason, reason)

    def test_deadline_is_bounded_by_finish_by(self):
        seen = {}

        def capture(argv, name, exchange, deadline, log_path, watch=None):
            seen["deadline"] = deadline
            return self.fake(argv, name, exchange, deadline, log_path, watch)
        with patch.object(run, "run_container", capture):
            run.one_pass(self.args)
        doc = json.loads((self.h.exchange / "inbox" / (self.rid + ".json")).read_bytes())
        self.assertLessEqual(seen["deadline"], datetime.fromisoformat(doc["finish_by"]).timestamp())
        self.assertLessEqual(seen["deadline"], time.time() + 10 * 60 + 5)


if __name__ == "__main__":
    unittest.main()

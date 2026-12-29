import unittest
from wf01 import supervisor


class Signals(unittest.TestCase):
    def test_evidence_for_each_state(self):
        prev = dict(seq=1,beat_changed_at=100,stdout_bytes=1,tree_cpu_ticks=2)
        obs = dict(seq=2,identity=True,unit_state="active",at_epoch=1000,stdout_bytes=1,tree_cpu_ticks=2)
        for change, expected in [
            ({}, "idle_silent"), ({"at_epoch":86500}, "idle_silent"), ({"seq":1},"supervision_lost"),
            ({"tree_cpu_ticks":3},"working_silent"), ({"stdout_bytes":4},"progress"),
            ({"aux_bytes":1},"progress"), ({"interactive":True},"blocked_confirmed"),
            ({"unit_state":"inactive"},"blocked_confirmed"), ({"child_state":"Z"},"idle_silent"),
            ({"zombie_since":941},"idle_silent"), ({"zombie_since":940},"blocked_confirmed"),
            ({"terminal_at":940},"blocked_confirmed"), ({"terminal_at":941},"idle_silent"),
            ({"disk_full":True},"critical"), ({"scope_violation":True},"critical"),
            ({"stderr_bytes":513<<20},"critical"), ({"identity":False},"critical"),
            ({"exit":{"returncode":0}},"exited")]:
            with self.subTest(change=change):
                self.assertEqual(supervisor.classify(prev,{**obs,**change}),expected)

    def test_long_line_cannot_hide_following_terminal_event(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as work:
            p=Path(work)/"stdout"
            p.write_bytes(b"x"*(1024*1024+64)+b'\n{"type":"turn.failed"}\n')
            _,offset,events,skipping=supervisor.delta(p,0)
            self.assertTrue(skipping)
            self.assertEqual(events,[])
            _,end,events,skipping=supervisor.delta(p,offset,skipping)
            self.assertEqual(events,[{"type":"turn.failed"}])
            self.assertEqual(end,p.stat().st_size)
            self.assertFalse(skipping)

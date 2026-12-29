import subprocess
import unittest
import urllib.request
import wf01.adapters
import wf01.bridge
import wf01.coordinator
import wf01.gate
import wf01.worker
from unittest.mock import patch


class IsolatedExternalTest(unittest.TestCase):
    def setUp(self):
        def denied(*_args, **_kwargs):
            raise AssertionError("real external call")
        self.denied = denied
        for target in ("subprocess.run", "subprocess.Popen", "urllib.request.urlopen"):
            mock = patch(target, denied)
            mock.start()
            self.addCleanup(mock.stop)
        # A captured callable would bypass the guards installed above.
        for module, names, parameter in (
            (wf01.adapters, ("command", "run_tests", "kanban_attach",
                             "kanban_task", "handoff_comments", "handoff_reply",
                             "git_scope", "freeze_tree"), "runner"),
            (wf01.worker, ("execute",), "popen"),
            (wf01.gate, ("verify_approval",), "verifier"),
            (wf01.bridge, ("send_telegram",), "transport"),
            (wf01.bridge, ("flush_telegram",), "send"),
            (wf01.bridge, ("poll_issue",), "lookup"),
            (wf01.coordinator, ("coordinate_dev",), "run_codex"),
            (wf01.coordinator, ("coordinate_dev",), "git_scope"),
        ):
            for name in names:
                self.assertIsNone(getattr(module, name).__kwdefaults__[parameter])

"""Offline DEV 2/3. No client, systemd, filesystem probes or reconstructed job."""
import json
import tomllib
import unittest
from pathlib import Path

from wf01 import appserver, core, execjsonl, metadata

BASE = Path(__file__).resolve().parents[2] / "refs" / "exec-two"
PINS = {
    "session-id.json": "cccf21fa1be9b88d9e774d99bf9d409ee95bbb609d516c36bb44babcf078dcfb",
    "projection.jsonl": "ca377dfe50cc4fe7b0c0827ab17e77e4afab33505f73f4a3c56ad33ee571a735",
    "stdout.jsonl": "f4ed5ac3684a57c874d7887aed4c2f79cbdbd2e6cbd6548e3467ed5441086d8f",
    "spent2.json": "c259d49eff00d166c259e62fc8f9dfb1bacc296abd128f9c07bbe990c7031157",
    "unit": "6257ff46a204b78b74583f41275e9171b692b53b35c37201ec3418429690972c",
}


def compare(raw, pins):
    return execjsonl.compare_dev_sample(*raw, session_sha=pins[0], projection_sha=pins[1],
                                       stdout_sha=pins[2])


class ExecTwo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = {name: (BASE / name).read_bytes() for name in PINS}
        if {k: core.digest(v) for k, v in cls.files.items()} != PINS:
            raise AssertionError("DEV evidence changed")
        cls.raw = list(cls.files.values())[:3]
        cls.pins = list(PINS.values())[:3]

    def reject(self, index, changed):
        # Rehash mutations so a digest failure cannot mask a parser defect.
        raw = self.raw.copy()
        raw[index] = changed
        with self.assertRaises(core.Blocked):
            compare(raw, list(map(core.digest, raw)))

    def test_saved_observations_only(self):
        result = compare(self.raw, self.pins)
        self.assertEqual(result, dict(
            scope="DEV-sample-only", stdout_thread_id="01a2702a-b554-72b3-9b5b-750305edbece",
            projected_turn_id="01a2702a-bbca-71a3-9479-16130d4ec7e6",
            file_change_count=1, command_count=0, nested_hint=["tools.apply_patch"]))
        print(result)
        with self.assertRaises(core.Blocked):
            metadata.require_rollout_permissions(json.loads(self.raw[1].splitlines()[0]))
        with self.assertRaises(core.Blocked):
            appserver.require_native_isolation()

    def test_pins_framing_duplicates_and_order(self):
        for i, raw in enumerate(self.raw):
            pins = self.pins.copy()
            pins[i] = "0" * 64
            with self.subTest(pin=i), self.assertRaises(core.Blocked):
                compare(self.raw, pins)
            lines = raw.splitlines(keepends=True)
            for bad in (raw[:-1], raw + lines[-1], raw + b"\n", b"\xef\xbb\xbf" + raw,
                        b'{"a":1,"a":2}\n' + raw, raw.replace(b'{', b'{"extra":0,', 1),
                        lines[0].rstrip() + b'!\n'):
                self.reject(i, bad)
            if len(lines) > 1:
                self.reject(i, b"".join(reversed(lines)))
        self.reject(1, self.raw[1].replace(b'"model":', b'"model":"bad","model":'))
        self.reject(2, self.raw[2].replace(b'"cache_write_input_tokens":0', b'"cache_write_input_tokens":false'))

    def test_missing_and_invalid_fields_recursively(self):
        def visit(obj, path):
            if isinstance(obj, (dict, list)):
                for key in list(obj) if isinstance(obj, dict) else range(len(obj)):
                    old = obj[key]
                    with self.subTest(file=i, field=path + (key,)):
                        obj[key] = False
                        check()
                        if isinstance(obj, dict):
                            del obj[key]
                            check()
                        obj[key] = old
                    visit(old, path + (key,))

        def check():
            self.reject(i, b"".join(core.canonical(row) + b"\n" for row in rows))

        for i, raw in enumerate(self.raw):
            rows = [json.loads(line) for line in raw.splitlines()]
            visit(rows, ())

    def test_semantic_substitutions(self):
        for i, old, new in (
            (0, "01a2702a", "01a2702b"), (2, "01a2702a", "01a2702b"),
            (1, "01a2702a", "01a2702b"), (1, "second/task", "second/other"),
            (1, "gpt-6.3-astra", "gpt-6"), (1, "medium", "high"), (1, "never", "always"),
            (1, "managed", "disabled"), (1, "restricted", "unrestricted"),
            (1, '"network":"restricted"', '"network":"enabled"'), (1, '"deny"', '"read"'),
            (1, "codex-arg00QmrUE", "../other"), (1, "codex-arg00QmrUE", "*"),
            (1, ',"access":"read"}]}', ',"access":"write"}]}'),
            (1, '"exec"', '"shell"'), (1, "call_ed95", "call_ffff"),
            (1, "tools.apply_patch", "tools.exec_command"),
            (1, '"tools.apply_patch"', '"tools.apply_patch","other"'),
            (2, "file_change", "command_execution"), (2, "/task/acceptance.txt", "/task/../acceptance.txt"),
            (2, "update", "delete"), (2, "item_1", "item_4"), (2, "completed", "failed"),
            (2, "turn.completed", "turn.failed"), (2, "final_answer", "commentary"),
        ):
            with self.subTest(old=old, new=new):
                changed = self.raw[i].replace(old.encode(), new.encode(), -1 if i == 2 else 1)
                self.assertNotEqual(changed, self.raw[i])
                self.reject(i, changed)
        rows = [json.loads(line) for line in self.raw[1].splitlines()]
        entries = rows[0]["permission_profile"]["file_system"]["entries"]
        leaf = entries.pop()
        self.reject(1, b"".join(core.canonical(row) + b"\n" for row in rows))
        entries.extend([leaf, leaf])
        self.reject(1, b"".join(core.canonical(row) + b"\n" for row in rows))

    def test_spent_is_not_qualification(self):
        spent = json.loads(self.files["spent2.json"])
        cwd = json.loads(self.raw[1].splitlines()[0])["cwd"]
        candidate = execjsonl.exec_argv_qualification({}, "offline", cwd)
        self.assertNotEqual(spent[0], candidate[0])
        self.assertNotEqual(core.digest(spent), core.digest(candidate))
        print("spent / candidate (length, canonical SHA)", [(len(a), core.digest(a)) for a in (spent, candidate)])
        fs = next(a for a in spent if a.startswith("permissions.wf01.filesystem="))
        self.assertEqual(tomllib.loads(fs)["permissions"]["wf01"]["filesystem"],
                         appserver.filesystem(cwd) | {"/home/operator": "deny"})

    def test_unit_conflicts_with_dev_assumptions(self):
        unit = dict(line.split("=", 1) for line in self.files["unit"].decode().splitlines())
        self.assertEqual(unit["User"], "sz-wf01-client")
        self.assertEqual(unit["ProtectHome"], "yes")
        context = json.loads(self.raw[1].splitlines()[0])
        self.assertTrue(context["cwd"].startswith("/home/"))
        client = "/var/lib/sz-wf01/home-client"
        self.assertIn(client, unit["ReadWritePaths"].split())
        self.assertIn(client + "/.codex/config.toml", unit["BindReadOnlyPaths"])
        self.assertEqual(appserver.filesystem(context["cwd"])[client], "deny")

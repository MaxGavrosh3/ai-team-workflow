"""The Codex address allow list: what it admits, how it ages, and that it closes."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEEN = ["104.18.32.47", "104.18.41.241", "172.64.146.15", "172.64.155.209",
        "2606:4700:4400::6812:29f1", "2606:4700:4408::ac40:9bd1", "2a06:98c1:3101::6812:202f", "2a06:98c1:310c::ac40:920f"]


def load():
    spec = importlib.util.spec_from_file_location("egress_refresh", ROOT / "deploy/egress/refresh.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Egress(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.m = load()
        self.m.DROPIN = base / "run/codex@.service.d/50-egress.conf"
        self.m.STATE = base / "state/state.json"
        self.m.DIRTY = base / "state/reload-pending"
        self.m.SWITCH = base / "egress.off"
        self.reloads = []
        self.m.reload = lambda: self.reloads.append(self.m.DROPIN.exists())
        self.log = []
        self.good = lambda name: set(SEEN)

    def run_once(self, now=1000.0, resolver=None):
        return self.m.run(now=now, resolver=resolver or self.good, log=self.log.append)

    def lines(self):
        return self.m.DROPIN.read_text().splitlines()

    def test_acceptance_addresses_are_inside_the_pinned_ranges(self):
        self.assertTrue(all(self.m.public(a) for a in SEEN))

    def test_only_public_cloudflare_addresses_are_admitted(self):
        for bad in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "8.8.8.8", "1.1.1.1", "::1", "fe80::1",
                    "fd00::1", "2001:db8::1", "::ffff:104.18.32.47", "224.0.0.1", "not-an-address", "104.18.32.47/32"):
            self.assertFalse(self.m.public(bad), bad)

    def test_list_is_written_with_the_dns_stub_and_nothing_else(self):
        self.assertEqual(self.run_once(), 0)
        lines = self.lines()
        self.assertEqual(lines[:2], ["[Service]", "IPAddressAllow=127.0.0.53/32"])
        self.assertEqual(sorted(l.split("=", 1)[1] for l in lines[2:]), sorted(SEEN))
        self.assertTrue(all(l.startswith("IPAddressAllow=") for l in lines[1:]))
        self.assertEqual(self.m.DROPIN.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.reloads, [True])

    def test_unchanged_list_does_not_reload(self):
        self.run_once(); self.run_once(now=1600.0)
        self.assertEqual(len(self.reloads), 1)

    def test_foreign_addresses_from_dns_are_dropped_and_logged(self):
        self.run_once(resolver=lambda name: set(SEEN) | {"8.8.8.8", "10.1.1.1"})
        self.assertNotIn("IPAddressAllow=8.8.8.8", self.lines())
        self.assertTrue(any("отброшено" in l for l in self.log))

    def test_a_name_without_any_valid_address_is_a_failure(self):
        calls = {}
        def resolver(name):
            return set() if name == "auth.openai.com" else set(SEEN)
        self.assertEqual(self.run_once(resolver=resolver), 1)
        self.assertFalse(self.m.DROPIN.exists())

    def test_too_many_addresses_fail_closed(self):
        many = {"104.18.%d.%d" % (i // 200, i % 200 + 1) for i in range(80)}
        self.assertEqual(self.run_once(resolver=lambda name: many), 1)
        self.assertFalse(self.m.DROPIN.exists())

    def test_failed_refresh_keeps_the_list_for_an_hour_then_closes(self):
        self.run_once(now=1000.0)
        down = lambda name: set()
        self.assertEqual(self.run_once(now=1000.0 + 3600, resolver=down), 0)
        self.assertTrue(self.m.DROPIN.exists())
        self.assertEqual(self.run_once(now=1000.0 + 3601, resolver=down), 1)
        self.assertFalse(self.m.DROPIN.exists())
        self.assertEqual(self.reloads[-1], False)

    def test_first_failure_without_history_stays_closed(self):
        self.assertEqual(self.run_once(resolver=lambda name: set()), 1)
        self.assertFalse(self.m.DROPIN.exists())

    def test_after_a_reboot_the_list_is_gone_and_stays_closed_until_a_refresh(self):
        self.run_once(now=1000.0)
        self.m.DROPIN.unlink(); self.m.STATE.unlink()          # /run is empty after a reboot
        self.assertEqual(self.run_once(now=1100.0, resolver=lambda name: set()), 1)
        self.assertFalse(self.m.DROPIN.exists())

    def test_emergency_switch_closes_at_once_even_when_dns_is_fine(self):
        self.run_once()
        self.m.SWITCH.write_text("")
        self.assertEqual(self.run_once(now=1100.0), 0)
        self.assertFalse(self.m.DROPIN.exists())
        self.m.SWITCH.unlink()
        self.assertEqual(self.run_once(now=1200.0), 0)
        self.assertTrue(self.m.DROPIN.exists())

    def test_failed_reload_closes_the_file_and_is_retried(self):
        def boom():
            raise OSError("bus unavailable")
        good = self.m.reload
        self.m.reload = boom
        self.assertEqual(self.run_once(), 1)
        self.assertFalse(self.m.DROPIN.exists())
        self.assertTrue(self.m.DIRTY.exists())                # the removal is not in force yet
        self.m.reload = good
        self.assertEqual(self.run_once(now=1600.0, resolver=lambda name: set()), 1)
        self.assertFalse(self.m.DIRTY.exists())               # the next run completes the reload
        self.assertEqual(self.reloads, [False])

    def test_the_timer_job_touches_nothing_else(self):
        text = (ROOT / "deploy/egress/refresh.py").read_text()
        for forbidden in ("nft", "iptables", "resolv.conf", "docker", "ip route", "ip rule", "sshd", "systemctl stop",
                          "systemctl start", "systemctl restart"):
            self.assertNotIn(forbidden, text.replace("не трогает", ""), forbidden)
        self.assertEqual(sum("subprocess.run(" in line for line in text.splitlines()), 2)   # getent and daemon-reload

    def test_only_the_codex_unit_gets_an_allow_list(self):
        for unit in (ROOT / "systemd").glob("sz-wf01-*"):
            allows = [l for l in unit.read_text().splitlines() if l.startswith("IPAddressAllow")]
            if unit.name in ("sz-wf01-publish@.service", "sz-wf01-upstream-sync.service"):
                # The publisher is the one other unit with a network: GitHub's published ranges and the DNS stub only.
                self.assertEqual(len(allows), 1, unit.name)
                self.assertLessEqual(set(allows[0].split("=", 1)[1].split()),
                                     {"127.0.0.53/32", "140.82.112.0/20", "192.30.252.0/22", "185.199.108.0/22",
                                      "143.55.64.0/20", "2a0a:a440::/29", "2606:50c0::/32"})
                self.assertIn("IPAddressDeny=any", unit.read_text())
                continue
            self.assertEqual(allows, [], unit.name)
        self.assertIn("IPAddressDeny=any", (ROOT / "systemd/sz-wf01-codex@.service").read_text())


if __name__ == "__main__":
    unittest.main()

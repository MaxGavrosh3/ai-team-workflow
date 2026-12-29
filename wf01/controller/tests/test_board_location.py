"""finish9.8: the Kanban board lives under /var/lib/sz-wf01, never in a home directory."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BOARD = "/var/lib/sz-wf01/kanban/boards/example"


class BoardLocation(unittest.TestCase):
    def unit(self, name):
        return (ROOT / "systemd" / name).read_text()

    def test_controller_binds_the_board_from_var_lib(self):
        u = self.unit("sz-wf01-controller.service").splitlines()
        self.assertIn(f"BindPaths={BOARD}:/opt/sz-wf01/transport/kanban/boards/example:norbind", u)
        self.assertIn("ProtectHome=yes", u)
        self.assertIn("ReadWritePaths=/opt/sz-wf01/transport/kanban/boards/example", u)

    def test_no_unit_reaches_into_a_home_directory(self):
        for unit in sorted((ROOT / "systemd").iterdir()):
            text = unit.read_text()
            self.assertNotIn("/home/", text, unit.name)
            self.assertNotIn(".hermes", text, unit.name)

    def test_tmpfiles_creates_private_board_parents(self):
        lines = (ROOT / "deploy/tmpfiles.d/sz-wf01.conf").read_text().splitlines()
        self.assertIn("d /var/lib/sz-wf01/kanban 0700 sz-wf01-ctl sz-wf01-ctl -", lines)
        self.assertIn("d /var/lib/sz-wf01/kanban/boards 0700 sz-wf01-ctl sz-wf01-ctl -", lines)


if __name__ == "__main__":
    unittest.main()

"""CODEX_HOME across sequential runs. The layouts repeat what the pinned 0.177.3 build left
behind in offline runs (normal, token refresh, killed) and on the server after preflights.
No binary, no network, no account data."""
import fcntl
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from wf01 import appserver
from wf01.core import Blocked

PIN = json.loads((Path(appserver.__file__).resolve().parents[1] / "MANIFEST.json").read_bytes())["cli_pins"]["codex"]["path"]
ALIASES = ("apply_patch", "applypatch", "codex-linux-sandbox")
THREAD = "01a2747b-ef1d-76c1-b052-a2c3381a8bb6"
SECRET = b'{"tokens":"fake-secret"}'


class Home(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.home = self.root / "private" / ".codex"
        self.directory(self.root / "private")
        self.directory(self.home)
        self.client = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
        self.auth = self.file("auth.json", SECRET, 0o600)
        self.sessions = self.directory(self.home / "sessions")
        self.config = self.file("config.toml", b"", 0o644)
        self.processes = []                            # other live processes of the client user

    # -- builders -----------------------------------------------------------
    def directory(self, path, mode=0o700):
        path.mkdir(exist_ok=True)
        path.chmod(mode)
        return path

    def file(self, name, content=b"", mode=0o640):
        path = self.home / name
        if path.exists():
            path.chmod(0o600)
        path.write_bytes(content)
        path.chmod(mode)
        return path

    def alias_dir(self, name="codex-arg0mm5Alw", target=PIN):
        self.directory(self.home / "tmp", 0o750)
        self.directory(self.home / "tmp/arg0-linux")
        folder = self.directory(self.home / "tmp/arg0-linux" / name, 0o750)
        self.file(f"tmp/arg0-linux/{name}/.lock")
        for alias in ALIASES:
            if not (folder / alias).is_symlink():
                (folder / alias).symlink_to(target)
        return folder

    def server_preflight(self):
        for base in ("goals_1", "logs_2", "memories_1", "queue_1", "state_5", "thread_history_1"):
            for suffix in ("", "-shm", "-wal"):
                self.file(base + ".sqlite" + suffix, b"x")
        self.file("installation_id", b"00000000-0000-0000-0000-000000000000", 0o644)
        self.file("models_cache.json", b"{}")
        self.file(".sandbox_migration", b"v1\n", 0o600)
        self.directory(self.home / "tmp", 0o750)
        self.directory(self.home / "shell_snapshots", 0o750)
        self.directory(self.home / "thread-writer-locks", 0o750)

    def finished_run(self):
        self.server_preflight()
        self.file("auth.json.lock", mode=0o600)
        self.file("auth.lock")
        self.file(".sqlite-maintenance.lock")
        for suffix in ("", "-shm", "-wal"):
            self.file("turn_metadata_1.sqlite" + suffix, b"x")
        self.file("thread-writer-locks/.coordination.lock")
        self.directory(self.home / "tmp/arg0-linux")

    def killed_run(self):
        self.finished_run()
        self.file(f"thread-writer-locks/{THREAD}.lock")
        self.file(f"shell_snapshots/{THREAD}.1797250608929329691.sh", b"export LANG=C.UTF-8\n")
        self.file("state_5.sqlite-journal", b"x")
        self.alias_dir()

    def check(self):
        sessions, config = self.sessions, self.config
        original = Path.lstat

        def lstat(path):
            st = original(path)
            if path == config and not stat.S_ISLNK(st.st_mode):
                return os.stat_result((stat.S_IFREG | 0o444, st.st_ino, st.st_dev, st.st_nlink, 0, 0, st.st_size, 0, 0, 0))
            return st

        mounts = f"1 0 0:1 / {sessions} rw - tmpfs tmpfs rw\n2 0 0:2 /empty {config} ro,nodev - tmpfs tmpfs ro"
        real_read = Path.read_text

        def read_text(path, *args, **kwargs):
            return mounts if str(path) == "/proc/self/mountinfo" else real_read(path, *args, **kwargs)

        with (patch.object(Path, "lstat", lstat), patch.object(Path, "read_text", read_text),
              patch.object(appserver, "trusted_file", return_value=config),
              patch.object(appserver, "client_processes", lambda uid: self.processes)):
            appserver.check_client_home(self.home, sessions, self.client)

    def refused(self):
        with self.assertRaisesRegex(Blocked, "unsafe client home"):
            self.check()


class SequentialRuns(Home):
    def test_sequence_needs_no_manual_cleanup(self):
        self.check()                                   # first start, empty home
        for _ in range(3):
            for layout in (self.server_preflight, self.finished_run, self.killed_run):
                layout()
                self.check()                           # the next start is accepted as is
        self.assertEqual(self.auth.read_bytes(), SECRET)
        self.assertEqual(stat.S_IMODE(self.auth.stat().st_mode), 0o600)
        self.assertTrue((self.home / "thread-writer-locks" / f"{THREAD}.lock").exists())  # the client's own job

    def test_token_rewrite_keeps_working(self):
        self.finished_run()
        for round_ in range(3):
            replacement = self.file(".auth-Ab12Cd", SECRET + b" %d" % round_, 0o600)
            os.replace(replacement, self.auth)         # what the client does on refresh
            self.check()

    def test_interrupted_writes_are_removed_unread(self):
        self.finished_run()
        copy = self.file(".auth-Ab12Cd", SECRET, 0o600)
        marker = self.file(".tmpAb12Cd", b"v1\n", 0o600)
        real_open = Path.open

        def guarded(path, *args, **kwargs):
            self.assertNotIn(path, (copy, self.auth), "account data must not be opened")
            return real_open(path, *args, **kwargs)

        with patch.object(Path, "open", guarded):
            self.check()
        self.assertFalse(copy.exists() or marker.exists())
        self.assertEqual(self.auth.read_bytes(), SECRET)


class Refused(Home):
    def test_arbitrary_names(self):
        self.finished_run()
        for name in ("extra", "hooks.json", "history.jsonl", "AGENTS.md", "cloud-config-bundle-cache.json",
                     "state_6.sqlite", "state_5.sqlite.bak", "auth.json.bak", ".auth-short", ".auth-toolong12",
                     ".tmp", ".env", "version.json"):
            with self.subTest(name=name):
                path = self.file(name, mode=0o600)
                self.refused()
                path.unlink()
        for name in ("db-backups", "log", "rules", "plugins", "cache", "memories", "secrets"):
            with self.subTest(name=name):
                path = self.directory(self.home / name)
                self.refused()
                path.rmdir()
        self.check()

    def test_each_new_artifact_type_is_strict(self):
        self.killed_run()
        files = ["auth.json.lock", "auth.lock", ".sqlite-maintenance.lock", ".sandbox_migration",
                 "turn_metadata_1.sqlite", "state_5.sqlite-journal", f"thread-writer-locks/{THREAD}.lock",
                 f"shell_snapshots/{THREAD}.1797250608929329691.sh", "tmp/arg0-linux/codex-arg0mm5Alw/.lock"]
        source = self.root / "source"
        source.write_bytes(b"v1\n")
        source.chmod(0o600)
        for name in files:
            path = self.home / name
            keep, mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
            for label, make in (("symlink", lambda: path.symlink_to(source)), ("hardlink", lambda: os.link(source, path)),
                                ("fifo", lambda: os.mkfifo(path, 0o600)), ("directory", lambda: path.mkdir(0o700)),
                                ("group-writable", lambda: self.file(name, keep, 0o660)),
                                ("world-readable", lambda: self.file(name, keep, 0o604)),
                                ("executable", lambda: self.file(name, keep, 0o700))):
                with self.subTest(name=name, attack=label):
                    path.unlink()
                    make()
                    self.refused()
                    shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
                    self.file(name, keep, mode)
        self.check()

    def test_wrong_owner_and_group(self):
        self.killed_run()
        for name in (".sandbox_migration", "auth.lock", "shell_snapshots", "thread-writer-locks", "tmp"):
            for uid, gid in ((self.client.pw_uid + 1, self.client.pw_gid), (self.client.pw_uid, self.client.pw_gid + 1)):
                with self.subTest(name=name, uid=uid, gid=gid), self.assertRaises(Blocked):
                    appserver.check_native_entries(self.home, {name}, SimpleNamespace(pw_uid=uid, pw_gid=gid))

    def test_contents_and_sizes(self):
        self.finished_run()
        for name, content, mode in (("auth.lock", b"x", 0o640), ("auth.json.lock", b"x", 0o600),
                                    ("thread-writer-locks/.coordination.lock", b"x", 0o640),
                                    (".sandbox_migration", b"v2\n", 0o600), (".sandbox_migration", b"v1\nmore", 0o600),
                                    (f"shell_snapshots/{THREAD}.1.sh", b"x" * (appserver.MAX_SNAPSHOT + 1), 0o640)):
            with self.subTest(name=name, content=content[:8]):
                path = self.home / name
                before = path.read_bytes() if path.exists() else None
                self.file(name, content, mode)
                self.refused()
                path.unlink() if before is None else self.file(name, before, mode)
        self.check()

    def test_names_inside_allowed_directories(self):
        self.finished_run()
        for name in ("thread-writer-locks/other.lock", "thread-writer-locks/" + THREAD, "shell_snapshots/run.sh",
                     f"shell_snapshots/{THREAD}.sh", "tmp/stray"):
            with self.subTest(name=name):
                path = self.file(name)
                self.refused()
                path.unlink()
        self.check()

    def test_alias_directory(self):
        self.finished_run()
        source = self.root / "evil"
        source.touch()
        for target in (str(source), str(self.auth), PIN + "x", "../../../auth.json"):
            with self.subTest(target=target):
                folder = self.alias_dir(target=target)
                self.refused()
                shutil.rmtree(folder)
        folder = self.alias_dir("codex-arg0BAD")
        self.refused()
        shutil.rmtree(folder)
        for extra in ("other-alias", "apply_patch.sh"):
            with self.subTest(extra=extra):
                folder = self.alias_dir()
                (folder / extra).symlink_to(PIN)
                self.refused()
                shutil.rmtree(folder)
        folder = self.alias_dir()
        (folder / "apply_patch").unlink()
        (folder / "apply_patch").write_bytes(b"#!/bin/sh\n")      # a real file in place of the link
        self.refused()
        (folder / "apply_patch").unlink()
        (folder / "apply_patch").mkdir(0o700)
        self.refused()
        shutil.rmtree(folder)
        (self.home / "tmp/arg0-linux/codex-arg0mm5Alw").symlink_to(self.root)
        self.refused()

    def test_suspicious_leftover_is_neither_removed_nor_followed(self):
        self.finished_run()
        victim = self.root / "victim"
        victim.write_bytes(b"keep")
        victim.chmod(0o600)
        path = self.home / ".auth-Ab12Cd"
        for label, make in (("symlink", lambda: path.symlink_to(victim)), ("hardlink", lambda: os.link(victim, path)),
                            ("readable", lambda: self.file(path.name, b"x", 0o640)),
                            ("oversized", lambda: self.file(path.name, b"x" * 65537, 0o600)),
                            ("directory", lambda: path.mkdir(0o700))):
            with self.subTest(label=label):
                good = self.file(".tmpAb12Cd", b"v1\n", 0o600)
                make()
                self.refused()
                self.assertTrue(os.path.lexists(path) and good.exists())   # nothing removed
                self.assertEqual(victim.read_bytes(), b"keep")
                path.rmdir() if path.is_dir() and not path.is_symlink() else path.unlink()
        good.unlink()
        wrong = SimpleNamespace(pw_uid=self.client.pw_uid + 1, pw_gid=self.client.pw_gid)
        self.file(path.name, b"x", 0o600)
        with self.assertRaises(Blocked):
            appserver.discard_interrupted_writes(self.home, wrong)
        self.assertTrue(path.exists())

    def test_leftover_stays_while_someone_is_writing(self):
        self.finished_run()
        copy = self.file(".auth-Ab12Cd", b"x", 0o600)
        with open(self.home / "auth.json.lock", "rb+") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.refused()
            self.assertTrue(copy.exists())
        self.check()
        self.assertFalse(copy.exists())

    def test_lock_replaced_by_link(self):
        self.finished_run()
        copy = self.file(".auth-Ab12Cd", b"x", 0o600)
        (self.home / "auth.json.lock").unlink()
        (self.home / "auth.json.lock").symlink_to(self.auth)
        self.refused()
        self.assertTrue(copy.exists())
        self.assertEqual(self.auth.read_bytes(), SECRET)


class LockAndWriters(Home):
    """Nothing is removed unless the lock is a sound file and nobody else of the client user is alive."""

    def setUp(self):
        super().setUp()
        self.finished_run()
        self.lock = self.home / "auth.json.lock"
        self.copy = self.file(".auth-Ab12Cd", b"x", 0o600)
        self.marker = self.file(".tmpAb12Cd", b"v1\n", 0o600)

    def kept(self):
        self.refused()
        self.assertTrue(self.copy.exists() and self.marker.exists())
        self.assertEqual(self.auth.read_bytes(), SECRET)

    def test_unsound_lock_file(self):
        source = self.root / "other"
        source.touch()
        source.chmod(0o600)
        for label, make in (("symlink", lambda: self.lock.symlink_to(source)),
                            ("hardlink", lambda: os.link(source, self.lock)),
                            ("fifo", lambda: os.mkfifo(self.lock, 0o600)),
                            ("directory", lambda: self.lock.mkdir(0o700)),
                            ("group-writable", lambda: self.file(self.lock.name, b"", 0o660)),
                            ("world-readable", lambda: self.file(self.lock.name, b"", 0o604)),
                            ("executable", lambda: self.file(self.lock.name, b"", 0o700)),
                            ("not empty", lambda: self.file(self.lock.name, b"x", 0o600))):
            with self.subTest(label=label):
                self.lock.unlink()
                make()
                self.kept()
                self.lock.rmdir() if self.lock.is_dir() and not self.lock.is_symlink() else self.lock.unlink()
                self.file(self.lock.name, b"", 0o600)

    def test_lock_of_another_owner_or_group(self):
        real = os.fstat
        for index in (4, 5):                           # st_uid, st_gid
            def foreign(fd):
                values = list(real(fd))
                values[index] += 1
                return os.stat_result(values)

            with self.subTest(index=index), patch.object(appserver.os, "fstat", foreign):
                self.kept()

    def test_lock_swapped_while_being_taken(self):
        real = fcntl.flock

        def swap(fd, operation):
            real(fd, operation)
            self.lock.unlink()
            self.file(self.lock.name, b"", 0o600)

        with patch.object(appserver.fcntl, "flock", swap):
            self.kept()

        with patch.object(appserver.fcntl, "flock", lambda fd, op: (real(fd, op), self.lock.unlink())):
            self.kept()                                # the name is gone altogether

    def test_live_client_process_keeps_leftovers(self):
        self.processes = [4242]
        self.kept()
        self.copy.unlink()                             # the unlocked marker alone is protected too
        self.refused()
        self.assertTrue(self.marker.exists())
        self.processes = []
        self.check()
        self.assertFalse(self.marker.exists())

    def test_process_list_unavailable(self):
        def broken(uid):
            raise PermissionError("proc")

        with patch.object(appserver, "client_processes", broken), self.assertRaises(Blocked):
            appserver.discard_interrupted_writes(self.home, self.client)
        self.assertTrue(self.copy.exists())

    def test_no_leftovers_needs_no_process_scan(self):
        self.copy.unlink()
        self.marker.unlink()
        self.processes = [4242]
        self.check()                                   # an ordinary start is not affected

    def test_real_process_scan(self):
        child = subprocess.Popen(["sleep", "30"])
        try:
            found = appserver.client_processes(os.getuid())
            self.assertIn(child.pid, found)
            self.assertNotIn(os.getpid(), found)
            self.assertEqual(appserver.client_processes(4294000000), [])
        finally:
            child.kill()
        os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT)               # dead, deliberately not reaped
        self.assertNotIn(child.pid, appserver.client_processes(os.getuid()))   # zombie, not yet reaped
        child.wait()


if __name__ == "__main__":
    unittest.main()

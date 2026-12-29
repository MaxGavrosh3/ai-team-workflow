"""Read-only process observation. Decisions are persisted by the controller."""
import json
import os
import shutil
import stat
import time
from pathlib import Path
from .config import regular_stream, artifact_sha, file_sha
from .core import Blocked, valid_invocation
from .worker import proc_executable_sha, proc_stat


WORKER_ERRORS = frozenset((
    "BlockingIOError", "ChildProcessError", "ConnectionError", "FileExistsError", "FileNotFoundError", "IsADirectoryError",
    "NotADirectoryError", "OSError", "PermissionError", "ProcessLookupError", "TimeoutError", "JSONDecodeError",
    "KeyError", "TypeError", "ValueError", "UnicodeDecodeError", "UnicodeEncodeError", "UnicodeError"))


def read_record(directory, name):
    path = directory / name
    try:
        with regular_stream(path) as f:
            data = f.read(65537)
    except FileNotFoundError:
        return None
    if len(data) > 65536:
        raise Blocked("invalid worker record")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise Blocked("invalid worker record")
    return value


def delta(path, offset, skipping=False):
    if not path.exists():
        return 0, offset, [], skipping
    if not stat.S_ISREG(path.lstat().st_mode):
        raise Blocked("unexpected stream type")
    size = path.stat().st_size
    if size < offset:
        raise Blocked("worker stream truncated")
    events = []
    with regular_stream(path) as stream:
        stream.seek(offset)
        # Bound work per tick and retain the beginning of an incomplete line.
        chunk = stream.read(1024 * 1024)
        boundary = chunk.rfind(b"\n") + 1
        if not boundary and (skipping or len(chunk) == 1024 * 1024):
            return size, offset + len(chunk), events, True
        start = chunk.find(b"\n") + 1 if skipping else 0
        for line in chunk[start:boundary].splitlines():
            try:
                event = json.loads(line)
                if isinstance(event, dict):
                    events.append(event)
            except (ValueError, UnicodeError):
                continue
    return size, offset + boundary, events, False


def observe(marker, directory, unit, *, proc=None, now=None):
    instant = time.time() if now is None else now
    prev = marker["observed"]
    directory = Path(directory)
    if directory.is_symlink():
        raise Blocked("unsafe run directory")
    started = read_record(directory, "started")
    exit_record = read_record(directory, "exit.json")
    beat = (read_record(directory, "heartbeat.json") or {}) if exit_record is None else {}
    obs = {k: beat[k] for k in ("seq", "at", "child_state", "tree_cpu_ticks", "children",
                                   "active_children", "aux_bytes") if k in beat}
    obs.update(unit_state=unit["ActiveState"], at_epoch=instant, started=started, exit=exit_record,
               identity=None, interactive=False)
    stable = ("pid", "start_ticks", "boot_id")

    def compare(expected, role):
        pid = expected["pid"]
        if type(pid) is not int or pid < 1:
            raise Blocked("invalid process identity")
        if proc is not None:
            actual = proc(pid)
        else:
            actual = dict(pid=pid, boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                          start_ticks=proc_stat(pid)[1])
            if any(actual[k] != expected[k] for k in stable):
                return False
            for key, reader in (("exe_sha256", proc_executable_sha),
                                ("argv_sha256", lambda p: file_sha(f"/proc/{p}/cmdline"))):
                try:
                    actual[key] = reader(pid)
                except PermissionError:
                    continue
                except OSError:
                    obs["attributes_unconfirmed"] = True
            actual["state"], actual["start_ticks"], _ = proc_stat(pid)
        if any(actual[k] != expected[k] for k in stable):
            return False
        reported = beat.get(role + "_identity")
        for key in ("exe_sha256", "argv_sha256"):
            if key in actual:
                value = actual[key]
            elif (isinstance(reported, dict) and all(reported.get(k) == expected[k] for k in stable)
                  and key in reported):
                value = reported[key]
                obs.setdefault("worker_reported_attributes", {})[role + "." + key] = "worker_uid"
            else:
                continue
            if value != expected.get(key):
                obs["attributes_unconfirmed"] = True
        if role == "child" and actual.get("state") == "Z":
            # Only fresh kernel samples of the same child can establish persistence.
            since = prev.get("zombie_since") if prev.get("child_fingerprint") == expected else None
            obs["zombie_since"] = instant if since is None else since
        return True

    if started and exit_record is None:
        expected = marker.get("fingerprint") or started
        try:
            same_process = compare(expected, "wrapper")
            bound = (started == expected and started["job_sha256"] == marker["job_sha256"]
                     and started["unit"] == marker["unit"])
            main_pid = int(unit.get("MainPID", started["pid"]))
            if not bound or not same_process:
                obs["identity"] = False
            elif unit["ActiveState"] == "active" and main_pid and unit.get("InvocationID"):
                obs["identity"] = (unit["InvocationID"] == started["invocation_id"] and main_pid == started["pid"])
            else:
                obs["attributes_unconfirmed"] = True
            child = read_record(directory, "child.json")
            if child and obs["identity"]:
                expected_child = marker.get("child_fingerprint") or child
                obs["child_fingerprint"] = expected_child
                try:
                    obs["identity"] = (all(child[k] == expected_child[k] for k in stable)
                                       and compare(expected_child, "child"))
                except (FileNotFoundError, ProcessLookupError):
                    # Wrapper can still be flushing a completed child.
                    obs["attributes_unconfirmed"] = True
        except (FileNotFoundError, ProcessLookupError):
            obs["wrapper_missing"] = True
    if exit_record is None and (obs.get("wrapper_missing") or obs["identity"] is False
                                or unit["ActiveState"] in ("failed", "inactive")):
        obs["exit"] = read_record(directory, "exit.json")

    # Older markers may have latched a generic error. Only carry confirmed terminals.
    terminal_at = prev.get("terminal_at") if prev.get("terminal_confirmed") else None
    for name in ("stderr", "stdout"):
        size, offset, events, skipping = delta(directory / name, prev.get(name + "_offset", 0), prev.get(name + "_skip", False))
        obs[name + "_skip"] = skipping
        obs[name + "_bytes"], obs[name + "_offset"] = size, offset
        if size > prev.get(name + "_bytes", 0) or obs.get("aux_bytes", 0) > prev.get("aux_bytes", 0):
            terminal_at = None
        if name == "stdout":
            for event in events:
                terminal = event.get("type") == "turn.failed" or (event.get("type") == "result" and event.get("is_error") is True)
                terminal_at = instant if terminal else None
                if event.get("type") in ("approval.requested", "input.required", "permission_request"):
                    obs["interactive"] = True
            if offset < size:
                terminal_at = None
    obs.update(terminal_at=terminal_at, terminal_confirmed=terminal_at is not None)
    obs["disk_full"] = shutil.disk_usage(directory.parent).free == 0
    return obs


def classify(prev, obs, *, cap=512 << 20, heartbeat_interval=15):
    if obs.get("disk_full") or obs.get("scope_violation") or max(obs.get("stdout_bytes", 0), obs.get("stderr_bytes", 0)) > cap:
        return "critical"
    if obs.get("exit") is not None:
        return "exited"
    if obs.get("wrapper_missing"):
        return "uncertain"
    zombie_since = obs.get("zombie_since")
    if (obs.get("unit_state") in ("failed", "inactive") or obs.get("interactive")
            or zombie_since is not None and obs["at_epoch"] - zombie_since >= 60):
        return "blocked_confirmed"
    if obs.get("identity") is False:
        return "critical"
    terminal = obs.get("terminal_at")
    if terminal is not None and obs["at_epoch"] - terminal >= 60:
        return "blocked_confirmed"
    if obs.get("attributes_unconfirmed") or obs.get("scope_unavailable") or obs.get("unit_state") != "active":
        return "supervision_lost"
    if obs.get("seq") == prev.get("seq") and obs["at_epoch"] - prev.get("beat_changed_at", obs["at_epoch"]) >= heartbeat_interval * 2:
        return "supervision_lost"
    if any(obs.get(k, 0) > prev.get(k, 0) for k in ("stdout_bytes", "stderr_bytes", "aux_bytes")):
        return "progress"
    if obs.get("tree_cpu_ticks", 0) > prev.get("tree_cpu_ticks", 0) or obs.get("active_children"):
        return "working_silent"
    return "idle_silent"


def recover(marker, obs):
    if obs.get("exit") is not None:
        return "complete"
    if obs.get("started") and marker.get("fingerprint") and obs.get("identity") and obs.get("unit_state") == "active":
        return "resume"
    return "uncertain"


def verify_exit(marker, directory, rec, *, stopped=False):
    started = read_record(directory, "started")
    if (not started or started["job_sha256"] != marker["job_sha256"] or started["unit"] != marker["unit"]
            or (marker.get("fingerprint") and marker["fingerprint"] != started)
            or not valid_invocation(marker.get("systemd_invocation_id")) or rec.get("invocation_id") != marker["systemd_invocation_id"]
            or rec.get("invocation_id") != started["invocation_id"]
            or rec.get("job_sha256") != marker["job_sha256"]):
        raise Blocked("worker exit or invocation mismatch")
    if type(rec.get("returncode")) is not int or (not stopped and rec["returncode"] != 0):
        reason = rec.get("reason")
        from .appserver import public_error
        if marker.get("role") == "codex_dev" and rec.get("returncode") == 74 and isinstance(reason, str) and public_error(reason):
            raise Blocked(reason)
        # An operating-system failure is recorded as the exception's class name only.
        if (marker.get("role") == "codex_dev" and rec.get("returncode") == 74 and isinstance(reason, str)
                and reason in WORKER_ERRORS):
            raise Blocked("developer worker failed: " + reason)
        raise Blocked("worker exit or invocation mismatch")
    for name in ("stdout", "stderr"):
        if stopped and rec["returncode"] != 0 and not os.path.lexists(directory / name) and name + "_sha256" not in rec:
            continue
        if (directory / name).is_symlink() or artifact_sha(directory / name) != rec.get(name + "_sha256"):
            raise Blocked("worker stream digest mismatch")


class StreamDigests:
    """Hash appended bytes once per controller lifetime, including partial last lines."""
    def __init__(self):
        self.cache = {}

    def summary(self, directory, obs, previous):
        import hashlib
        result = {}
        for name in ("stdout","stderr"):
            path = directory/name
            if not path.exists():
                continue
            size = obs[name+"_bytes"]
            with regular_stream(path) as f:
                inode = os.fstat(f.fileno()).st_ino
                old_inode, offset, sha = self.cache.get(path, (inode,0,hashlib.sha256()))
                if inode != old_inode or offset > size:
                    raise Blocked("worker stream replaced")
                prior = previous.get(name, {})
                if offset == 0 and prior.get("bytes",0):
                    boundary = prior["bytes"]
                    if boundary > size:
                        raise Blocked("worker stream truncated")
                    self.extend(f,sha,boundary)
                    if sha.hexdigest() != prior["sha256"]:
                        raise Blocked("worker stream prefix changed")
                    offset = boundary
                f.seek(offset)
                self.extend(f,sha,size-offset)
                result[name] = dict(bytes=size,sha256=sha.hexdigest())
                self.cache[path] = (inode,size,sha)
        return result

    @staticmethod
    def extend(f,sha,count):
        while count:
            chunk = f.read(min(count,256*1024))
            if not chunk:
                raise Blocked("short worker stream")
            sha.update(chunk)
            count -= len(chunk)

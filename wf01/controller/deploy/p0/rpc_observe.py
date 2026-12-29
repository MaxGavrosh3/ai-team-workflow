"""Private observation of one installed no-turn preflight in a credential-free Q unit."""
import errno, pwd, stat
import os
import re
import select
import sys
from pathlib import Path


def stderr_class(data):
    data = data.lower()
    signatures = (
        (b"unknown configuration field", "unknown-config"),
        (b"read-only file system", "filesystem-read-only"),
        (b"permission denied", "permission-denied"),
        (b"operation not permitted", "operation-not-permitted"),
        (b"no such file or directory", "path-missing"),
        (b"unable to open database file", "sqlite-open"),
        (b"database is locked", "sqlite-locked"),
        (b"failed to lookup address", "dns-lookup"),
        (b"network is unreachable", "network-unreachable"),
        (b"connection refused", "connection-refused"),
        (b"timed out", "timeout"),
    )
    for needle, label in signatures:
        if needle in data:
            return label
    return "unclassified" if data else "empty"


def exact_config_error(data):
    message = b"Failed to read config file /var/lib/sz-wf01/home-client/.codex/config.toml: Permission denied (os error 13)"
    return any(line in (message, b"Error: " + message) for line in data.splitlines())


def inspect_config(path, flags, fixed):
    st = path.lstat()
    if "ro" not in flags or (fixed and "nodev" not in flags):
        print("config_mount=unexpected", flush=True)
        raise ValueError()
    if fixed:
        from wf01.appserver import verify_empty_config
        verify_empty_config(path, flags)
        kind = "empty-0444"
    else:
        if not (stat.S_ISCHR(st.st_mode) and st.st_rdev == os.makedev(1,3) and st.st_uid == st.st_gid == 0):
            print("config_kind=invalid", flush=True)
            raise ValueError()
        kind = "chr-1-3"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        os.close(fd)
        result = "ok"
    except OSError as e:
        result = errno.errorcode.get(e.errno, "UNKNOWN")
    nodev = "yes" if "nodev" in flags else "no"
    print(f"config_kind={kind} config_nodev={nodev} config_open={result}", flush=True)
    if fixed and result != "ok":
        raise ValueError()


def native_origin(data):
    # Fixed hints only. Never return paths, tokens, RPC text or arbitrary substrings.
    if re.fullmatch(rb"(?:error: )?(?:permission denied|read-only file system|no such file or directory|operation not permitted) \(os error [0-9]{1,3}\)\r?\n?", data):
        return "bare-os-error"
    for token, label in (
        (b"panicked at", "panic"), (b"failed to read config file", "config-read"),
        (b"failed to load config", "config-load"), (b"error loading config", "config-load"),
        (b"state db", "state-db"), (b"state_", "state-db"), (b"sqlite", "state-db"),
        (b"/sessions", "sessions"), (b"arg0", "arg0"), (b"sandbox", "sandbox"),
        (b"failed to initialize logging", "logging"), (b"logs_", "logging"),
        (b"failed to create directory", "mkdir"), (b"temporary directory", "tmp"),
        (b"codex_home", "codex-home"), (b"error:", "other-error"),
    ):
        if token in data:
            return label


def drain(stream, stop_fd, *, before=False):
    prefix = bytearray()
    while True:
        ready, _, _ = select.select([stream, stop_fd], [], [])
        if stop_fd in ready:
            os.set_blocking(stream.fileno(), False)
        data = stream.read1(65537 if before else 8192)
        if not data:
            break
        prefix.extend(data[:(65537 if before else 65536) - len(prefix)])
        if stop_fd in ready:
            break
    lower = prefix.lower()
    helpers = ((b"exec-server", "exec-server"), (b"code-mode-host", "code-mode-host"),
               (b"codex-package", "package"), (b"codex-resources", "resources"),
               (b"bubblewrap", "bwrap"))
    if before:
        helpers += ((b"bwrap", "bwrap"), (b"voice-host", "voice-host"),
                    (b"codex-path/", "package"), (b"codex-linux-sandbox", "sandbox"))
        if len(prefix) > 65536:
            print("native_origin=overflow", flush=True)
        elif len(prefix.splitlines()) == 1 and exact_config_error(prefix):
            print("native_exact=config-EACCES", flush=True)
        else:
            origin = native_origin(lower)
            if origin:
                print("native_origin=" + origin, flush=True)
    elif exact_config_error(prefix):
        print("native_exact=config-EACCES", flush=True)
    for token, label in helpers:
        if token in lower:
            print("native_dependency=package-reference", flush=True)
            if before:
                print("native_origin=" + label, flush=True)
            break
    print("native_stderr=" + stderr_class(prefix), flush=True)
    # Native Rust errors often end in "(os error N)". Never publish surrounding text.
    for number in set(re.findall(rb"\(os error ([0-9]{1,3})\)", prefix)):
        label = errno.errorcode.get(int(number))
        if label:
            print("native_errno=" + label, flush=True)
    # The installed wrapper accepts only its own public categories.
    return "other" if prefix else "empty"


def main():
    stage = "installed-config"
    try:
        sys.path.insert(0, "/opt/sz-wf01/current")
        from wf01 import appserver, worker
        from wf01.config import installed
        rid = sys.argv[1]
        if not re.fullmatch(r"Q-[0-9a-f-]{36}", rid):
            raise ValueError()
        cfg = installed()
        home = Path(cfg["codex_home"])
        stage = "synthetic-mounts"
        mountinfo = {line.split()[4]: line.split()[5].split(",")
                     for line in Path("/proc/self/mountinfo").read_text().splitlines()}
        # Fail before native launch unless the synthetic parent is really mounted.
        expected = sys.argv[2]
        st = home.parent.stat()
        if (f"{st.st_dev}:{st.st_ino}" != expected or str(home.parent) not in mountinfo
                or "ro" not in mountinfo["/run"] or "ro" not in mountinfo[str(home / "config.toml")]
                or not (home / "sessions").samefile("/run/sz-wf01-codex-" + rid)):
            raise ValueError()
        print("run=ro config=ro sessions=invocation-bind home=synthetic", flush=True)
        if os.getuid() != pwd.getpwnam("sz-wf01-client").pw_uid:
            raise ValueError()
        if sys.argv[3] not in ("before", "after"):
            raise ValueError()
        before = sys.argv[3] == "before"
        inspect_config(home/"config.toml", mountinfo[str(home/"config.toml")], not before)
        for label, path in (("run", Path("/run")), ("sessions", home / "sessions"),
                            ("tmp", Path("/tmp")), ("workspace", Path(cfg["workspaces"]) / rid)):
            mode = "yes" if os.access(path, os.W_OK) else "no"
            print(f"access_w_ok={label} result={mode}", flush=True)
        appserver._stderr_prefix = lambda stream, stop: drain(stream, stop, before=before)
        original = appserver.Rpc

        class ObservedRpc(original):
            def __init__(self, read, send):
                def checked_send(row):
                    nonlocal stage
                    method = row["method"]
                    if method not in ("initialize", "initialized"):
                        raise ValueError()
                    stage = method
                    print("stage=" + method, flush=True)
                    send(row)
                    if method=="initialized":
                        raise RuntimeError("initialize-verified")
                def checked_read():
                    row = read()
                    if isinstance(row, dict) and "error" in row:
                        raise ValueError("rpc-error")
                    return row
                super().__init__(checked_read if before else read, checked_send)

        appserver.Rpc = ObservedRpc
        capture = appserver.produce

        def observed_produce(*args, **kwargs):
            nonlocal stage
            stage = "native-setup"
            return capture(*args, **kwargs)

        appserver.produce = observed_produce
        stage = "worker-validation"
        worker.preflight(cfg, rid, rid, "gpt-6.2-astra", "high")
        raise ValueError()
    except Exception as exc:
        # Never render an exception, RPC object, traceback, or matched bytes.
        msg = str(exc)
        stream = re.fullmatch(r"private RPC (EOF|oversized frame|incomplete frame|broken pipe|child failed)"
                              r" \(child=(pending|-?[0-9]{1,3}), stderr=(other|empty)\)", msg)
        if stream:
            label = f"rpc={stream[1]} child={stream[2]}"
        elif isinstance(exc, RuntimeError) and msg=="initialize-verified" and stage=="initialized":
            label = "initialize-verified"
        elif isinstance(exc, OSError):
            label = "os=" + errno.errorcode.get(exc.errno, "UNKNOWN")
        elif stage == "worker-validation" and before:
            label = {"model_not_evidenced: unsafe client home": "client-home",
                     "unsafe private sessions directory": "sessions",
                     "unsafe capture owner or permissions": "capture-owner",
                     "invalid client run binding": "run-binding",
                     "cli_pin_mismatch": "cli-pin",
                     "project-local configuration or skills present": "project-config",
                     "model_not_evidenced: fresh private invocation sessions mount required": "sessions-bind"
                     }.get(msg, "validation-or-response")
        elif stage == "initialize" and before:
            label = {"rpc-error": "rpc-error",
                     "unexpected App Server CODEX_HOME": "home-mismatch",
                     "unexpected preflight notification": "unexpected-notification"}.get(msg, "invalid-response")
        else:
            label = "validation-or-response"
        print(f"stopped={stage} result={label} model_turns=0", flush=True)
        return 1


if __name__ == "__main__":
    sys.stdout = open("/run/sz-wf01-p0-result", "w", buffering=1)
    sys.exit(main())

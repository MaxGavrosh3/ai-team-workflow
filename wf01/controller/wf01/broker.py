"""Unix socket service for one pinned, read-only snapshot test at a time."""
import json
import os
import re
import socket
import subprocess
from pathlib import Path
from . import adapters
from .config import installed
from .core import Blocked, ID, atomic_file, canonical, digest, snapshot


def docker(args, seconds):
    env = adapters.minimal_env()
    host = os.environ.get("DOCKER_HOST")
    if host:
        if not host.startswith("unix:///"):
            raise Blocked("local Docker socket required")
        env["DOCKER_HOST"] = host
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          env=env, timeout=seconds, check=False)


def cleanup(name, runner):
    try:
        runner(["docker", "kill", name], 15)
    except (OSError, subprocess.TimeoutExpired):
        pass
    result = runner(["docker", "rm", "-f", name], 15)
    if result.returncode and "No such container" not in result.stderr:
        raise Blocked("container cleanup unconfirmed")


def restart(cfg, runner=None):
    runner = runner or docker
    result = runner(["docker", "ps", "-a", "--filter", "label=sz-wf01=1", "--format", "{{.Names}}"], 15)
    if result.returncode:
        raise Blocked("container inventory unavailable")
    for name in result.stdout.splitlines():
        if not re.fullmatch(r"sz-wf01-[A-Za-z0-9_-]+-[12]", name):
            raise Blocked("unexpected labelled container")
        cleanup(name, runner)
    for record in Path(cfg["broker_state"]).glob("*.json"):
        value = json.loads(record.read_bytes())
        if value.get("status") == "running":
            value.update(status="BLOCKED", reason="broker restart")
            atomic_file(record, canonical(value))


def execute(cfg, req, *, runner=None):
    runner = runner or docker
    if set(req) != {"snapshot_id","profile_id","attempt_id"} or req["profile_id"] != "tests" or req["attempt_id"] not in ("1","2"):
        raise Blocked("broker schema")
    parts = req["snapshot_id"].split("/")
    if len(parts) != 2 or not all(ID.fullmatch(v) for v in parts):
        raise Blocked("snapshot ID")
    root = Path(cfg["snapshots"]).resolve()
    directory = root.joinpath(*parts)
    if directory.resolve(strict=True) != directory:
        raise Blocked("unsafe snapshot path")
    paths = []
    for path in directory.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise Blocked("unsafe snapshot entry")
        if path.is_file():
            paths.append(str(path.relative_to(directory)))
    from .baseline import required_slice, verify_slice_snapshot
    from .taskprofile import for_task
    cfg = for_task(cfg, parts[0])
    allowed = required_slice(cfg)
    verify_slice_snapshot(allowed, directory, paths, allowed["writable"])
    full = snapshot(directory, paths)[0]
    profile = cfg["profiles"]["tests"]
    if not set(profile["required_tests"]).issubset(paths):
        raise Blocked("required tests absent")
    name = "sz-wf01-" + parts[1] + "-" + req["attempt_id"]
    record = Path(cfg["broker_state"]) / (name + ".json")
    if record.exists():
        saved = json.loads(record.read_bytes())
        if saved["full_tree_sha256"] != full or saved["request"] != req or saved["status"] == "running":
            raise Blocked("broker attempt conflict")
        return saved
    argv = adapters.docker_test_command(profile, directory, [i["image_id"] for i in cfg["profiles"].get("test_images", [])])
    argv[2:2] = ["--name", name, "--label", "sz-wf01=1"]
    value = dict(status="running", full_tree_sha256=full, request=req)
    atomic_file(record, canonical(value))
    try:
        proc = runner(argv, profile["timeout_seconds"])
        output = proc.stdout + "\n" + proc.stderr
        status, summary = adapters.runner_summary(output, proc.returncode, allowed)
        value.update(status=status, exit_code=proc.returncode, output_sha256=digest(output.encode()),
                     summary=summary)
    except subprocess.TimeoutExpired:
        cleanup(name, runner)
        value.update(status="BLOCKED", reason="test timeout")
    adapters.verify_frozen_snapshot(directory, paths, full)
    atomic_file(record, canonical(value))
    return value


def receive(conn):
    with conn.makefile("rb") as f:
        line = f.readline(16385)
    if len(line) > 16384 or not line.endswith(b"\n"):
        raise Blocked("broker frame")
    return json.loads(line)


def run_tests_via_broker(cfg, request):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(cfg["broker_socket"])
        sock.sendall(canonical(request) + b"\n")
        sock.settimeout(cfg["profiles"]["tests"]["timeout_seconds"] + 30)
        value = receive(sock)
        if "error" in value:
            raise Blocked(value["error"])
        return value


def main():
    cfg = installed()
    restart(cfg)
    with socket.socket(fileno=3) as listener:
        while True:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(5)
                try:
                    value = execute(cfg, receive(conn))
                except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as exc:
                    value = {"error": str(exc) if isinstance(exc, Blocked) else type(exc).__name__}
                try:
                    conn.sendall(canonical(value) + b"\n")
                except OSError:
                    pass


if __name__ == "__main__":
    main()

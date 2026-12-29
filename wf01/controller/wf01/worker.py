"""One systemd invocation owns one immutable job. The controller never parents the CLI."""
from functools import lru_cache
import json
import os
import re
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from . import adapters
from .config import file_sha, installed
from .core import Blocked, ID, atomic_file, canonical, digest, read_relative, safe_rel, sync_dir, valid_invocation


def now():
    return datetime.now(timezone.utc).isoformat()


def proc_stat(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return fields[0], int(fields[19]), int(fields[11]) + int(fields[12])


@lru_cache(maxsize=32)
def executable_digest(path, device, inode, size, changed_ns):
    return file_sha(path)


def proc_executable_sha(pid):
    path = f"/proc/{pid}/exe"
    st = os.stat(path)
    return executable_digest(path, st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns)


def identity(pid):
    if type(pid) is not int or pid < 1:
        raise Blocked("invalid process identity")
    return {"pid": pid, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "start_ticks": proc_stat(pid)[1], "exe_sha256": proc_executable_sha(pid),
            "argv_sha256": file_sha(f"/proc/{pid}/cmdline")}


def tree_stats(pid):
    queue, seen, cpu, active = [pid], set(), 0, 0
    while queue:
        child = queue.pop()
        if child in seen:
            continue
        seen.add(child)
        try:
            state, _, ticks = proc_stat(child)
            cpu += ticks
            active += int(child != pid and state == "R")
            for f in Path(f"/proc/{child}/task").glob("*/children"):
                queue.extend(map(int, f.read_text().split()))
        except (FileNotFoundError, ProcessLookupError):
            continue
    return cpu, len(seen) - 1, active


def family(role):
    if role in ("prepare", "workspace_prepare"):
        return "prepare"
    if role in ("codex", "codex_dev"):
        return "codex"
    if role in ("claude", "claude_spec", "claude_review", "claude_idea"):
        return "claude"
    raise Blocked("unknown worker role")


def clone_argv(mirror, repo):
    """The mirror belongs to another user. With --no-local Git starts upload-pack as a separate process, which ignores
    safe.directory given only to the clone itself ("dubious ownership"); hand it to that process as well."""
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", mirror) or ".." in mirror.split("/"):
        raise Blocked("mirror path unsafe for the upload-pack command")
    return ["git", "-c", "safe.directory=" + mirror, "clone", "--template=", "--no-local", "--bare",
            "--upload-pack=git -c safe.directory=" + mirror + " upload-pack", mirror, str(repo)]


RAW_ATTRIBUTES = b"* -text -eol -filter -ident\n"


def raw_checkout(repo):
    """The pinned tree is compared byte by byte with the mirror's blobs. In-tree .gitattributes (eol=crlf, text=auto)
    would make a checkout differ from its blob and look like an edit outside the scope; $GIT_DIR/info/attributes wins."""
    info = Path(repo) / "info"
    info.mkdir(mode=0o750, exist_ok=True)
    atomic_file(info / "attributes", RAW_ATTRIBUTES)


def run_paths(cfg, role, rid):
    if not ID.fullmatch(rid):
        raise Blocked("run ID")
    return tuple(Path(cfg[k]) / family(role) / rid for k in ("spool", "runs"))


def stop_matches(path, invocation, job_sha):
    try:
        return json.loads(path.read_bytes()) == {"invocation_id": invocation, "job_sha256": job_sha}
    except (OSError, ValueError):
        return False


def watch_stop(done, path, invocation, job_sha):
    while not done.wait(0.5):
        if stop_matches(path, invocation, job_sha):
            # Main process exit tears down this invocation's systemd control group.
            os._exit(76)


def execute(cfg, role, rid, *, popen=None, invocation=None):
    spool, out = run_paths(cfg, role, rid)
    job = json.loads((spool / "job.json").read_bytes())
    signed_hash = job.pop("job_sha256")
    from .taskprofile import for_job
    cfg = for_job(cfg, job)
    prompt = (spool / "prompt.txt").read_bytes()
    if (digest(job) != signed_hash or digest(prompt) != job["prompt_sha256"] or
            job["run_id"] != rid or family(job["role"]) != family(role)):
        raise Blocked("job binding mismatch")
    kind = job["kind"]
    if kind != {"codex_dev": "codex_exec", "workspace_prepare": "workspace_prepare",
                "claude_review": "claude_exec", "claude_spec": "claude_exec",
                "claude_idea": "claude_exec"}[job["role"]]:
        raise Blocked("job kind mismatch")
    invocation = invocation or os.environ.get("INVOCATION_ID")
    if not valid_invocation(invocation):
        raise Blocked("systemd invocation missing")
    out.mkdir(mode=0o750, exist_ok=True)
    sync_dir(out.parent)
    unit = f"sz-wf01-{family(role)}@{rid}.service"
    fp = dict(identity(os.getpid()), unit=unit, invocation_id=invocation, job_sha256=signed_hash)
    try:
        fd = os.open(out / "started", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    except FileExistsError:
        # Never replace the original invocation's exit or imply a running model exited.
        atomic_file(out / "refused.json", canonical({"refused": "already_started"}))
        return 75
    with os.fdopen(fd, "wb") as stream:
        stream.write(canonical(fp))
        stream.flush()
        os.fsync(stream.fileno())
    sync_dir(out)
    done = threading.Event()
    threading.Thread(target=watch_stop, args=(done, spool / "stop.json", invocation, signed_hash),
                     daemon=True).start()
    env = adapters.minimal_env()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PATH"] = cfg.get("worker_path", "/usr/local/bin:/usr/bin:/bin")
    cwd = job["cwd"]
    try:
        if kind == "workspace_prepare":
            # A worktree needs writable Git metadata. Keep it in a per-task copy.
            repo = Path(cfg["workspaces"]) / (".git-" + job["task_id"])
            if Path(cwd) != repo.parent / job["task_id"] or not ID.fullmatch(job["task_id"]):
                raise Blocked("workspace handoff binding mismatch")
            if os.path.lexists(cwd) or os.path.lexists(repo):
                raise Blocked("workspace already exists")
            mirror = cfg["mirror"]
            cloned = adapters.command(clone_argv(mirror, repo), cwd=cfg["workspaces"], timeout=30)
            if cloned.returncode:
                atomic_file(out / "stdout", cloned.stdout.encode())
                atomic_file(out / "stderr", cloned.stderr.encode())       # Git's own reason stays with the run
                raise Blocked("workspace repository preparation failed")
            raw_checkout(repo)
            argv = ["git", "-c", "core.hooksPath=/dev/null", "-C", str(repo), "worktree", "add", "-b", job["branch"], cwd, job["base_commit"]]
            result = adapters.command(argv, cwd=cfg["workspaces"], timeout=30)
            atomic_file(out / "stdout", result.stdout.encode())
            atomic_file(out / "stderr", result.stderr.encode())
            rc = result.returncode
            if rc == 0:
                # The tree and Git administration stay prep-owned. Only pinned source
                # files in this immutable job get a named client write ACL.
                from .core import safe_rel
                for name in job["allowed_paths"]:
                    target = Path(cwd) / safe_rel(name)
                    if (name not in cfg["slice"]["writable"] or target.resolve(strict=True) != target
                            or not target.is_file() or target.stat().st_nlink != 1):
                        raise Blocked("unsafe workspace handoff")
                    grant = adapters.command(["/usr/bin/setfacl", "-m", "u:sz-wf01-client:rw-", "--", str(target)],
                                             cwd=cwd, timeout=30)
                    if grant.returncode:
                        raise Blocked("workspace handoff failed")
        else:
            profile = cfg["profiles"][job["profile_id"]]
            pin = cfg["cli_pins"][family(role)]
            if kind == "codex_exec":
                from . import appserver
                from .core import dev_pair
                pair = dev_pair(job["profile"]["model"], job["profile"]["effort"])
                if (profile != {"role": "codex_dev", "selection": "subscription_catalog", "fallback": None}
                        or job["profile_id"] != "codex_main" or dict(profile, **pair) != job["profile"]):
                    raise Blocked("profile mismatch")
                transport = cfg.get("codex_transport", "appserver")
                if transport == "exec_jsonl":
                    if cfg.get("codex_isolation_verified") is not True:
                        appserver.require_native_isolation()
                    rc = run_exec(cfg, dict(job, job_sha256=signed_hash), invocation,
                                  spool / "prompt.txt", out, fp, popen)
                elif transport == "appserver" and "codex_transport" not in job:
                    def observe(process, args, raw):
                        def sample():
                            while process.poll() is None and not done.is_set():
                                try:
                                    beat(process, args, out, fp, (0, 0), raw.stat().st_size)
                                except OSError:
                                    pass
                                done.wait(cfg["heartbeat_interval"])
                        threading.Thread(target=sample, daemon=True).start()
                    rc = appserver.capture(cfg, dict(job, job_sha256=signed_hash), invocation, prompt, out, observe)
                else:
                    raise Blocked("unknown codex transport")
            else:
                if profile != job["profile"] or profile["role"] != job["role"] or profile.get("fallback") is not None:
                    raise Blocked("profile mismatch")
                argv = adapters.claude_command(profile["model"])
                argv[0] = pin["path"]
                if file_sha(argv[0]) != pin["sha256"]:
                    raise Blocked("cli_pin_mismatch")
                env["HOME"] = cfg["homes"]["claude"]
                env.update(CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_AUTOUPDATER="1",
                           LD_LIBRARY_PATH="/opt/sz-wf01/claude-egress/lib")
                argv = ["/opt/sz-wf01/claude-egress/bin/ip2unix", "-f",
                        "/opt/sz-wf01/current/deploy/claude/ip2unix.rules", "--", *argv]
                rc = stream_child(argv, cwd, env, spool / "prompt.txt", out, fp, cfg, popen)
        result = {"returncode": rc, "signal": -rc if rc < 0 else None}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        result = {"returncode": 74, "reason": str(exc) if isinstance(exc, Blocked) else type(exc).__name__}
    for name in ("stdout", "stderr"):
        if (out / name).is_file():
            result[name + "_sha256"] = file_sha(out / name)
    atomic_file(out / "exit.json", canonical(dict(result, ended_at=now(), job_sha256=signed_hash,
                                                  invocation_id=invocation)))
    done.set()
    return result["returncode"]


def restore_start_files(job, spool):
    """Undo what an interrupted run left in the writable files. Only their content changes:
    the client cannot create, rename or delete entries, and the file keeps its inode and ACL."""
    if "start_files" not in job:
        return
    if set(job["start_files"]) != set(job["allowed_paths"]):
        raise Blocked("start content binding")
    for number, name in enumerate(job["allowed_paths"]):
        data = read_relative(spool, f"before/{number}")
        if digest(data) != job["start_files"][name]:
            raise Blocked("recorded start content differs")
        fd = os.open(Path(job["cwd"]) / safe_rel(name), os.O_RDWR | os.O_NOFOLLOW)
        with os.fdopen(fd, "r+b") as stream:
            entry = os.fstat(stream.fileno())
            if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1:
                raise Blocked("unsafe writable file")
            if stream.read(len(data) + 1) != data:
                stream.seek(0)
                stream.truncate()
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())


def run_exec(cfg, job, invocation, prompt, out, fp, popen):
    from . import appserver, execjsonl, metadata
    from .config import regular_stream
    if job.get("codex_transport") != "exec_jsonl":
        raise Blocked("transport binding")
    pin = appserver.checked_pin(cfg)
    home, folder = appserver.client_boundary(cfg, job, invocation, out)
    restore_start_files(job, prompt.parent)
    argv = execjsonl.installed_argv(pin, job)
    launch = execjsonl.launch_record(pin, job, invocation)
    folder.mkdir(mode=0o750)
    sync_dir(folder.parent)
    atomic_file(folder / "launch.json", canonical(launch))
    env = dict(PATH="/usr/bin:/bin", LANG="C.UTF-8", HOME=str(home.parent), CODEX_HOME=str(home))
    rc = stream_child(argv, job["cwd"], env, prompt, out, fp, cfg, popen)
    if rc == 0:
        # Metadata cannot access runs. Copy only bounded stdout into the setgid capture.
        remaining = metadata.MAX_STREAM
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        with regular_stream(out / "stdout") as src, os.fdopen(os.open(folder / "stdout", flags, 0o640), "wb") as dst:
            while chunk := src.read(min(65536, remaining + 1)):
                remaining -= len(chunk)
                if remaining < 0:
                    raise Blocked("oversized exec stream")
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        atomic_file(folder / "closed.json", canonical(dict(
            launch_sha256=digest(launch), returncode=rc, stdout_sha256=file_sha(folder / "stdout"))))
    return rc


def beat(process, argv, out, fp, sizes, aux_bytes):
    child = identity(process.pid)
    if not (out / "child.json").exists():
        atomic_file(out / "child.json", canonical(dict(child, job_sha256=fp.get("job_sha256"),
                                                      launch_argv_sha256=digest(argv))))
    cpu, children, active = tree_stats(process.pid)
    sample = dict(wrapper_identity=identity(os.getpid()), child_identity=child, seq=time.monotonic_ns(), at=now(),
                  wrapper_pid=os.getpid(), child_pid=process.pid, boot_id=fp["boot_id"],
                  child_start_ticks=child["start_ticks"], stdout_bytes=sizes[0], stderr_bytes=sizes[1],
                  tree_cpu_ticks=cpu, child_state=proc_stat(process.pid)[0], children=children,
                  active_children=active, aux_bytes=aux_bytes)
    if process.poll() is None:
        atomic_file(out / "heartbeat.json", canonical(sample))


def stream_child(argv, cwd, env, prompt, out, fingerprint, cfg, popen):
    # Direct file descriptors avoid pipe backpressure and memory growth even on observer failure.
    with prompt.open("rb") as inp, (out / "stdout").open("xb", buffering=0) as stdout, (out / "stderr").open("xb", buffering=0) as stderr:
        process = (popen or subprocess.Popen)(argv, cwd=cwd, stdin=inp, stdout=stdout, stderr=stderr, env=env)
        next_beat = 0
        while process.poll() is None:
            try:
                if time.monotonic() >= next_beat:
                    beat(process, argv, out, fingerprint, (stdout.tell(), stderr.tell()), 0)
                    next_beat = time.monotonic() + cfg["heartbeat_interval"]
                os.fsync(stdout.fileno())
                os.fsync(stderr.fileno())
            except OSError:
                pass  # Failed observations never signal the child.
            time.sleep(min(1, cfg["heartbeat_interval"]))
        os.fsync(stdout.fileno())
        os.fsync(stderr.fileno())
        return process.returncode


def preflight(cfg, rid, task, model, effort):
    from . import appserver
    from .core import dev_pair
    if not ID.fullmatch(task) or not ID.fullmatch(rid):
        raise Blocked("invalid preflight identity")
    _, out = run_paths(cfg, "codex_dev", rid)
    job = dict(run_id=rid, task_id=task, cwd=str(Path(cfg["workspaces"]) / task),
               profile=dev_pair(model, effort), prompt_sha256=digest(b""))
    job["job_sha256"] = digest(job)
    invocation = os.environ.get("INVOCATION_ID")
    proof = appserver.capture(cfg, job, invocation, b"", out, lambda *_: None, preflight_only=True)
    return dict(proof, run_id=rid, invocation_id=invocation, model_turns=0)


if __name__ == "__main__":
    if len(sys.argv) == 7 and sys.argv[1] == "codex" and sys.argv[3] == "--preflight":
        print(json.dumps(preflight(installed(), sys.argv[2], *sys.argv[4:])))
    elif len(sys.argv) == 3:
        raise SystemExit(execute(installed(), sys.argv[1], sys.argv[2]))
    else:
        sys.exit("invalid worker arguments")

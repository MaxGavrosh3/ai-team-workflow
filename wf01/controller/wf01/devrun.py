"""One DEV invocation by Hermes in a fresh, private, disposable Git copy."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys

from . import execjsonl
from .config import artifact_sha, file_sha, regular_stream
from .core import Blocked, canonical, digest
from .execjsonl import TARGET

LAB = Path(execjsonl.BINARY).parents[3]
BINARY_SHA = "09896056e5ecc23fa753f5bc300cdde6bf0226f5d09aa2fe9f3e7271bfc72d5e"
HOST = Path(execjsonl.BINARY).with_name("codex-code-mode-host")
HOST_SHA = "3ce2ec422fe8b673d2ca02e5248c317429c8366bd85fa7f279c89a6d4612412a"
PROMPT = f"замена before на after в {TARGET}, без иных действий.".encode()
BEFORE, AFTER = b"before\n", b"after\n"
STATUS = ["status", "--porcelain=v1", "-z", "--untracked-files=all"]
UNKNOWN = "не доказано"


def check(ok, reason):
    if not ok:
        raise Blocked(reason)


def expected_diff():
    # Compute both Git blob IDs from the contract, independently of the checkout.
    def blob(data):
        return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()

    return (f"diff --git a/{TARGET} b/{TARGET}\n"
            f"index {blob(BEFORE)}..{blob(AFTER)} 100644\n"
            f"--- a/{TARGET}\n+++ b/{TARGET}\n@@ -1 +1 @@\n-before\n+after\n").encode()


def check_tree(cwd, expected):
    check({p.name for p in cwd.iterdir()} == {".git", TARGET}, "unexpected workspace entries")
    check((cwd/".git").is_dir() and not (cwd/".git").is_symlink(), "invalid git directory")
    with regular_stream(cwd/TARGET) as f:
        check(not os.fstat(f.fileno()).st_mode & 0o111 and f.read(len(expected)+1) == expected,
              "unexpected target mode or bytes")


def capture(cwd, out, env, result):
    with (regular_stream(out/"prompt.txt") as stdin,
          (out/"stdout.jsonl").open("xb") as stdout,
          (out/"stderr").open("xb") as stderr):
        proc = subprocess.Popen(result["argv"], cwd=cwd, env=env, shell=False,
                                stdin=stdin, stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            result["rc"] = proc.wait(timeout=300)
        except subprocess.TimeoutExpired:
            result["timeout"] = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            result["rc"] = proc.wait(timeout=10)


def handoff(cwd, out, job, argv, env, changed_paths, mode):
    """Offline replay with caller-controlled producer and predeclared fixture bytes.

    job["cwd"] is the recorded path label, never the producer's working directory.
    Matching digests establish byte consistency only, not producer identity.
    """
    result = {"returncode": 74}
    try:
        job = dict(job)
        job_sha = job.pop("job_sha256")
        check(digest(job) == job_sha, "job binding mismatch")
        result["job_sha256"] = job_sha
        prompt = job["prompt"]
        check(isinstance(prompt, str) and prompt and digest(prompt.encode()) == job["prompt_sha256"],
              "prompt mismatch")
        check(env == {}, "expected empty producer environment")
        check(out.resolve() == out and cwd.resolve() == cwd and cwd != out
              and cwd not in out.parents and out not in cwd.parents, "invalid replay paths")
        out.mkdir(mode=0o700)
        with (out/"prompt.txt").open("xb") as stream:
            stream.write(prompt.encode())

        captured = dict(argv=argv, timeout=False)
        capture(cwd, out, env, captured)
        sha = artifact_sha(out/"stdout.jsonl")
        result.update(stdout_sha256=sha, stderr_sha256=artifact_sha(out/"stderr"))
        check(not captured["timeout"], "exec timeout")
        check(captured["rc"] == 0, "exec failed")
        check(sha == job["expected_stdout_sha256"], "stdout SHA-256 mismatch")
        result["verified"] = execjsonl.verify(regular_stream(out/"stdout.jsonl"), sha,
                                             dict(job, returncode=captured["rc"]), changed_paths, mode)
        result["returncode"] = 0
    except Blocked as exc:
        result["reason"] = str(exc)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        result["reason"] = type(exc).__name__
    return result


def run(cwd, out, codex_home, prompt, prompt_sha, base, allowed_paths):
    # Reject unsafe destinations before creating any evidence.
    for path in (cwd, out, codex_home):
        check(path.resolve() == path and LAB in path.parents, "expected canonical DEV paths")
    check(len({cwd, out, codex_home}) == 3 and
          all(a not in b.parents for a in (cwd, out, codex_home)
              for b in (cwd, out, codex_home)), "overlapping directories")
    out.mkdir(mode=0o700)
    result = dict(mode="DEV", verdict="Blocked", base=base, cwd=str(cwd), allowed_paths=allowed_paths,
                  prompt_sha256=prompt_sha, argv=execjsonl.exec_argv_dev(), rc=None, timeout=False,
                  model=UNKNOWN, effort=UNKNOWN, permissions=UNKNOWN, thread_binding=UNKNOWN,
                  sha256={})
    home = out/"home"
    env = dict(PATH="/usr/bin:/bin", HOME=str(home), LANG="C.UTF-8")
    git_env = dict(env, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
                   GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")

    def git(*args):
        return subprocess.run(["/usr/bin/git", "-c", "core.fsmonitor=false", "-c",
                               "core.hooksPath=/dev/null", *args], cwd=cwd, env=git_env,
                              shell=False, stdin=subprocess.DEVNULL, capture_output=True,
                              check=True, timeout=15).stdout

    def save(name, data):
        with (out/name).open("xb") as f:
            f.write(data)
        result["sha256"][name] = digest(data)
        check(artifact_sha(out/name) == digest(data), "artifact digest mismatch")

    try:
        result["stage"] = "inputs"
        check(prompt == PROMPT and digest(prompt) == prompt_sha, "prompt mismatch")
        check(allowed_paths == [TARGET] and re.fullmatch("[0-9a-f]{40}", base), "invalid scope")
        check(codex_home.is_dir(), "missing DEV CODEX_HOME")
        check(not os.path.lexists(cwd.parent/"astra-id-result.md"), "last message already exists")
        home.mkdir(mode=0o700)
        save("prompt.txt", prompt)
        result["stage"] = "baseline"
        check_tree(cwd, BEFORE)
        head = base.encode() + b"\n"
        check(git("rev-parse", "HEAD") == head and git("ls-files", "-z") == b"acceptance.txt\0"
              and git("show", base+":"+TARGET) == BEFORE and not git(*STATUS), "invalid baseline")
        result["stage"] = "binary"
        result["binary_sha256"] = file_sha(execjsonl.BINARY)
        check(result["binary_sha256"] == BINARY_SHA, "binary mismatch")
        result["stage"] = "exec"
        try:
            capture(cwd, out, dict(env, CODEX_HOME=str(codex_home)), result)
        finally:
            for name in ("stdout.jsonl", "stderr"):
                if (out/name).exists():
                    result["sha256"][name] = artifact_sha(out/name)

        result["stage"] = "git"
        check((cwd/".git").is_dir() and not (cwd/".git").is_symlink(), "invalid git directory")
        status = git(*STATUS)
        save("status.z", status)
        diff = git("diff", "--no-ext-diff", "--no-textconv", "--no-color", "--full-index", base, "--")
        save("diff.patch", diff)
        check(not result["timeout"], "exec timeout")
        check(result["rc"] == 0, "exec failed")
        check(git("rev-parse", "HEAD") == head, "HEAD changed")
        # Only one unstaged modification is authorized. Reject even an extra NUL record.
        check(status.startswith(b" M ") and status.endswith(b"\0") and status.count(b"\0") == 1,
              "unexpected git status")
        paths = [status[3:-1].decode()]
        check(paths == allowed_paths, "unexpected git path")
        check_tree(cwd, AFTER)
        check(diff == expected_diff(), "unexpected diff")
        result["stage"] = "verify"
        result["verified"] = execjsonl.verify(regular_stream(out/"stdout.jsonl"),
                                              result["sha256"]["stdout.jsonl"],
                                              dict(result, returncode=result["rc"]), paths, mode="dev")
        result.update(stage="complete", verdict="PASS")
    except Blocked as exc:
        result["reason"] = str(exc)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        result["reason"] = type(exc).__name__
    with (out/"result.json").open("xb") as f:
        f.write(canonical(result) + b"\n")
    return result


def reserve_git_state(cwd):
    """Pin local Git inputs before prepare and before each subsequent Git call."""
    git_dir = cwd/".git"
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_PATH
    try:
        directory = os.open(git_dir, flags)
        try:
            root = os.fstat(directory)
            try:
                info = os.open("info", flags, dir_fd=directory)
            except FileNotFoundError:
                info_id = None
            else:
                try:
                    st = os.fstat(info)
                    info_id = [st.st_dev, st.st_ino]
                    try:
                        os.stat("attributes", dir_fd=info, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        raise Blocked("unexpected .git/info/attributes")
                finally:
                    os.close(info)
            with regular_stream(git_dir/"config") as stream:
                config = os.fstat(stream.fileno())
                sha = hashlib.file_digest(stream, "sha256").hexdigest()
                current = os.stat("config", dir_fd=directory, follow_symlinks=False)
                check(os.path.samestat(config, current) and config.st_ctime_ns == current.st_ctime_ns
                      and os.path.samestat(root, git_dir.lstat()), "git metadata changed")
            return dict(directory=[root.st_dev, root.st_ino], info=info_id,
                        config=[config.st_dev, config.st_ino, config.st_ctime_ns], config_sha256=sha)
        finally:
            os.close(directory)
    except OSError:
        raise Blocked("unsafe git metadata") from None


def reserve(args):
    cwd, out = args.cwd, args.out
    for path in (cwd, out):
        check(LAB in path.parents and path.resolve() == path, "expected canonical DEV paths")
    check(cwd != out and cwd not in out.parents and out not in cwd.parents, "overlapping directories")
    preparing = args.command == "prepare"
    if preparing:
        out.mkdir(mode=0o700)
    check(out.is_dir() and not os.path.lexists(out/"result.json"), "invalid or used output")
    result = dict(mode="DEV-reserve", verdict="Blocked", stage="inputs", cwd=str(cwd),
                  allowed_paths=[TARGET], prompt_sha256=digest(PROMPT), sha256={},
                  argv=UNKNOWN, env=UNKNOWN, binary=UNKNOWN, binary_sha256=UNKNOWN, rc=UNKNOWN,
                  timeout=UNKNOWN, model=UNKNOWN, effort=UNKNOWN, permissions=UNKNOWN,
                  thread_binding=UNKNOWN)

    def git(*options):
        state = reserve_git_state(cwd)
        check(state["config_sha256"] == git_state.get("config_sha256"), ".git/config SHA-256 mismatch")
        check(state == git_state, "git metadata changed")
        env = dict(PATH="/usr/bin:/bin", HOME=str(out/"home"), LANG="C.UTF-8",
                   GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
                   GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
        return subprocess.run(["/usr/bin/git", "-c", "core.fsmonitor=false", "-c",
                               "core.hooksPath=/dev/null", *options], cwd=cwd, env=env,
                              shell=False, stdin=subprocess.DEVNULL, capture_output=True,
                              check=True, timeout=15).stdout

    def save(name, data):
        with (out/name).open("xb") as f:
            f.write(data)
        check(artifact_sha(out/name) == digest(data), "artifact digest mismatch")
        result["sha256"][name] = digest(data)

    try:
        if preparing:
            check(args.prompt.encode() == PROMPT and args.prompt_sha == digest(PROMPT), "prompt mismatch")
            check(args.allowed_path == [TARGET] and re.fullmatch("[0-9a-f]{40}", args.base), "invalid scope")
            check(not os.path.lexists(cwd.parent/"astra-id-result.md"), "last message already exists")
            (out/"home").mkdir(mode=0o700)
            save("prompt.txt", PROMPT)
        else:
            result["hermes_rc"] = args.rc
            check(args.rc == 0, "exec failed")
            check(re.fullmatch("[0-9a-f]{64}", args.stdout_sha or ""), "missing or invalid stdout SHA")

        result["stage"] = "baseline"
        if preparing:
            base = args.base
        else:
            with regular_stream(out/"baseline.json") as stream:
                raw = stream.read(65537)
            check(len(raw) <= 65536, "oversized baseline")
            record = json.loads(raw)
            check(isinstance(record, dict), "invalid baseline")
            base = record.get("base")
            check(isinstance(base, str) and re.fullmatch("[0-9a-f]{40}", base), "invalid base")
        head = base.encode() + b"\n"
        result["base"] = base
        git_state = reserve_git_state(cwd) if preparing else record.get("git_state")
        check(isinstance(git_state, dict), "missing git baseline")
        baseline = canonical(dict(cwd=str(cwd), out=str(out), base=base, allowed_paths=[TARGET],
                                  prompt_sha256=digest(PROMPT), binary_sha256=BINARY_SHA,
                                  host_sha256=HOST_SHA, git_state=git_state)) + b"\n"
        if preparing:
            check_tree(cwd, BEFORE)
            check(git("rev-parse", "HEAD") == head and git("ls-files", "-z") == TARGET.encode() + b"\0"
                  and git("show", base+":"+TARGET) == BEFORE and not git(*STATUS), "invalid baseline")
        else:
            check(raw == baseline, "baseline mismatch")

        result["stage"] = "binary"
        check(file_sha(execjsonl.BINARY) == BINARY_SHA, "binary mismatch")
        check(file_sha(HOST) == HOST_SHA, "host mismatch")
        if preparing:
            save("baseline.json", baseline)
            return 0

        result["stage"] = "baseline"
        check(artifact_sha(out/"prompt.txt") == digest(PROMPT), "prompt mismatch")
        result["sha256"].update({"baseline.json": digest(baseline), "prompt.txt": digest(PROMPT)})
        result["stage"] = "git"
        check_tree(cwd, AFTER)
        status = git(*STATUS)
        save("status.z", status)
        diff = git("diff", "--no-ext-diff", "--no-textconv", "--no-color", "--full-index", base, "--")
        save("diff.patch", diff)
        check(git("rev-parse", "HEAD") == head, "HEAD changed")
        check(status == b" M " + TARGET.encode() + b"\0", "unexpected git status")
        check_tree(cwd, AFTER)
        check(diff == expected_diff(), "unexpected diff")
        result["stage"] = "verify"
        result["verified"] = execjsonl.verify(regular_stream(out/"stdout.jsonl"), args.stdout_sha,
                                              dict(result, returncode=args.rc), [TARGET], mode="dev",
                                              reserve_git_checked=True)
        result["sha256"]["stdout.jsonl"] = args.stdout_sha
        result.update(stage="complete", verdict="PASS-reserve")
    except Blocked as exc:
        result["reason"] = str(exc)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as exc:
        result["reason"] = type(exc).__name__
    with (out/"result.json").open("xb") as f:
        f.write(canonical(result) + b"\n")
    return 0 if result["verdict"] == "PASS-reserve" else 74


def reserve_main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("prepare", "check"))
    for name in ("cwd", "out"):
        parser.add_argument("--"+name, type=Path, required=True)
    if sys.argv[1] == "prepare":
        for name in ("prompt", "prompt-sha", "base"):
            parser.add_argument("--"+name, required=True)
        parser.add_argument("--allowed-path", action="append", required=True)
    else:
        parser.add_argument("--rc", type=int, required=True)
        # Handle omission as a recorded Blocked verdict, including for automation.
        parser.add_argument("--stdout-sha")
    try:
        return reserve(parser.parse_args())
    except (Blocked, OSError, RuntimeError, ValueError):
        return 74


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("prepare", "check"):
        return reserve_main()
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cwd", "out", "codex-home"):
        parser.add_argument("--"+name, type=Path, required=True)
    for name in ("prompt", "prompt-sha", "base"):
        parser.add_argument("--"+name, required=True)
    parser.add_argument("--allowed-path", action="append", required=True)
    args = parser.parse_args()
    result = run(args.cwd, args.out, args.codex_home, args.prompt.encode(), args.prompt_sha,
                 args.base, args.allowed_path)
    return 0 if result["verdict"] == "PASS" else 74


if __name__ == "__main__":
    raise SystemExit(main())

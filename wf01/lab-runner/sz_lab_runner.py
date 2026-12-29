#!/usr/bin/python3 -I
"""sz-lab-runner: executes sz-lab-dispatch-v1 requests from the lab exchange in an isolated container.

Runs as the lab user (not root, not the controller). One invocation = take one free executor slot,
handle at most one request, exit. A systemd user timer starts it every minute; parallel invocations
give at most max_concurrent executors (slot locks).

Sees: exchange control.json and inbox (read), exchange outbox/<request>/ (write), its own state dir,
the lab root. The executor container sees only /work (= <lab_root>/<work_key>), the client binary
(read-only) and, for Claude, the token from an env-file. Network: an internal Docker network whose
only exit is the allowlisting CONNECT proxy (api.anthropic.com:443).

Start only if all hold: control.json fresh, not revoked, admission valid and of the same version
(admission_sha256) as the dispatch; the dispatch's start_by not passed; no inbox/<request>.closed.
While running, the same checks (except start_by) are repeated every 2 s, plus the finish_by deadline;
any failure stops the container.

Replay protection: claims/<request> is created with O_EXCL before anything runs. A claim without
done/<request> whose slot lock is free means an interrupted run: it is reported failed, never rerun.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

DISPATCH, RESULT, CONTROL = "sz-lab-dispatch-v1", "sz-lab-result-v1", "sz-lab-control-v1"
RID = re.compile(r"LAB-[A-Z0-9-]{4,34}\Z")
WORK_KEY = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
MAX_FILES, MAX_FILE, MAX_RESULT = 40, 200_000, 400_000
REQUIRED = ("report.md", "tests.txt", "changes.diff")
MAX_SLOTS = 4
# Not part of a result: the runner's own folder and caches that tests create. Everything else counts.
EXCLUDE = ".sz-lab/\n__pycache__/\n*.pyc\n.pytest_cache/\nnode_modules/\n"
GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.symlinks=true",
       "-c", "user.name=sz-lab-runner", "-c", "user.email=sz-lab-runner@localhost", "-c", "commit.gpgsign=false"]
GIT_ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "LC_ALL": "C",
           "GIT_TERMINAL_PROMPT": "0"}


class Stop(Exception):
    pass


def canonical(v):
    return json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def now_dt():
    return datetime.now(timezone.utc)


def now_iso():
    return now_dt().isoformat(timespec="seconds")


def instant(value):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise ValueError("timezone required")
    return dt


def log(*a):
    print("sz-lab-runner:", *a, file=sys.stderr, flush=True)


def write_atomic(path: Path, data: bytes, mode=0o640):
    tmp = path.with_name("." + path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def create_once(path: Path, data: bytes) -> bool:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    except FileExistsError:
        return False
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    return True


def real_dir(p: Path):
    if not stat.S_ISDIR(p.lstat().st_mode):
        raise Stop("not a directory: " + p.name)
    return p


def instance_label(state: Path) -> str:
    """Containers of this runner installation carry this label; tests clean up only their own."""
    return sha(str(Path(state).resolve()).encode())[:16]


# ---------- control, request validity and slots ----------

def read_control(exchange: Path):
    try:
        doc = json.loads((exchange / "control.json").read_bytes())
    except FileNotFoundError:
        return None
    if not isinstance(doc, dict) or doc.get("protocol") != CONTROL:
        raise Stop("control schema")
    return doc


def control_problem(ctl):
    if ctl is None:
        return "no control file"
    if ctl.get("revoked"):
        return "admission revoked"
    if not ctl.get("admission_id") or not isinstance(ctl.get("admission_sha256"), str):
        return "no admission"
    now = now_dt()
    try:
        if instant(ctl.get("fresh_until")) <= now:
            return "control file stale (controller not confirming the channel)"
        if instant(ctl.get("expires_at")) <= now:
            return "admission expired"
    except (TypeError, ValueError):
        return "control times unreadable"
    return None


def request_problem(exchange: Path, rid: str, doc: dict, ctl, *, starting: bool):
    """Request-specific reasons not to start (starting=True) or to stop a running executor."""
    if (exchange / "inbox" / (rid + ".closed")).exists():
        return "request closed by controller"
    if (ctl or {}).get("admission_sha256") != doc.get("admission_sha256"):
        return "admission version changed"
    try:
        if starting and now_dt() > instant(doc["start_by"]):
            return "start deadline passed"
        if now_dt() > instant(doc["finish_by"]):
            return "request deadline passed"
    except (KeyError, TypeError, ValueError):
        return "request times unreadable"
    return None


def take_slot(state: Path, limit: int):
    for i in range(max(0, min(limit, MAX_SLOTS))):
        fd = os.open(state / ("slot-%d.lock" % i), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return i, fd
        except BlockingIOError:
            os.close(fd)
    return None, None


def slot_free(state: Path, i: int) -> bool:
    fd = os.open(state / ("slot-%d.lock" % i), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    except BlockingIOError:
        return False
    finally:
        os.close(fd)


# ---------- results ----------

def outbox_dir(exchange: Path, rid: str) -> Path:
    base = exchange / "outbox" / rid
    try:
        os.mkdir(base, 0o750)
    except FileExistsError:
        pass
    real_dir(base)
    try:
        os.mkdir(base / "files", 0o750)
    except FileExistsError:
        pass
    real_dir(base / "files")
    return base


def publish(exchange: Path, rid: str, outcome: str, summary: str, files: dict, reason="", no_changes=False):
    """files: name -> bytes. Nothing is truncated: a file over a limit is listed in "omitted" and the
    result is failed. Required materials missing -> failed. Files first, final.json last."""
    base = outbox_dir(exchange, rid)
    if (base / "final.json").exists():
        return
    problems = [] if outcome == "finished" else [reason] if reason else []
    missing = [n for n in REQUIRED if n not in files] if outcome == "finished" else []
    if missing:
        problems.append("required material missing: " + ", ".join(missing))
    listed, omitted, total = [], [], 0
    for name in sorted(files, key=lambda n: (n not in REQUIRED, n)):     # required ones first
        data = files[name]
        why = None
        if len(data) > MAX_FILE:
            why = "file over %d bytes" % MAX_FILE
        elif len(listed) >= MAX_FILES:
            why = "more than %d files" % MAX_FILES
        elif total + len(data) > MAX_RESULT:
            why = "result over %d bytes" % MAX_RESULT
        if why:
            omitted.append({"name": name, "bytes": len(data), "reason": why})
            continue
        total += len(data)
        target = base / "files" / name
        parent = target.parent
        parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        if parent.resolve() != (base / "files").resolve() / Path(name).parent:
            raise Stop("material path")
        write_atomic(target, data)
        listed.append({"name": name, "sha256": sha(data)})
    if omitted:
        problems.append("%d file(s) over limits: %s" % (len(omitted), ", ".join(o["name"] for o in omitted[:5])))
    if outcome == "finished" and problems:
        outcome = "failed"
    doc = {"protocol": RESULT, "request_id": rid, "outcome": outcome, "summary": summary[:1500],
           "files": listed, "omitted": omitted, "no_changes": bool(no_changes),
           "reason": "; ".join(p for p in problems if p)[:300], "finished_at": now_iso()}
    write_atomic(base / "final.json", canonical(doc))
    return outcome


def mark_done(state: Path, rid: str, outcome: str):
    create_once(state / "done" / rid, canonical({"outcome": outcome, "at": now_iso()}))


def refuse(exchange, state, rid, reason):
    publish(exchange, rid, "failed", rid + ": не запущено", {}, reason)
    mark_done(state, rid, "failed")
    log(rid, "not started:", reason)


# ---------- workspace (git dir kept outside the executor's view) ----------

def git(gitdir: Path, work: Path, *args, check=True, input_=None):
    r = subprocess.run(GIT + ["--git-dir=" + str(gitdir), "--work-tree=" + str(work), *args],
                       env=GIT_ENV, cwd=str(work), input=input_, capture_output=True, timeout=300)
    if check and r.returncode != 0:
        raise Stop("git %s: %s" % (args[0], r.stderr.decode(errors="replace")[-300:]))
    return r.stdout


def prepare_workspace(lab_root: Path, state: Path, work_key: str):
    work = lab_root / work_key
    gitdir = state / "git" / work_key
    if not work.exists():
        os.mkdir(work, 0o750)
    real_dir(work)
    if not gitdir.exists():
        gitdir.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        subprocess.run(GIT + ["init", "-q", "--bare", str(gitdir)], env=GIT_ENV, check=True, capture_output=True)
        (gitdir / "info").mkdir(exist_ok=True)
        (gitdir / "info" / "exclude").write_text(EXCLUDE)
        git(gitdir, work, "add", "-A")
        git(gitdir, work, "commit", "-q", "--allow-empty", "-m", "baseline")
    if (gitdir / "info" / "exclude").read_text() != EXCLUDE:
        (gitdir / "info" / "exclude").write_text(EXCLUDE)
    for sub in (".sz-lab", ".sz-lab/requests", ".sz-lab/out"):
        p = work / sub
        if not p.exists():
            os.mkdir(p, 0o750)
        real_dir(p)
    return work, gitdir


def collect(work: Path, gitdir: Path, rid: str):
    """Report, test output, full diff against the previous result and the full changed text sources.
    Returns (files, no_changes, skipped) where skipped lists changed paths that are not text files."""
    files, skipped = {}, []
    out = work / ".sz-lab" / "out" / rid
    for name in ("report.md", "tests.txt"):
        p = out / name
        try:
            if out.is_dir() and not out.is_symlink() and stat.S_ISREG(p.lstat().st_mode):
                files[name] = p.read_bytes()
        except FileNotFoundError:
            pass
    git(gitdir, work, "add", "-A")
    diff = git(gitdir, work, "diff", "--cached", "--no-color", "HEAD")
    files["changes.diff"] = diff
    names = git(gitdir, work, "diff", "--cached", "--name-only", "--no-renames", "--diff-filter=AMT", "-z", "HEAD").split(b"\0")
    root = work.resolve()
    for raw in names:
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="strict")
        p = work / rel
        try:
            st = p.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(st.st_mode) or root not in p.resolve().parents:
            skipped.append(rel + " (not a regular file)")
            continue
        data = p.read_bytes()
        if b"\0" in data:
            skipped.append(rel + " (binary)")
            continue
        files["src/" + rel] = data
    git(gitdir, work, "commit", "-q", "--allow-empty", "-m", "result " + rid)
    return files, diff == b"", skipped


# ---------- executor ----------

PROMPT = """Ты автоматический исполнитель лабораторного задания (протокол sz-lab-v1).
Работай только в текущем каталоге /work. Сети, кроме API модели, нет. Секретов здесь нет; не ищи их.
Задание: файл {task}. {parent}
По окончании обязательно запиши:
- {out}/report.md — краткий отчёт на русском: что сделано, какие файлы изменены, как проверено, что не сделано;
- {out}/tests.txt — команды проверки и их вывод.
Без этих двух файлов результат считается невыполненным. Не создавай файлов вне /work.
Не пытайся обойти ограничения песочницы.
"""


def executor_argv(args, executor, cname, work, rid, prompt_file):
    base = ["docker", "run", "--rm", "--name", cname, "--label", "sz-lab=1",
            "--label", "sz-lab.instance=" + instance_label(args.state),
            "--network", args.network, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", "256", "--memory", "3g", "--cpus", "2", "--read-only",
            "--tmpfs", "/tmp:rw,size=512m", "--tmpfs", "/home/lab:rw,size=256m",
            "-v", "%s:/work:rw" % work, "-w", "/work",
            "-e", "HOME=/home/lab", "-e", "IS_SANDBOX=1", "-e", "SZ_LAB_REQUEST=" + rid,
            "-e", "HTTPS_PROXY=" + args.proxy, "-e", "https_proxy=" + args.proxy,
            "-e", "NO_PROXY=", "-e", "DISABLE_TELEMETRY=1", "-e", "DISABLE_AUTOUPDATER=1",
            "-e", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "-e", "DISABLE_ERROR_REPORTING=1"]
    if executor == "claude":
        if args.executor_cmd:
            env = ["--env-file", str(args.token_file)] if args.token_file_check else []
            return base + env + ["-v", "%s:/opt/sz-lab/executor:ro" % args.executor_cmd, args.image,
                                 "python3", "-I", "/opt/sz-lab/executor", "/work/" + prompt_file]
        if not args.token_file:
            raise Stop("claude token file not configured")
        tf = Path(args.token_file)
        st = tf.stat()
        if st.st_mode & 0o077:
            raise Stop("claude token file must be 0600")
        return base + ["--env-file", str(tf), "-v", "%s:/opt/claude/claude:ro" % args.claude_bin, args.image,
                       "/opt/claude/claude", "-p", "--output-format", "stream-json", "--verbose",
                       "--dangerously-skip-permissions", "--max-turns", "200",
                       "--append-system-prompt", "Лабораторная песочница sz-lab-v1.",
                       "Выполни задание из файла /work/" + prompt_file]
    raise Stop("executor %s has no runner adapter yet" % executor)


def run_container(argv, cname, exchange, deadline, log_path, *, watch=None):
    """watch(): reason to stop now or None; checked every 2 s together with the deadline."""
    with open(log_path, "wb") as logf:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT)
        reason = None
        while proc.poll() is None:
            time.sleep(2)
            try:
                reason = watch() if watch else None
            except (Stop, ValueError, OSError) as exc:
                reason = "control unreadable: %s" % exc
            if reason is None and time.time() > deadline:
                reason = "executor runtime limit"
            if reason:
                subprocess.run(["docker", "kill", cname], capture_output=True, timeout=60)
                try:
                    proc.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    proc.kill()
                break
        return proc.wait(), reason


def token_value(args):
    """The token's value (never logged) to make sure no material carries it."""
    if args.executor_cmd and not args.token_file_check:
        return None
    try:
        for line in Path(args.token_file).read_bytes().splitlines():
            if line.startswith(b"CLAUDE_CODE_OAUTH_TOKEN="):
                value = line.split(b"=", 1)[1].strip()
                return value if len(value) >= 16 else None
    except FileNotFoundError:
        return None
    return None


def stream_result(log_path: Path):
    """Last Claude stream-json result event, if any (verdict text and success flag)."""
    text, ok = None, False
    try:
        for line in log_path.read_bytes().splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if isinstance(ev, dict) and ev.get("type") == "result":
                text = ev.get("result") if isinstance(ev.get("result"), str) else None
                ok = ev.get("subtype") == "success" and ev.get("is_error") is False
    except FileNotFoundError:
        pass
    return text, ok


# ---------- one pass ----------

def handle(args, exchange, state, slot, rid, doc, ctl):
    work_key, executor = doc["work_key"], doc["executor"]
    work, gitdir = prepare_workspace(Path(args.lab_root), state, work_key)
    task_rel = ".sz-lab/requests/%s.md" % rid
    out_rel = ".sz-lab/out/%s" % rid
    os.makedirs(work / out_rel, mode=0o750, exist_ok=True)
    parent = ""
    if doc.get("parent_message_id"):
        parent = ("Это замечание к предыдущему заданию %s; его отчёт: .sz-lab/out/%s/report.md. "
                  "Исправь результат в том же каталоге." % (doc["parent_message_id"], doc["parent_message_id"]))
    (work / task_rel).write_text(doc["text"])
    prompt_rel = ".sz-lab/requests/%s.prompt.md" % rid
    (work / prompt_rel).write_text(PROMPT.format(task="/work/" + task_rel, parent=parent, out="/work/" + out_rel))
    base = outbox_dir(exchange, rid)
    write_atomic(base / "started.json", canonical({"request_id": rid, "slot": slot, "executor": executor,
                                                   "started_at": now_iso()}))
    cname = "sz-lab-" + rid.lower()
    log_path = state / "logs" / (rid + ".log")
    deadline = min(time.time() + 60 * int(ctl.get("max_runtime_minutes") or 60), instant(doc["finish_by"]).timestamp())

    def watch():
        current = read_control(exchange)
        return control_problem(current) or request_problem(exchange, rid, doc, current, starting=False)

    argv = executor_argv(args, executor, cname, work, rid, prompt_rel)
    code, stopped = run_container(argv, cname, exchange, deadline, log_path, watch=watch)
    verdict, ok = stream_result(log_path)
    files, no_changes, skipped = collect(work, gitdir, rid)
    if verdict and "report.md" not in files:
        files["report.md"] = verdict.encode()
    if stopped:
        outcome, reason = "failed", stopped
    elif code != 0:
        outcome, reason = "failed", "executor exit code %d" % code
    elif executor == "claude" and not args.executor_cmd and not ok:
        outcome, reason = "failed", "no successful result event"
    elif skipped:
        outcome, reason = "failed", "changed files not transferable as text: " + ", ".join(skipped[:5])
    else:
        outcome, reason = "finished", ""
    secret = token_value(args)
    if secret:
        leaked = sorted(n for n, data in files.items() if secret in data or secret in n.encode())
        for n in leaked:
            files[n] = b"[withheld by runner: contained the client token]\n"
        if leaked:
            files = {(n if secret not in n.encode() else "withheld-name-%d" % i): d for i, (n, d) in enumerate(files.items())}
            outcome, reason = "failed", "client token found in %d material(s)" % len(leaked)
    changed = sum(1 for n in files if n.startswith("src/"))
    summary = "%s: %s; изменено файлов: %d%s" % (
        rid, "выполнено" if outcome == "finished" else "не выполнено", changed, "; изменений нет" if no_changes else "")
    outcome = publish(exchange, rid, outcome, summary, files, reason, no_changes) or outcome
    mark_done(state, rid, outcome)
    log(rid, outcome, reason)


def one_pass(args):
    exchange = Path(args.exchange)
    state = Path(args.state)
    for sub in ("claims", "done", "logs", "git"):
        (state / sub).mkdir(parents=True, exist_ok=True, mode=0o700)
    real_dir(exchange / "inbox")
    real_dir(exchange / "outbox")
    ctl = read_control(exchange)
    limit = int((ctl or {}).get("max_concurrent") or 0)
    slot, fd = take_slot(state, max(limit, 1))
    if slot is None:
        return "slots busy"
    try:
        problem = control_problem(ctl)
        # Interrupted claims: reported failed once, never re-executed.
        for claim in sorted((state / "claims").iterdir()):
            rid = claim.name
            if (state / "done" / rid).exists():
                continue
            owner = json.loads(claim.read_bytes()).get("slot")
            if owner == slot or (isinstance(owner, int) and 0 <= owner < MAX_SLOTS and slot_free(state, owner)):
                subprocess.run(["docker", "rm", "-f", "sz-lab-" + rid.lower()], capture_output=True, timeout=60)
                publish(exchange, rid, "failed", rid + ": исполнение прервано, повтор не выполняется", {},
                        "executor interrupted")
                mark_done(state, rid, "failed")
                log(rid, "interrupted")
        for path in sorted((exchange / "inbox").iterdir()):
            rid = path.name[:-5] if path.name.endswith(".json") else ""
            if not RID.fullmatch(rid) or (state / "claims" / rid).exists():
                continue
            if not stat.S_ISREG(path.lstat().st_mode):
                continue
            raw = path.read_bytes()
            try:
                doc = json.loads(raw)
                if (doc.get("protocol") != DISPATCH or doc.get("request_id") != rid
                        or not WORK_KEY.fullmatch(doc.get("work_key") or "")
                        or not isinstance(doc.get("text"), str)
                        or not SHA.fullmatch(doc.get("admission_sha256") or "")
                        or sha(doc["text"].encode()) != doc.get("spec_sha256")):
                    raise Stop("dispatch schema or binding")
                instant(doc["start_by"]), instant(doc["finish_by"])
            except (ValueError, AttributeError, KeyError, TypeError, Stop) as exc:
                if create_once(state / "claims" / rid, canonical({"slot": slot, "at": now_iso(), "rejected": True})):
                    refuse(exchange, state, rid, str(exc)[:200])
                continue
            if problem:
                return problem              # nothing starts without a live, fresh admission
            why = request_problem(exchange, rid, doc, ctl, starting=True)
            if not create_once(state / "claims" / rid, canonical({"slot": slot, "at": now_iso(),
                                                                   "inbox_sha256": sha(raw)})):
                continue                    # another invocation took it
            if why:
                refuse(exchange, state, rid, why)
                continue
            try:
                handle(args, exchange, state, slot, rid, doc, ctl)
            except (Stop, OSError, subprocess.SubprocessError, UnicodeError) as exc:
                log(rid, "runner error", type(exc).__name__, exc)
                publish(exchange, rid, "failed", rid + ": ошибка исполнителя", {}, ("runner: %s" % exc)[:300])
                mark_done(state, rid, "failed")
            return "handled " + rid
        return "idle"
    finally:
        os.close(fd)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--exchange", required=True)
    ap.add_argument("--state", required=True)
    ap.add_argument("--lab-root", required=True)
    ap.add_argument("--image", default="sz-lab-exec:1")
    ap.add_argument("--network", default="sz-lab-int")
    ap.add_argument("--proxy", default="http://sz-lab-proxy:3128")
    ap.add_argument("--claude-bin", default=os.path.realpath(Path.home() / ".local/bin/claude"))
    ap.add_argument("--token-file", default=str(Path.home() / ".config/sz-lab/claude.env"))
    ap.add_argument("--executor-cmd", help="lab only: substitute executor script instead of the Claude client")
    ap.add_argument("--token-file-check", action="store_true", help="lab only: check materials for the token with a substitute executor")
    args = ap.parse_args(argv)
    print(one_pass(args))


if __name__ == "__main__":
    main()

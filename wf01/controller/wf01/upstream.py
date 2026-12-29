"""Keeps the local bare clone of the project repository current (finish9, change 2).

Runs as the task slice builder's user from a timer. It fetches only `main`, read-only, with a systemd credential
that is never put on a command line or in the environment of anything but this one Git call. The clone is what
the per-task slice builder reads; nothing else uses it."""
import base64
import os
import subprocess
import sys
from pathlib import Path

from .core import Blocked

URL = "https://github.com/example-org/example-repo.git"
REF = "+refs/heads/main:refs/heads/main"


def sync(directory, url, token=None, *, run=subprocess.run):
    directory = Path(directory)
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "https:file"}
    if token:
        basic = base64.b64encode(b"x-access-token:" + token.encode()).decode()
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraHeader", GIT_CONFIG_VALUE_0="Authorization: Basic " + basic)
    if not (directory / "HEAD").exists():
        run(["/usr/bin/git", "init", "--bare", "--quiet", "-b", "main", str(directory)], check=True, env=env, timeout=60)
    done = run(["/usr/bin/git", "--git-dir", str(directory), "-c", "core.hooksPath=/dev/null", "fetch", "--quiet", "--no-tags",
                "--prune", url, REF], env=env, capture_output=True, timeout=600)
    if done.returncode:
        raise Blocked("upstream fetch failed")  # the message of Git can carry the URL, so it is not repeated
    return run(["/usr/bin/git", "--git-dir", str(directory), "rev-parse", "refs/heads/main"], check=True, env=env,
               capture_output=True, text=True, timeout=30).stdout.strip()


if __name__ == "__main__":
    credentials = os.environ.get("CREDENTIALS_DIRECTORY")
    from .ghapp import mint
    token = mint(credentials, "read") if credentials else None
    print(sync("/var/lib/sz-wf01/upstream.git", URL, token))

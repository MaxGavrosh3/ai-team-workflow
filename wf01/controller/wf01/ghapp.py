"""Short-lived GitHub App installation tokens, narrowed to this repository and to one kind of work (finish9).

A reader App and a publisher App are separate, so the clone refresh can never write and the publisher never needs
a long-lived secret that works on its own: the private key only mints a token valid for one hour. The key is a
systemd credential of the one service that uses it. Signing uses the system `openssl`; no library is added."""
import base64
import json
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from .core import Blocked

REPO_NAME = "example-repo"
KINDS = {"read": {"contents": "read"}, "publish": {"contents": "write", "pull_requests": "write"}}


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_jwt(app_id, key_file, now=None, *, sign=None):
    now = int(now if now is not None else time.time())
    head = b64(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64(json.dumps({"iat": now - 60, "exp": now + 540, "iss": str(app_id)}, separators=(",", ":")).encode())
    signed = f"{head}.{body}".encode()
    signature = (sign or openssl_sign)(key_file, signed)
    return f"{head}.{body}.{b64(signature)}"


def openssl_sign(key_file, data):
    done = subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-sign", str(key_file)], input=data, capture_output=True, timeout=20)
    if done.returncode or not done.stdout:
        raise Blocked("App key cannot sign")
    return done.stdout


def mint(directory, kind, *, opener=urllib.request.urlopen, sign=None, now=None):
    """Installation token for `kind`, limited to the one repository and exactly the permissions of that kind."""
    wanted = KINDS[kind]
    directory = Path(directory)
    app_id = (directory / "github-app-id").read_text().strip()
    installation = (directory / "github-app-installation").read_text().strip()
    if not app_id.isdigit() or not installation.isdigit():
        raise Blocked("App identifiers must be numbers")
    token = make_jwt(app_id, directory / "github-app-key", now, sign=sign)
    request = urllib.request.Request(
        f"https://api.github.com/app/installations/{installation}/access_tokens", method="POST",
        data=json.dumps({"repositories": [REPO_NAME], "permissions": wanted}).encode(),
        headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "sz-wf01-app", "Content-Type": "application/json"})
    try:
        with opener(request, timeout=30) as response:
            answer = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        raise Blocked(f"GitHub refused the App token ({exc.code})") from None
    granted = {k: v for k, v in (answer.get("permissions") or {}).items() if k != "metadata"}
    if (granted != wanted or [r.get("full_name") for r in answer.get("repositories") or []] != ["example-org/" + REPO_NAME]
            or not isinstance(answer.get("token"), str)):
        raise Blocked("App token is wider or other than requested")
    return answer["token"]

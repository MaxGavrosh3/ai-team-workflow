"""Authenticated documents. Authorization decisions use only installed scope."""
import re
from datetime import datetime, timezone, timedelta
from pathlib import Path
from .core import Blocked, ID, SHA, digest, safe_rel
from .gate import verify_signature

ACTIONS = {"spec_author", "develop", "test", "technical_review", "rework", "product_request", "kanban_write", "notify"}
ROUTES = {"develop_idea", "development_spec", "review"}
FIELDS = set("protocol policy_id issued_at expires_at nonce project board issue dev_mirror base_commit allowed_path_prefixes branch_prefix routes actions max_concurrent_runs max_rework profiles_sha256 notify signature".split())


def instant(value):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise Blocked("timezone required")
    return dt


def lifetime(doc, now, days):
    start, end = instant(doc["issued_at"]), instant(doc["expires_at"])
    if not start <= now < end or end - start > timedelta(days=days):
        raise Blocked("invalid validity interval")


def nonce(doc):
    value = doc["nonce"]
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{16,128}", value):
        raise Blocked("invalid nonce")
    return value


def verify_policy(doc, pubkey_path, now=None, *, verifier=None):
    if (set(doc) != FIELDS or doc["protocol"] != "sz-policy-v1" or not ID.fullmatch(doc["policy_id"])
        or (doc["board"], doc["project"], doc["issue"]) != ("example","example",413)
        or not doc["actions"] or set(doc["actions"]) - ACTIONS or not doc["routes"] or set(doc["routes"]) - ROUTES
        or doc["max_concurrent_runs"] != 1 or doc["max_rework"] != 2 or not SHA.fullmatch(doc["profiles_sha256"])
        or not re.fullmatch(r"[a-z0-9][a-z0-9/-]*/", doc["branch_prefix"]) or not doc["allowed_path_prefixes"]
        or not Path(doc["dev_mirror"]).is_absolute() or not re.fullmatch(r"[a-f0-9]{40}",doc["base_commit"])):
        raise Blocked("policy scope")
    if (set(doc["notify"]) != {"silence_digest_seconds"} or type(doc["notify"]["silence_digest_seconds"]) is not int
            or doc["notify"]["silence_digest_seconds"] < 1):
        raise Blocked("policy notification interval")
    for p in doc["allowed_path_prefixes"]:
        safe_rel(p.rstrip("/"))
    nonce(doc)
    lifetime(doc, now or datetime.now(timezone.utc), 30)
    verify_signature(doc, pubkey_path, verifier=verifier)
    return doc


def install_policy(state, doc, cfg, now=None, *, verifier=None):
    now = now or datetime.now(timezone.utc)
    if nonce(doc) in state["receipts"]:
        raise Blocked("policy replay")
    old = state["policy"]
    if doc.get("protocol") == "sz-policy-revoke-v1":
        if not old or doc["policy_id"] != old["policy_id"] or doc.get("policy_sha256") != digest(old):
            raise Blocked("revocation scope")
        lifetime(doc, now, 1)
        verify_signature(doc, cfg["owner_pub"], verifier=verifier)
        state["policy_revoked"] = True
    else:
        verify_policy(doc, cfg["owner_pub"], now, verifier=verifier)
        if old and instant(doc["issued_at"]) <= instant(old["issued_at"]):
            raise Blocked("policy supersession")
        if doc["profiles_sha256"] != cfg["profiles_sha256"] or doc["dev_mirror"] != cfg["mirror"]:
            raise Blocked("installed scope mismatch")
        if not cfg.get("task_profiles"):
            # Derived task slices check the base commit and the paths against each task, not against the release slice.
            from .baseline import required_slice
            profile = required_slice(cfg)
            if (doc["base_commit"] != profile["baseline"]
                    or set(doc["allowed_path_prefixes"]) - set(profile["writable"])):
                raise Blocked("policy outside pinned slice")
        state["policy"], state["policy_revoked"] = doc, False
    state["receipts"][doc["nonce"]] = {"receipt": digest(doc)}


def allowed(paths, policy):
    for path in paths:
        safe_rel(path)
        if not any(path == p.rstrip("/") or path.startswith(p.rstrip("/") + "/") for p in policy["allowed_path_prefixes"]):
            raise Blocked("path outside signed policy")


def _bases(task, policy):
    """The commit the registration may name: the policy's, or the derived baseline of this task's own slice."""
    overlay = task.get("overlay")
    if overlay and overlay["upstream"] == policy["base_commit"]:
        return {policy["base_commit"], overlay["baseline"]}
    return {policy["base_commit"]}


def check_scope(state, task, policy, action, now=None):
    if not policy or state.get("policy") != policy or state.get("policy_revoked"):
        raise Blocked("no active policy")
    lifetime(policy, now or datetime.now(timezone.utc), 30)
    route = {"idea": "develop_idea"}.get(task["work_kind"], task["work_kind"])
    if route not in policy["routes"] or action not in policy["actions"] or task.get("stale_version"):
        raise Blocked("stage outside policy")
    allowed(task["versions"][-1]["request"]["allowed_paths"], policy)
    if task.get("registration"):
        reg = task["registration"]
        allowed(reg["allowed_paths"], policy)
        # A standalone registration did not inherit the policy's workspace pins.
        if (task.get("task_approval", {}).get("consumed") and
                (reg["input_version"] not in _bases(task, policy) or not reg["branch"].startswith(policy["branch_prefix"]))):
            raise Blocked("approved registration outside signed policy")


def verify_owner_command(doc, pubkey_path, now=None, *, verifier=None):
    if (set(doc) - {"run_id"} != {"protocol","task_id","command","args","expires_at","nonce","signature"}
        or doc["protocol"] != "sz-owner-v1" or not ID.fullmatch(doc["task_id"])
        or doc["command"] not in {"stop","relaunch","decision","cancel_pending","reconcile_delivery","publish"}
        or not isinstance(doc["args"], dict) or (doc.get("run_id") is not None and not ID.fullmatch(doc["run_id"]))):
        raise Blocked("owner command schema")
    command, args = doc["command"], doc["args"]
    if command in ("stop","relaunch","cancel_pending","publish") and not doc.get("run_id"):
        raise Blocked("owner run binding required")
    if command == "publish" and args != {}:
        raise Blocked("publish arguments")
    if command == "decision" and (set(args) != {"verdict","reason"} or args["verdict"] not in ("accepted","rejected","blocked")
                                   or not isinstance(args["reason"],str) or not args["reason"].strip()):
        raise Blocked("decision arguments")
    if command == "reconcile_delivery" and (set(args) != {"key","status"} or args["status"] not in ("pending","sent")):
        raise Blocked("delivery arguments")
    nonce(doc)
    now = now or datetime.now(timezone.utc)
    if not now < instant(doc["expires_at"]) <= now + timedelta(days=1):
        raise Blocked("owner command expiry")
    verify_signature(doc, pubkey_path, verifier=verifier)
    return doc

"""sz-lab-v1: laboratory requests from Issue #413 to a local executor and results back to the Issue.

The comment text never grants execution: a request runs only under the owner's signed
sz-lab-admission-v1 (period, total and daily limits, concurrency, executors, work-key prefix and the
GitHub account IDs allowed to post requests). The sender is the comment's author_id as returned by
the GitHub API through the transport; nothing inside the comment text is trusted for it.
The controller keeps the ledger (state["lab"]) and the GitHub side; the executor host only sees
the exchange directory: control.json and inbox/<request>.json[.closed] (written here) and
outbox/<request>/ (read here).
Executors: "claude" now; "codex" is accepted by the protocol for a later runner adapter.
"""
from __future__ import annotations

import json
import os
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .core import Blocked, canonical, digest, safe_rel

REQUEST, ADMISSION, REVOKE = "sz-lab-v1", "sz-lab-admission-v1", "sz-lab-revoke-v1"
DISPATCH, RESULT, STATUS, PART = "sz-lab-dispatch-v1", "sz-lab-result-v1", "sz-lab-status-v1", "sz-lab-part-v1"
CONTROL, CLOSE = "sz-lab-control-v1", "sz-lab-close-v1"
EXECUTORS = ("claude", "codex")
LAB_ID = re.compile(r"LAB-[A-Z0-9-]{4,34}\Z")
WORK_KEY = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
PREFIX = re.compile(r"[a-z0-9-]{0,64}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
NONCE = re.compile(r"[A-Za-z0-9_-]{16,128}\Z")
MAX_PARTS_IN, MAX_SPEC = 12, 60000
MAX_FILES, MAX_FILE, MAX_RESULT = 40, 200_000, 400_000
REQUIRED = ("report.md", "tests.txt", "changes.diff")
MANIFEST = "_manifest.json"
COMMENT_LIMIT = 5900          # bytes of one outgoing comment; Issue intake reads at most 6000
START_WINDOW = timedelta(minutes=20)      # the runner must start a dispatched request within this
FINISH_MARGIN = timedelta(minutes=25)     # runner hard stop: dispatch + max_runtime + this
TIMEOUT_MARGIN = timedelta(minutes=30)    # controller gives up: dispatch + max_runtime + this
CONTROL_FRESH = timedelta(minutes=10)     # control.json older than this stops the runner
ACTIVE = ("dispatched", "running")
TERMINAL = ("finished", "failed", "blocked")
REQUEST_FIELDS = {"protocol", "type", "message_id", "work_key", "executor", "parent_message_id",
                  "part", "spec_sha256", "text"}
ADMISSION_FIELDS = {"protocol", "admission_id", "issued_at", "expires_at", "nonce", "executors", "max_requests",
                    "max_per_day", "max_concurrent", "max_runtime_minutes", "work_key_prefix", "requesters",
                    "signature"}
REVOKE_FIELDS = {"protocol", "admission_id", "admission_sha256", "issued_at", "expires_at", "nonce", "signature"}


def lab_sanitize(text):
    """Lab filter: credentials, private keys, long base64 runs, e-mail addresses.
    The general rules also reject any 48+ hex run and 10-12 digit numbers, i.e. every SHA-256 and INN
    in a lab task or report; the executor sandbox holds no secrets except the client token, which
    the runner checks for by exact value before publishing."""
    from .evidence import RULES
    for name in ("credential", "email"):
        if re.search(RULES[name], text):
            raise Blocked("sanitizer: " + name)
    for m in re.finditer(RULES["base64"], text):
        if not re.fullmatch(r"[0-9a-fA-F]+", m.group(0)):      # hex digests are evidence, not secrets
            raise Blocked("sanitizer: base64")
    return text


def _clean(text, fallback):
    try:
        return lab_sanitize(text)
    except Blocked as exc:
        return "%s (%s)" % (fallback, exc)


def _now():
    return datetime.now(timezone.utc)


def _instant(value):
    if not isinstance(value, str):
        raise Blocked("time")
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise Blocked("timezone required")
    return dt


def lab(state):
    return state.setdefault("lab", {"admission": None, "admission_sha256": None, "revoked": False,
                                    "nonces": [], "requests": {}, "order": [], "days": {}, "seq": 0})


# ---------- outgoing Issue comments (delivered by bridge.flush_issue, kind "issue_lab") ----------

def _post(state, key, body, rid=None, after_failure=False):
    """Outbox key carries a running number: the state file is saved with sorted keys, and the
    Issue must receive lab comments in the order they were produced (the body carries it too).
    flush_issue sends the comments of one request strictly in this order and never skips one."""
    L = lab(state)
    n = L.setdefault("posted", 0)
    raw = canonical(dict(body, seq=n)).decode()
    if len(raw.encode()) > 6000:
        raise Blocked("lab comment exceeds 6000 UTF-8 bytes")
    L["posted"] = n + 1
    state["outbox"]["lab:%09d:%s" % (n, key)] = {"kind": "issue_lab", "body": raw, "status": "pending",
                                                  "attempts": 0, "task_id": None, "lab_request": rid,
                                                  "message_id": key, "after_failure": after_failure}


_TG_STAGES = ("queued", "started", "finished", "failed", "blocked", "delivery_failed")
_TG_REASONS = {"lab admission expired": "expired", "lab admission revoked": "revoked",
               "admission replaced": "replaced", "daily request limit": "limit",
               "admission request limit": "limit", "executor timeout": "timeout"}


def _tg_notify(state, rid, stage, reason, extra):
    """Only registered requests. Keep separate from the R2 outbox so rollback cannot send
    a lab event as an ordinary task. The Issue sequence orders the notifications."""
    if stage not in _TG_STAGES or not isinstance(rid, str) or not LAB_ID.fullmatch(rid):
        return
    L = lab(state)
    rec = L["requests"].get(rid)
    if not rec or rec.get("header", {}).get("executor") not in EXECUTORS:
        return
    idem = digest(["tglab", rid, stage])
    seen = L.setdefault("tg_keys", {})
    if idem in seen:
        return
    files = (extra or {}).get("files_count")
    key = "tglab:%012d:%s" % (L["posted"], idem)
    L.setdefault("telegram_outbox", {})[key] = {
        "kind": "telegram_lab", "status": "pending", "attempts": 0, "message_id": idem,
        "request_id": rid, "executor": rec["header"]["executor"], "stage": stage,
        "cause": _TG_REASONS.get(reason) if stage in ("failed", "blocked") else None,
        "files": files if stage == "finished" and type(files) is int and 0 <= files < 10**6 else None}
    seen[idem] = key


def _status(state, rid, stage, reason="", *, work_key=None, extra=None):
    """One comment per (request, stage, reason). Same stage and reason twice -> one comment."""
    L = lab(state)
    rec = L["requests"].get(rid) if rid else None
    reason = _clean(reason, "reason withheld")[:300]
    if rec is not None:
        if rec.get("last_status") == [stage, reason]:
            return
        rec["last_status"] = [stage, reason]
    mid = "LABS-" + digest([rid, stage, reason, L["seq"]])[:24].upper()
    L["seq"] += 1
    body = {"protocol": STATUS, "type": "lab_status", "message_id": mid, "request_id": rid,
            "work_key": work_key or (rec or {}).get("work_key"), "stage": stage, "reason": reason,
            "at": _now().isoformat(timespec="seconds")}
    if extra:
        body.update(extra)
    _post(state, mid, body, rid, after_failure=stage == "delivery_failed")
    try:
        _tg_notify(state, rid, stage, reason, extra)
    except Exception:
        # Keep the Issue event. Record a counter only, never raw exception text.
        L["tg_enqueue_errors"] = L.get("tg_enqueue_errors", 0) + 1


def _chunks(text, frame):
    """Split text so that every frame(chunk) serialises to <= COMMENT_LIMIT bytes."""
    out, rest = [], text
    while rest:
        lo, hi = 1, len(rest)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if len(canonical(frame(rest[:mid]))) <= COMMENT_LIMIT:
                lo = mid
            else:
                hi = mid - 1
        if len(canonical(frame(rest[:lo]))) > COMMENT_LIMIT:
            raise Blocked("lab part framing")
        out.append(rest[:lo])
        rest = rest[lo:]
    return out or [""]


def _post_material(state, rid, name, text):
    file_sha = digest(text.encode())
    base = {"protocol": PART, "type": "lab_material", "request_id": rid, "name": name,
            "file_sha256": file_sha, "index": 999, "total": 999, "part_sha256": "0" * 64,
            "message_id": "LABP-" + "0" * 24, "seq": 999999999}
    pieces = _chunks(text, lambda t: dict(base, text=t))
    for i, piece in enumerate(pieces, 1):
        mid = "LABP-" + digest([rid, name, file_sha, i])[:24].upper()
        _post(state, mid, dict(base, index=i, total=len(pieces), text=piece,
                               part_sha256=digest(piece.encode()), message_id=mid), rid)
    return len(pieces)


# ---------- owner documents ----------

def owner_document(state, doc, cfg, *, verifier=None, now=None):
    from .gate import verify_signature
    L = lab(state)
    now = now or _now()
    try:
        if doc.get("protocol") == ADMISSION:
            if set(doc) != ADMISSION_FIELDS:
                raise Blocked("admission schema")
            start, end = _instant(doc["issued_at"]), _instant(doc["expires_at"])
            if not start <= now < end or end - start > timedelta(days=31):
                raise Blocked("admission validity interval")
            if (not isinstance(doc["admission_id"], str) or not WORK_KEY.fullmatch(doc["admission_id"])
                    or not isinstance(doc["executors"], list) or not doc["executors"]
                    or set(doc["executors"]) - set(EXECUTORS) or len(set(doc["executors"])) != len(doc["executors"])
                    or not isinstance(doc["work_key_prefix"], str) or not PREFIX.fullmatch(doc["work_key_prefix"])):
                raise Blocked("admission fields")
            req = doc["requesters"]
            if (not isinstance(req, list) or not 1 <= len(req) <= 10 or len(set(req)) != len(req)
                    or any(type(i) is not int or not 0 < i < 2 ** 53 for i in req)):
                raise Blocked("admission requesters")
            for key, top in (("max_requests", 500), ("max_per_day", 100), ("max_concurrent", 4), ("max_runtime_minutes", 240)):
                if type(doc[key]) is not int or not 1 <= doc[key] <= top:
                    raise Blocked("admission " + key)
            if not isinstance(doc["nonce"], str) or not NONCE.fullmatch(doc["nonce"]) or doc["nonce"] in L["nonces"]:
                raise Blocked("admission nonce")
            old = L["admission"]
            if old and _instant(doc["issued_at"]) <= _instant(old["issued_at"]):
                raise Blocked("admission supersession")
            verify_signature(doc, cfg["owner_pub"], verifier=verifier)
            L["nonces"].append(doc["nonce"])
            L["admission"], L["admission_sha256"], L["revoked"] = doc, digest(doc), False
            _status(state, None, "admission_installed", doc["admission_id"],
                    extra={"expires_at": doc["expires_at"], "max_requests": doc["max_requests"],
                           "max_per_day": doc["max_per_day"], "max_concurrent": doc["max_concurrent"],
                           "requesters": doc["requesters"], "admission_sha256": L["admission_sha256"]})
        elif doc.get("protocol") == REVOKE:
            if set(doc) != REVOKE_FIELDS:
                raise Blocked("revocation schema")
            old = L["admission"]
            if not old or doc["admission_id"] != old["admission_id"] or doc["admission_sha256"] != L["admission_sha256"]:
                raise Blocked("revocation scope")
            start, end = _instant(doc["issued_at"]), _instant(doc["expires_at"])
            if not start <= now < end or end - start > timedelta(days=1):
                raise Blocked("revocation validity interval")
            if not isinstance(doc["nonce"], str) or not NONCE.fullmatch(doc["nonce"]) or doc["nonce"] in L["nonces"]:
                raise Blocked("revocation nonce")
            verify_signature(doc, cfg["owner_pub"], verifier=verifier)
            L["nonces"].append(doc["nonce"])
            L["revoked"] = True
            _status(state, None, "admission_revoked", doc["admission_id"])
        else:
            return False
    except (Blocked, KeyError, TypeError, ValueError, OSError) as exc:
        _status(state, None, "admission_rejected", str(exc) if isinstance(exc, Blocked) else type(exc).__name__)
    return True


def admission_problem(state, executor, work_key, now=None):
    L = lab(state)
    adm = L["admission"]
    now = now or _now()
    if not adm:
        return "lab admission absent"
    if L["revoked"]:
        return "lab admission revoked"
    if not _instant(adm["issued_at"]) <= now < _instant(adm["expires_at"]):
        return "lab admission expired"
    if executor not in adm["executors"]:
        return "executor not admitted"
    if not work_key.startswith(adm["work_key_prefix"]):
        return "work key outside admission"
    return None


# ---------- intake ----------

def _validate_request(m):
    if not isinstance(m, dict) or set(m) != REQUEST_FIELDS or m["protocol"] != REQUEST or m["type"] != "lab_request":
        raise Blocked("request schema")
    if not isinstance(m["message_id"], str) or not LAB_ID.fullmatch(m["message_id"]):
        raise Blocked("request message ID")
    if not isinstance(m["work_key"], str) or not WORK_KEY.fullmatch(m["work_key"]):
        raise Blocked("work key")
    if m["executor"] not in EXECUTORS:
        raise Blocked("executor")
    if m["parent_message_id"] is not None and (not isinstance(m["parent_message_id"], str)
                                               or not LAB_ID.fullmatch(m["parent_message_id"])):
        raise Blocked("parent message ID")
    p = m["part"]
    if (not isinstance(p, list) or len(p) != 2 or any(type(x) is not int for x in p)
            or not 1 <= p[1] <= MAX_PARTS_IN or not 1 <= p[0] <= p[1]):
        raise Blocked("part")
    if not isinstance(m["spec_sha256"], str) or not SHA.fullmatch(m["spec_sha256"]):
        raise Blocked("spec SHA")
    if not isinstance(m["text"], str) or not m["text"]:
        raise Blocked("text")


def sender_problem(state, author):
    """author: GitHub numeric account ID from the API (transport field author_id), or None."""
    adm = lab(state)["admission"]
    if not adm:
        return "lab admission absent"
    if type(author) is not int:
        return "sender unknown"
    if author not in adm["requesters"]:
        return "sender not admitted"
    return None


def ingest(state, message, *, author=None, now=None):
    """One Issue comment with protocol sz-lab-v1. Idempotent for repeated delivery of the same comment.
    A comment from an unknown or unadmitted sender changes nothing but gets a blocked status."""
    sanitize = lab_sanitize
    L = lab(state)
    rid = message.get("message_id") if isinstance(message, dict) and isinstance(message.get("message_id"), str) else None
    try:
        _validate_request(message)
    except Blocked as exc:
        if rid and LAB_ID.fullmatch(rid) and rid not in L["requests"]:
            _status(state, rid, "blocked", str(exc))
        return
    rec = L["requests"].get(rid)
    if rec is not None and rec["stage"] != "receiving":
        return                                    # replay of a known request: never queued twice
    problem = sender_problem(state, author)
    if problem:
        _status(state, rid, "rejected_comment", problem)   # the request ID stays free for its real sender
        return
    header = {k: message[k] for k in ("work_key", "executor", "parent_message_id", "spec_sha256")}
    header["parts"] = message["part"][1]
    if rec is None:
        rec = {"header": header, "work_key": message["work_key"], "stage": "receiving", "parts": {}, "author": author}
        L["requests"][rid] = rec
        L["order"].append(rid)
    if rec.get("author") != author:
        rec["stage"] = "blocked"
        rec.pop("parts", None)
        _status(state, rid, "blocked", "parts from different senders")
        return
    if rec["header"] != header:
        rec["stage"] = "blocked"
        _status(state, rid, "blocked", "part header conflict")
        return
    index = str(message["part"][0])
    if index in rec["parts"]:
        if rec["parts"][index] != message["text"]:
            rec["stage"] = "blocked"
            _status(state, rid, "blocked", "part text conflict")
        return
    rec["parts"][index] = message["text"]
    if len(rec["parts"]) < header["parts"]:
        _status(state, rid, "waiting", "parts %d/%d" % (len(rec["parts"]), header["parts"]))
        return
    text = "".join(rec["parts"][str(i)] for i in range(1, header["parts"] + 1))
    del rec["parts"]
    try:
        if len(text) > MAX_SPEC:
            raise Blocked("request exceeds %d characters" % MAX_SPEC)
        if digest(text.encode()) != header["spec_sha256"]:
            raise Blocked("spec SHA mismatch")
        sanitize(text)
        parent = header["parent_message_id"]
        if parent is not None:
            prev = L["requests"].get(parent)
            if not prev or prev["work_key"] != rec["work_key"]:
                raise Blocked("parent request absent")
        for other_id in L["order"]:
            other = L["requests"][other_id]
            if (other_id != rid and other.get("header", {}).get("spec_sha256") == header["spec_sha256"]
                    and other["work_key"] == rec["work_key"] and other["header"]["parent_message_id"] == parent
                    and other["stage"] not in ("blocked",)):
                raise Blocked("same request already accepted as " + other_id)
        problem = admission_problem(state, header["executor"], rec["work_key"], now)
        if problem:
            raise Blocked(problem)
        adm = L["admission"]
        used = sum(1 for r in L["requests"].values() if r.get("admission_id") == adm["admission_id"])
        if used >= adm["max_requests"]:
            raise Blocked("admission request limit")
        day = (now or _now()).date().isoformat()
        if L["days"].get(day, 0) >= adm["max_per_day"]:
            raise Blocked("daily request limit")
    except Blocked as exc:
        rec["stage"] = "blocked"
        _status(state, rid, "blocked", str(exc))
        return
    L["days"][day] = L["days"].get(day, 0) + 1
    rec.update(stage="queued", admission_id=adm["admission_id"], admission_sha256=L["admission_sha256"],
               text=text, queued_at=(now or _now()).isoformat())
    _status(state, rid, "queued", "", extra={"spec_sha256": header["spec_sha256"], "executor": header["executor"]})


# ---------- dispatch and results ----------

def _exchange(cfg):
    root = Path(cfg["lab_exchange"])
    for sub in ("inbox", "outbox"):
        p = root / sub
        st = p.lstat()
        if not stat.S_ISDIR(st.st_mode):
            raise Blocked("lab exchange layout")
    return root


def _write_once(path, data):
    """Exclusive create; an identical existing file (crash after write, before state save) is accepted."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    except FileExistsError:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or path.read_bytes() != data:
            raise Blocked("lab inbox conflict")
        return
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _close(root, rid):
    """Terminal on the controller side: the runner must not start it and must stop it if running."""
    _write_once(root / "inbox" / (rid + ".closed"), canonical({"protocol": CLOSE, "request_id": rid}))


def _control(state, root, now):
    """control.json: admission state for the runner, re-signed by freshness every few minutes.
    If the controller stops writing it (channel disabled, controller down), the runner stops within
    CONTROL_FRESH: a stale file neither starts nor keeps running any executor."""
    L = lab(state)
    adm = L["admission"] or {}
    want = {"protocol": CONTROL, "admission_id": adm.get("admission_id"),
            "admission_sha256": L["admission_sha256"], "revoked": bool(L["revoked"]),
            "expires_at": adm.get("expires_at"), "max_concurrent": adm.get("max_concurrent", 0),
            "max_runtime_minutes": adm.get("max_runtime_minutes", 0)}
    path = root / "control.json"
    try:
        old = json.loads(path.read_bytes())
        fresh = _instant(old.pop("fresh_until"))
        if old == want and fresh - now > CONTROL_FRESH / 2:
            return
    except (FileNotFoundError, ValueError, KeyError, AttributeError, Blocked):
        pass
    tmp = root / ".control.tmp"
    tmp.write_bytes(canonical(dict(want, fresh_until=(now + CONTROL_FRESH).isoformat())))
    os.replace(tmp, path)


def _regular_text(path, limit):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
        raise Blocked("lab result file")
    return path.read_bytes()


def _collect(state, rid, rec, root, now):
    base = root / "outbox" / rid
    try:
        st = base.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(st.st_mode):
        raise Blocked("lab outbox layout")
    if rec["stage"] == "dispatched" and (base / "started.json").exists():
        started = json.loads(_regular_text(base / "started.json", 4000))
        if started.get("request_id") != rid:
            raise Blocked("lab started binding")
        rec["stage"] = "running"
        rec["started_at"] = now.isoformat()
        _status(state, rid, "started", "", extra={"executor": rec["header"]["executor"]})
    final = base / "final.json"
    if not final.exists():
        return
    doc = json.loads(_regular_text(final, 60000))
    omitted = doc.get("omitted", [])
    if (doc.get("protocol") != RESULT or doc.get("request_id") != rid or doc.get("outcome") not in ("finished", "failed")
            or not isinstance(doc.get("summary"), str) or not isinstance(doc.get("files"), list)
            or len(doc["files"]) > MAX_FILES or not isinstance(omitted, list) or len(omitted) > 500
            or not isinstance(doc.get("no_changes", False), bool)):
        raise Blocked("lab result schema")
    total, materials, withheld, names = 0, [], [], set()
    for i, item in enumerate(doc["files"]):
        name, sha = item.get("name"), item.get("sha256")
        safe_rel(name)
        if name in names or name == MANIFEST:
            raise Blocked("lab result duplicate name")
        names.add(name)
        if not isinstance(sha, str) or not SHA.fullmatch(sha):
            raise Blocked("lab result file SHA")
        data = _regular_text(base / "files" / name, MAX_FILE)
        if digest(data) != sha:
            raise Blocked("lab result file mismatch")
        total += len(data)
        if total > MAX_RESULT:
            raise Blocked("lab result exceeds %d bytes" % MAX_RESULT)
        try:
            public = lab_sanitize(name)
        except Blocked:
            public = "withheld-name-%d" % i
        try:
            text = data.decode("utf-8")
            if public != name:
                raise Blocked("sanitizer: file name")
            lab_sanitize(text)
            materials.append((name, text))
        except (UnicodeDecodeError, Blocked) as exc:
            withheld.append({"name": public, "sha256": sha, "bytes": len(data),
                             "reason": str(exc) if isinstance(exc, Blocked) else "not UTF-8 text"})
    omitted_public = []
    for i, item in enumerate(omitted):
        if not isinstance(item, dict):
            raise Blocked("lab result schema")
        name = item.get("name") if isinstance(item.get("name"), str) else "?"
        try:
            lab_sanitize(name)
        except Blocked:
            name = "withheld-name-o%d" % i
        omitted_public.append({"name": name,
                               "bytes": item.get("bytes") if type(item.get("bytes")) is int else None,
                               "reason": _clean(str(item.get("reason", ""))[:200], "reason withheld")})
    outcome, reason = doc["outcome"], str(doc.get("reason", "")) if doc["outcome"] == "failed" else ""
    published = {n for n, _ in materials}
    missing = [n for n in REQUIRED if n not in published]
    problems = []
    if missing:
        problems.append("required material missing or withheld: " + ", ".join(missing))
    if withheld and not missing:
        problems.append("%d material(s) withheld" % len(withheld))
    if omitted_public:
        problems.append("%d file(s) over limits not transferred" % len(omitted_public))
    if outcome == "finished" and problems:
        outcome, reason = "failed", "; ".join(problems)
    summary = _clean(doc["summary"][:1500], "summary withheld")
    manifest = []
    for name, text in materials:
        parts = _post_material(state, rid, name, text)
        manifest.append({"name": name, "sha256": digest(text.encode()), "bytes": len(text.encode()), "parts": parts})
    inventory = canonical({"request_id": rid, "files": manifest, "withheld": withheld, "omitted": omitted_public,
                           "no_changes": doc.get("no_changes", False)}).decode()
    inv_parts = _post_material(state, rid, MANIFEST, inventory)
    rec["stage"] = outcome
    rec["result"] = {"files": len(manifest), "withheld": len(withheld), "omitted": len(omitted_public), "outcome": outcome}
    rec.pop("text", None)
    extra = {"summary": summary, "files_count": len(manifest), "total_bytes": sum(m["bytes"] for m in manifest),
             "withheld_count": len(withheld), "omitted_count": len(omitted_public),
             "no_changes": doc.get("no_changes", False),
             "manifest": {"name": MANIFEST, "sha256": digest(inventory.encode()), "bytes": len(inventory.encode()),
                          "parts": inv_parts}}
    try:
        _status(state, rid, outcome, reason[:300], extra=extra)
    except Blocked:
        rec.pop("last_status", None)
        _status(state, rid, outcome, reason[:300], extra=dict(extra, summary=summary[:300]))


def _delivery_failures(state):
    """Comments that flush_issue gave up on (retry limit) or found conflicting in the Issue."""
    for key, ev in sorted(state["outbox"].items()):
        if ev.get("kind") == "issue_lab" and ev.get("status") in ("abandoned", "conflict") and not ev.get("reported"):
            ev["reported"] = True
            if ev.get("after_failure"):  # do not recursively notify about a failed failure notice
                continue
            rid = ev.get("lab_request")
            rec = lab(state)["requests"].get(rid) if rid else None
            if rec is not None:
                rec["delivery"] = "failed"
            _status(state, rid, "delivery_failed", "comment %s %s" % (ev.get("message_id"), ev["status"]))


def step(state, cfg, *, now=None):
    """Called every controller tick: control file, results of active requests, then dispatch."""
    L = lab(state)
    now = now or _now()
    root = _exchange(cfg)
    _control(state, root, now)
    _delivery_failures(state)
    adm = L["admission"]
    for rid in list(L["order"]):
        rec = L["requests"][rid]
        if rec["stage"] in ACTIVE:
            try:
                _collect(state, rid, rec, root, now)
            except (Blocked, KeyError, TypeError, ValueError, OSError) as exc:
                rec["stage"] = "failed"
                rec.pop("text", None)
                _close(root, rid)
                _status(state, rid, "failed", "result rejected: " + (str(exc) if isinstance(exc, Blocked) else type(exc).__name__))
                continue
            if rec["stage"] in ACTIVE and now > _instant(rec["finish_by"]) + (TIMEOUT_MARGIN - FINISH_MARGIN):
                rec["stage"] = "failed"
                rec.pop("text", None)
                _close(root, rid)
                _status(state, rid, "failed", "executor timeout")
    active = [r for r in L["requests"].values() if r["stage"] in ACTIVE]
    for rid in list(L["order"]):
        rec = L["requests"][rid]
        if rec["stage"] != "queued":
            continue
        problem = admission_problem(state, rec["header"]["executor"], rec["work_key"], now)
        if problem or rec.get("admission_sha256") != L["admission_sha256"]:
            rec["stage"] = "blocked"
            rec.pop("text", None)
            _status(state, rid, "blocked", problem or "admission replaced")
            continue
        if any(r["work_key"] == rec["work_key"] for r in active):
            _status(state, rid, "waiting", "previous request on the same work key")
            continue
        if len(active) >= adm["max_concurrent"]:
            _status(state, rid, "waiting", "executor slots busy (%d)" % adm["max_concurrent"])
            continue
        runtime = timedelta(minutes=adm["max_runtime_minutes"])
        fields = {"protocol": DISPATCH, "request_id": rid, "work_key": rec["work_key"],
                  "executor": rec["header"]["executor"], "parent_message_id": rec["header"]["parent_message_id"],
                  "spec_sha256": rec["header"]["spec_sha256"], "text": rec["text"],
                  "admission_id": rec["admission_id"], "admission_sha256": rec["admission_sha256"],
                  "start_by": (now + START_WINDOW).isoformat(), "finish_by": (now + runtime + FINISH_MARGIN).isoformat()}
        path = root / "inbox" / (rid + ".json")
        try:
            # Written before a crash that lost the state save: adopt it only if it is this very dispatch.
            prior = json.loads(_regular_text(path, 200_000))
            if {k: v for k, v in prior.items() if k not in ("start_by", "finish_by")} != \
                    {k: v for k, v in fields.items() if k not in ("start_by", "finish_by")}:
                raise Blocked("lab inbox conflict")
            fields = prior
        except FileNotFoundError:
            pass
        body = canonical(fields)
        _write_once(path, body)
        finish_by = _instant(fields["finish_by"])
        rec.update(stage="dispatched", dispatched_at=now.isoformat(), finish_by=finish_by.isoformat(),
                   inbox_sha256=digest(body))
        rec.pop("text", None)
        active.append(rec)
        _status(state, rid, "dispatched", "")

"""Approval design: verification only. Enforcement requires a separate trusted UID."""
from __future__ import annotations

import base64
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .core import Blocked, SHA, StateStore, canonical, digest


def verify_approval(document, *, public_key, state_dir, task_id, action, code_sha256,
                    scope, verifier=None, now=None):
    store = StateStore(state_dir)
    record = approval_record(document, public_key=public_key, state_dir=state_dir, task_id=task_id,
                             action=action, code_sha256=code_sha256, scope=scope, verifier=verifier, now=now)
    with store.locked() as state:
        if document["nonce"] in state["receipts"]:
            raise Blocked("approval replay")
        state["receipts"][document["nonce"]] = record
    return record["receipt"]


def approval_record(document, *, public_key, state_dir, task_id, action, code_sha256, scope, verifier=None, now=None):
    if action not in {"start", "develop_idea"}:
        raise Blocked("critical action disabled in staged package")
    if verifier is None:
        verifier = subprocess.run
    if not isinstance(document, dict) or set(document) != {"protocol", "task_id", "action", "code_sha256", "scope", "expires_at", "nonce", "signature"}:
        raise Blocked("approval schema")
    payload = {k: v for k, v in document.items() if k != "signature"}
    if (payload["protocol"] != "sz-approval-v1" or payload["task_id"] != task_id or
            payload["action"] != action or payload["code_sha256"] != code_sha256 or
            payload["scope"] != scope or not SHA.fullmatch(code_sha256)):
        raise Blocked("approval scope mismatch")
    if not isinstance(payload["nonce"], str) or not 16 <= len(payload["nonce"]) <= 128:
        raise Blocked("approval nonce")
    try:
        expiry = datetime.fromisoformat(payload["expires_at"].replace("Z", "+00:00"))
        instant = now or datetime.now(timezone.utc)
    except (TypeError, ValueError) as exc:
        raise Blocked("approval expiry") from exc
    if expiry.tzinfo is None or expiry <= instant or (expiry - instant).total_seconds() > 86400:
        raise Blocked("approval expired or too long")
    verify_signature(document, public_key, verifier=verifier, directory=state_dir)
    return dict(task_id=task_id, action=action, code_sha256=code_sha256, scope=scope,
                receipt=digest(payload), used_at=instant.isoformat())


def verify_signature(document, public_key, *, verifier=None, directory=None):
    payload = {k: v for k, v in document.items() if k != "signature"}
    verifier = verifier or subprocess.run
    if not Path(public_key).is_file():
        raise Blocked("trusted public key unavailable")
    try:
        signature = base64.b64decode(document["signature"], validate=True)
    except (TypeError, ValueError) as exc:
        raise Blocked("approval signature encoding") from exc
    if len(signature) != 64:
        raise Blocked("approval signature length")
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        msg = Path(temp) / "message"
        sig = Path(temp) / "signature"
        msg.write_bytes(canonical(payload))
        sig.write_bytes(signature)
        try:
            result = verifier(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public_key),
                               "-rawin", "-in", str(msg), "-sigfile", str(sig)],
                              capture_output=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise Blocked("signature verifier unavailable") from exc
        if result.returncode:
            raise Blocked("invalid approval signature")

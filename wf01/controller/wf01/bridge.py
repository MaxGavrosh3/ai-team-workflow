"""Issue polling and durable notification outbox. No network use on import."""
from __future__ import annotations

import json
import os
import re
import time
import urllib.request
import urllib.error
import socket
from datetime import datetime, timezone

from . import adapters
from .core import (Blocked, StateStore, canonical, digest, register, register_gateway,
                   validate_gateway_request, validate_request)


class RegistrationPending(Blocked):
    pass


def _reply(state, message_id, task_id, stage, reason="", *, identity=None):
    body = {"protocol": "sz-ack-v1", "message_id": message_id, "task_id": task_id,
            "stage": stage, "reason": str(reason)[:300]}
    task = state["tasks"].get(task_id, {})
    body.update(kanban_task_id=task_id if task else None, work_key=task.get("work_key"),
                route=task.get("work_kind"), run_id=task.get("last_model_run") or task.get("run_id"),
                spec_sha256=(task.get("versions") or [{}])[-1].get("spec_sha256"))
    key = "ack:product:" + identity if identity is not None else "ack:" + message_id + ":" + digest(body)[:16]
    state["outbox"].setdefault(key, {"kind": "issue_ack", "task_id": task_id, "body": canonical(body).decode(),
                                      "status": "pending", "attempts": 0})


def _safe_mid(value, body):
    candidate = value.get("message_id") if isinstance(value, dict) else None
    if isinstance(candidate, str) and 1 <= len(candidate) <= 38 and candidate.isascii() and all(c.isupper() or c.isdigit() or c == "-" for c in candidate):
        return candidate
    return "INVALID-" + digest(body.encode())[:24].upper()


def status_body(state, task_id, message_id, *, now=None):
    task = state["tasks"][task_id]
    activity = max([task.get("last_activity", "")] + [v.get("at", "") for v in state["outbox"].values()
                    if v.get("task_id") == task_id] +
                   [v.get("at", "") for v in task.get("history", [])], default="")
    issues = [v for v in state["outbox"].values() if v.get("task_id") == task_id and v.get("kind") != "kanban_status" and v.get("last_error")]
    kanban = [v for v in state["outbox"].values() if v.get("task_id") == task_id and v.get("kind") == "kanban_status" and v.get("last_error")]
    was_started = bool(task.get("used_run_ids"))
    was_authorized = was_started or task.get("stage") == "draft"
    lifecycle = ("accepted" if (task.get("owner") or {}).get("verdict") == "accepted" else
                 "rejected" if (task.get("owner") or {}).get("verdict") == "rejected" else
                 "started" if task.get("stage") in ("developer", "idea_review") else
                 "finished" if task.get("external") or task.get("stage") in ("development_finished", "tests_blocked", "technical_review", "product_review", "owner_decision", "idea_ready", "rework") else
                 "started" if was_started else "authorized" if was_authorized else "card_linked")
    waiting = str(task.get("reason") or "")[:200]
    current_run = task.get("last_model_run") or task.get("run_id")
    marker = state.get("runs", {}).get(current_run, {})
    unobserved = state.get("active") or task["stage"] in ("developer","spec_authoring","idea_review")
    liveness = marker.get("liveness", "unobserved" if unobserved else "current")
    body = {"protocol": "sz-status-v1", "message_id": message_id, "task_id": task_id,
            "stage": task["stage"], "run_id": current_run, "privilege_separation": "not_enforced",
            "streams": marker.get("stream_summary", {}),
            "evidence_attested_by": (task.get("developer") or {}).get("evidence_attested_by", "unconfirmed"),
            "spec_sha256": (task.get("versions") or [{}])[-1].get("spec_sha256") or task.get("registration", {}).get("spec_sha256"),
            "code_sha256": task.get("code_sha256"), "registration_sha256": task.get("registration_sha"),
            "role": marker.get("role") or ("codex" if task["stage"] == "developer" else "claude" if task["stage"] == "idea_review" else None),
            "tests_status": (task.get("tests") or {}).get("status"),
            "developer_status": (task.get("developer") or {}).get("status"),
            "last_activity": activity, "reason": waiting, "waiting_reason": waiting,
            "lifecycle": lifecycle, "liveness": liveness,
            "authorized": was_authorized,
            "started": was_started,
            "delivery_blocked": bool(issues), "delivery_reason": issues[-1].get("last_error") if issues else None,
            "kanban_blocked": bool(kanban),
            "technical_verdict": (task.get("technical") or {}).get("verdict"),
            "product_verdict": (task.get("product") or {}).get("verdict"),
            "owner_verdict": (task.get("owner") or {}).get("verdict")}
    if len(canonical(body)) > 6000:
        raise Blocked("status exceeds 6000 UTF-8 bytes")
    return body


def _status(state, task_id, message_id):
    if task_id not in state["tasks"]:
        _reply(state, message_id, task_id, "blocked", "task not found")
        return
    body = status_body(state, task_id, message_id)
    key = "status:" + message_id + ":" + digest(body)[:16]
    state["outbox"].setdefault(key, {"kind": "issue_status", "body": canonical(body).decode(),
                                      "status": "pending", "attempts": 0})


def poll_issue(state_dir, *, comments=None, lookup=None, create=None, search=None):
    if lookup is None:
        lookup = adapters.kanban_task
    comments = adapters.handoff_comments() if comments is None else comments
    store = StateStore(state_dir)
    imported = []
    for comment in comments:
        body = comment.get("body", "") if isinstance(comment, dict) else ""
        try:
            if not isinstance(body, str):
                raise Blocked("comment body absent")
            if len(body.encode("utf-8")) > 6000:
                raise Blocked("request exceeds 6000 UTF-8 bytes")
            message = json.loads(body)
        except (TypeError, ValueError, UnicodeError) as exc:
            if isinstance(body, str) and ('"sz-task-' in body or '"status_request"' in body):
                found = re.search(r'"message_id"\s*:\s*"([A-Z0-9-]{1,38})"', body[:10000])
                invalid_mid = _safe_mid({"message_id": found.group(1)} if found else {}, body)
                with store.locked() as state:
                    _reply(state, invalid_mid, None, "rejected", str(exc))
            continue
        if not isinstance(message, dict):
            continue
        if message.get("protocol") == "sz-handoff-v1" and message.get("type") == "knowledge_draft":
            try:
                payload = message["payload"]
                try:
                    embedded = json.loads(payload) if isinstance(payload, str) else payload
                except ValueError:
                    embedded = None
                if not isinstance(embedded, dict) or embedded.get("protocol") not in ("sz-task-v1", "sz-task-v2"):
                    mid = _safe_mid(message, body)
                    if mid.startswith("SZ-PROD-"):
                        continue
                    with store.locked() as state:
                        knowledge = state.setdefault("knowledge", {})
                        key = message.get("work_key")
                        if mid in state["messages"] and state["messages"][mid] != digest(body.encode()):
                            _reply(state, mid, None, "rejected", "conflicting message ID")
                        else:
                            from .evidence import sanitize
                            sanitize(str(payload))
                            state["messages"][mid] = digest(body.encode())
                            knowledge[mid] = {"payload": payload, "work_key": key}
                            _reply(state, mid, state.get("work_keys",{}).get(key), "knowledge_recorded")
                    continue
                if not isinstance(embedded, dict) or embedded.get("message_id") != message.get("message_id"):
                    raise Blocked("handoff message ID mismatch")
                message = embedded
            except (KeyError, TypeError, ValueError) as exc:
                with store.locked() as state:
                    _reply(state, _safe_mid(message, body), None, "blocked", str(exc))
                continue
        if message.get("protocol") not in ("sz-task-v1", "sz-task-v2", "sz-status-v1"):
            continue
        if message.get("protocol") == "sz-status-v1" and message.get("type") != "status_request":
            continue
        mid = _safe_mid(message, body)
        try:
            if isinstance(message, dict) and message.get("protocol") == "sz-status-v1":
                if set(message) != {"protocol", "type", "message_id", "task_id"} or message["type"] != "status_request" or not isinstance(message["task_id"], str):
                    raise Blocked("status request schema")
                with store.locked() as state:
                    _status(state, message["task_id"], mid)
            elif isinstance(message, dict) and message.get("protocol") == "sz-task-v2":
                validate_gateway_request(message)
                from .evidence import sanitize
                for field in ("goal","specification","acceptance_criteria","allowed_paths","dependencies"):
                    sanitize(canonical(message[field]).decode())
                with store.locked() as state:
                    raw = state.setdefault("raw_messages", {})
                    if mid in raw and raw[mid] != digest(body.encode()):
                        _reply(state, mid, None, "rejected", "conflicting message bytes")
                        continue
                    raw[mid] = digest(body.encode())
                    key = message["work_key"]
                    linked = state.get("work_keys", {}).get(key)
                    task_id = message["task_id"] or linked
                    if mid in state["messages"] and linked:
                        if state["messages"][mid] != digest(message):
                            _reply(state, mid, linked, "rejected", "conflicting message ID")
                        else:
                            _reply(state, mid, linked, "duplicate", mid)
                        continue
                    if message["work_kind"] == "clarification" and not linked:
                        raise Blocked("original request absent")
                    pending = state.setdefault("pending_create", {})
                    old = pending.get(key)
                    tag = "sz-wf01:" + key
                    if old and (old["message_id"] != mid or old["spec_sha256"] != message["spec_sha256"]):
                        raise Blocked("conflicting pending create")
                    if not task_id:
                        pending[key] = dict(message_id=mid, spec_sha256=message["spec_sha256"],
                                            idempotency_tag=tag, request=message, body=body, attempted=bool(old and old.get("attempted")))
                if not task_id:
                    if old and old.get("attempted"):
                        if search is None:
                            raise RegistrationPending("awaiting Kanban tag reconciliation")
                        try:
                            matches = search(tag)
                        except (OSError, ValueError) as exc:
                            raise RegistrationPending("Kanban tag search unavailable") from exc
                        if len(matches) != 1:
                            raise RegistrationPending("awaiting unique Kanban tag")
                        task_id = matches[0]
                    if not task_id:
                        if create is None:
                            raise Blocked("Kanban create contract unavailable")
                        with store.locked() as state:
                            state["pending_create"][key]["attempted"] = True
                        try:
                            task_id = create(tag, "triage")
                        except Exception as exc:
                            raise RegistrationPending("Kanban create uncertain") from exc
                card = lookup(task_id)
                if card.get("id") != task_id:
                    raise Blocked("Kanban task identity mismatch")
                with store.locked() as state:
                    item = register_gateway(state, message, task_id)
                    state.get("pending_create", {}).pop(key, None)
                    original = state.get("duplicate_messages", {}).get(mid)
                    _reply(state, mid, task_id, "duplicate" if original else "received", original or item["reason"])
                    imported.append([task_id, item["stage"]])
            else:
                validate_request(message)
                reg = message["registration"]
                from .evidence import sanitize
                sanitize(canonical([reg["requirements"],reg["acceptance_criteria"],reg["allowed_paths"]]).decode())
                card = lookup(reg["task_id"])
                if card.get("id") != reg["task_id"]:
                    raise Blocked("Kanban task identity mismatch")
                with store.locked() as state:
                    raw = state.setdefault("raw_messages", {})
                    if mid in raw and raw[mid] != digest(body.encode()):
                        _reply(state, mid, reg["task_id"], "rejected", "conflicting message bytes")
                        continue
                    duplicate = mid in state["messages"]
                    raw[mid] = digest(body.encode())
                    item = register(state, reg, trusted=False)
                    _reply(state, mid, reg["task_id"], "duplicate" if duplicate else "received", mid if duplicate else item["reason"])
                    imported.append([reg["task_id"], item["stage"]])
        except (Blocked, KeyError, TypeError, ValueError, OSError) as exc:
            with store.locked() as state:
                known = state.get("work_keys", {}).get(message.get("work_key")) if isinstance(message, dict) else None
                _reply(state, mid, known, "registration_pending" if isinstance(exc, RegistrationPending) else "blocked", str(exc))
    return imported


def import_product_comments(state_dir, *, comments=None):
    from .core import accept_product
    comments = adapters.handoff_comments() if comments is None else comments
    store = StateStore(state_dir)
    accepted = []
    for comment in comments:
        try:
            message = json.loads(comment["body"])
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            continue
        if not isinstance(message, dict) or not str(message.get("message_id", "")).startswith("SZ-PROD-"):
            continue
        with store.locked() as state:
            matches = [task_id for task_id, task in state["tasks"].items()
                       if task.get("request") and message["message_id"] == "SZ-PROD-" + task["request"]["message_id"]]
            task_id = matches[0] if len(matches) == 1 else None
            mid = _safe_mid(message, comment["body"])
            identity = digest([message.get("protocol"), message.get("sender"), message.get("recipient"),
                               mid, task_id, message])
            rejected = state.setdefault("product_rejections", {})
            if identity in rejected:
                continue
            if task_id is None:
                reason = "product reply not correlated"
                rejected[identity] = reason
                _reply(state, mid, None, "rejected", reason, identity=identity)
                continue
            try:
                already = mid in state["messages"]
                accept_product(state, task_id, message)
                if not already:
                    accepted.append(task_id)
            except (Blocked, KeyError, TypeError, ValueError) as exc:
                reason = str(exc)
                rejected[identity] = reason
                _reply(state, mid, task_id, "rejected", reason, identity=identity)
    return accepted


LAB_RETRY_LIMIT = 8


def _lab_delivery(event, existing_by_id, instant):
    """One lab comment: confirm by message ID and exact body in the Issue history; a different body
    under the same ID is a conflict (never confirmed, never resent). Not confirmed and not in flight:
    "go" (send now) or "wait" (backoff after a failed or unanswered attempt, retry limit)."""
    if event["status"] in ("sent", "cancelled", "abandoned", "conflict"):
        return "done"
    bodies = existing_by_id.get(event.get("message_id"), [])
    if event["body"] in bodies:
        event["status"] = "sent"
        event.pop("last_error", None)
        return "sent"
    if bodies:
        event["status"] = "conflict"
        event["last_error"] = "different comment under the same message ID"
        return "done"
    if event["status"] == "sending":
        since = max(event.get("error_at") or 0, event.get("attempted_at") or 0)
        if event["attempts"] >= LAB_RETRY_LIMIT:
            event["status"] = "abandoned"
            return "done"
        if instant - since < min(3600, 60 * 2 ** (event["attempts"] - 1)):
            return "wait"
    return "go"


def flush_issue(state_dir, *, comments=None, reply=None, reconcile_after=300, now=None, cfg=None, lab_history_fresh=True):
    comments = adapters.handoff_comments() if comments is None else comments
    reply = adapters.handoff_reply if reply is None else reply
    existing = {c.get("body") for c in comments}
    publisher = (cfg or {}).get("lab_publisher_id")
    existing_by_id = {}
    for c in comments:
        if type(publisher) is not int or publisher <= 0 or type(c.get("author_id")) is not int or c["author_id"] != publisher:
            continue
        found = re.search(r'"message_id":"(LAB[SP]-[0-9A-F]{24})"', c.get("body") or "")
        if found:
            existing_by_id.setdefault(found.group(1), []).append(c.get("body"))
    store = StateStore(state_dir)
    sent = []
    instant = time.time() if now is None else now
    with store.locked() as state:
        issue_kinds = ("issue_product_request", "issue_ack", "issue_status", "issue_lab")
        version = state.get("state_version")
        needs_migration = type(version) is not int or version != 2
        def migration_pending(event):
            if needs_migration and event["kind"] == "issue_product_request":
                if event["status"] not in ("sent", "cancelled"):
                    event["last_error"] = "product request requires state v2 migration"
                return True
            return False
        for key, event in state["outbox"].items():
            if migration_pending(event):
                continue
            if event["kind"] in issue_kinds and event["kind"] != "issue_lab" and event["status"] == "sending":
                if event["body"] in existing:
                    event["status"] = "sent"
                    event.pop("last_error", None)
                    sent.append(key)
                else:
                    continue
        if sent:
            return sent
        lab_blocked = set()      # requests with an earlier lab comment not yet confirmed
        for key, event in sorted(state["outbox"].items()) if any(e["kind"] == "issue_lab" for e in state["outbox"].values()) \
                else state["outbox"].items():
            if migration_pending(event):
                continue
            if event["kind"] == "issue_lab":
                # No lab receipt is valid without a configured publisher. Never infer absence
                # from a cache fetched before our last POST, including after a failed poll.
                if type(publisher) is not int or publisher <= 0:
                    continue
                if event["status"] == "sending" and not lab_history_fresh:
                    verdict = "wait"
                else:
                    verdict = _lab_delivery(event, existing_by_id, instant)
                if verdict == "sent":
                    sent.append(key)
                rid = event.get("lab_request")
                if event["status"] in ("abandoned", "conflict") and rid is not None:
                    lab_blocked.add(rid)       # nothing after a lost comment of the same request...
                if event["status"] in ("sent", "cancelled", "abandoned", "conflict"):
                    continue
                if (rid in lab_blocked and not event.get("after_failure")) or verdict == "wait":   # ...except the failure notice
                    if rid is not None:
                        lab_blocked.add(rid)   # later comments of this request wait; other requests go on
                    continue
            if event["kind"] not in issue_kinds or event["status"] in ("sent", "cancelled"):
                continue
            if event["kind"] != "issue_lab" and event["body"] in existing:
                event["status"] = "sent"
                event.pop("last_error", None)
                sent.append(key)
                continue
            if event["status"] == "sending" and event["kind"] != "issue_lab":
                # Remote result unknown. A later poll checks the exact body; no blind resend.
                continue
            if event["kind"] == "issue_product_request":
                from .coordinator import product_payload
                from .policy import check_scope
                try:
                    task = state["tasks"][event["task_id"]]
                    check_scope(state, task, state["policy"], "product_request")
                    expected = product_payload(task, event["task_id"], cfg or {}, state["policy"])
                    if (expected["message_id"] != key or expected != task["request"]
                            or event["body"] != canonical(expected).decode()):
                        raise Blocked("queued product body mismatch")
                except (KeyError, ValueError, TypeError, OSError):
                    event["last_error"] = "product evidence requires reconciliation"
                    continue
            event["status"] = "sending"
            event["attempts"] += 1
            event["attempted_at"] = instant
            break
        else:
            return sent
        key_to_send = key
        body = event["body"]
    try:
        reply(body)
    except Exception as exc:
        with store.locked() as state:
            item = state["outbox"][key_to_send]
            item["last_error"] = (type(exc).__name__ + ": " + str(exc))[:300]
            item["error_at"] = instant
        return sent
    with store.locked() as state:
        state["outbox"][key_to_send]["status"] = "sent"
        state["outbox"][key_to_send].pop("last_error", None)
    sent.append(key_to_send)
    return sent


def telegram_text(event):
    labels = {"registration": "Регистрация", "started": "Запуск", "development_finished": "Разработка завершена",
              "tests": "Независимые тесты", "technical_review": "Техническая приёмка",
              "product_review": "Продуктовая оценка", "blocked": "Остановка", "progress": "Разработка продолжается",
              "idea_received": "Получена идея", "received": "Получен запрос", "idea_started": "Запуск Claude-автора",
              "idea_finished": "Идея доработана", "idea_technical_review": "Приёмка идеи", "idea_product_review": "Продуктовая оценка идеи",
              "external_result": "Внешний результат", "owner_decision": "Решение владельца",
              "authorized": "Разрешена работа"}
    kind = event["kind"]
    current = event.get("current_stage") or event.get("stage") or "-"
    return ("WF-01 | Hermes\n"
            + "Задача: " + event["task_id"] + "\n"
            + "Run: " + str(event.get("run_id") or "-") + "\n"
            + "SHA: " + str(event.get("sha") or "-")[:16] + "\n"
            + "Событие: " + labels.get(kind, kind) + " (" + str(event.get("detail") or "получено")[:150] + ")\n"
            + "Текущий этап задачи: " + ("черновик, ожидающий разрешения" if current == "blocked" and kind in ("registration", "received", "idea_received") else current))


def lab_telegram_text(event):
    labels = {"queued": "в очереди", "started": "работа началась", "finished": "работа завершена",
              "failed": "ошибка исполнения", "blocked": "задание заблокировано",
              "delivery_failed": "ошибка доставки в GitHub"}
    reasons = {"expired": "истёк допуск", "revoked": "допуск отозван", "replaced": "допуск заменён",
               "limit": "исчерпан лимит обращений", "timeout": "истекло время выполнения"}
    rid, stage = event["request_id"], event["stage"]
    if not re.fullmatch(r"LAB-[A-Z0-9-]{4,34}", rid):
        raise ValueError("invalid lab request ID")
    who = {"claude": "Claude", "codex": "Codex"}[event["executor"]]
    lines = ["WF-01 · SZ-LAB", rid + " · " + who, labels[stage] + " (" + stage + ")"]
    if stage == "finished":
        files = event.get("files")
        if type(files) is int and 0 <= files < 10**6:
            lines.append("Файлов в результате — %d" % files)
        lines.append("Результат ожидает проверки.")
    if stage in ("failed", "blocked", "delivery_failed"):
        lines.append(reasons.get(event.get("cause"), "Подробности в Issue #413."))
    lines.append("https://github.com/example-org/example-repo/issues/413")
    return "\n".join(lines)


def _telegram_queue(state, is_lab):
    return state.get("lab", {}).get("telegram_outbox", {}) if is_lab else state["outbox"]


def send_telegram(text, *, transport=None):
    if transport is None:
        transport = urllib.request.urlopen
    from pathlib import Path
    credentials = os.environ.get("CREDENTIALS_DIRECTORY")
    if credentials:
        token = (Path(credentials) / "telegram-token").read_text().strip()
        chat_id = (Path(credentials) / "telegram-chat").read_text().strip()
    else:
        token = os.environ.get("SZ_TELEGRAM_BOT_TOKEN")
        chat_id = os.environ.get("SZ_TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        raise Blocked("Telegram environment unavailable")
    request = urllib.request.Request("https://api.telegram.org/bot" + token + "/sendMessage",
        data=json.dumps({"chat_id": chat_id, "text": text}).encode(),
        headers={"Content-Type": "application/json"})
    with transport(request, timeout=20) as response:
        result = json.load(response)
    if not result.get("ok"):
        raise Blocked("Telegram rejected notification")


def flush_telegram(state_dir, *, send=None, min_interval=5, now=None):
    if send is None:
        send = send_telegram
    store = StateStore(state_dir)
    instant = time.time() if now is None else now
    with store.locked() as state:
        if instant - state.get("telegram_last_sent", 0) < min_interval:
            return None
        # Keep regular traffic first. The lab queue uses the same policy and rate limit.
        is_lab = False
        for key, event in state["outbox"].items():
            if event["kind"] in ("issue_product_request", "issue_ack", "issue_status", "kanban_status", "issue_lab") or event["status"] != "pending":
                continue
            break
        else:
            is_lab = True
            for key, event in sorted(_telegram_queue(state, True).items()):
                if event["status"] == "pending":
                    break
            else:
                return None
        event["status"] = "sending"
        event["attempts"] += 1
    if not is_lab:
        with store.locked() as state:
            event["current_stage"] = state["tasks"].get(event["task_id"], {}).get("stage", "-")
    try:
        send(lab_telegram_text(event) if is_lab else telegram_text(event))
    except Exception as exc:
        with store.locked() as state:
            item = _telegram_queue(state, is_lab)[key]
            item["last_error"] = type(exc).__name__
            item["error_at"] = instant
            cause = exc.reason if isinstance(exc, urllib.error.URLError) and not isinstance(exc, urllib.error.HTTPError) else exc
            if isinstance(exc, Blocked) or isinstance(cause, (ConnectionRefusedError, socket.gaierror)):
                item["status"] = "pending"
        return None
    with store.locked() as state:
        _telegram_queue(state, is_lab)[key]["status"] = "sent"
        _telegram_queue(state, is_lab)[key].pop("last_error", None)
        state["telegram_last_sent"] = instant
    return key


def flush_kanban(state_dir, *, attach=None, now=None):
    """One status per call. 'sending' means the result of an earlier attempt is unknown. The board stores a
    message ID once, so a repeat after the back-off cannot duplicate it; no owner reconciliation is needed."""
    if attach is None:
        attach = lambda task_id, body: adapters.kanban_attach(task_id, body, state_dir=state_dir)
    instant = time.time() if now is None else now
    store = StateStore(state_dir)
    with store.locked() as state:
        for key, event in state["outbox"].items():
            if (event["kind"] == "kanban_status" and event["status"] in ("pending", "sending")
                    and event.get("retry_at", 0) <= instant):
                event["status"] = "sending"
                event["attempts"] += 1
                break
        else:
            return None
    try:
        attach(event["task_id"], event["body"])
    except Exception as exc:
        with store.locked() as state:
            item = state["outbox"][key]
            item["status"] = "sending"
            item["last_error"] = (type(exc).__name__ + ": " + str(exc))[:300]
            item["error_at"] = instant
            item["retry_at"] = instant + min(3600, 60 * 2 ** min(item["attempts"], 6))
        return None
    with store.locked() as state:
        state["outbox"][key]["status"] = "sent"
        state["outbox"][key].pop("last_error", None)
    return key


def consume_comments(store, comments, *, owner_document=None, lab=None, **adapters_):
    # The transport must supply a complete page sequence with stable numeric IDs.
    ids = [c.get("id") for c in comments]
    if any(type(i) not in (str,int) or not i or (isinstance(i,int) and i <= 0) for i in ids) or len(set(ids)) != len(ids):
        raise Blocked("stable comment ID unavailable")
    if all(isinstance(i,int) for i in ids):
        comments = sorted(comments, key=lambda c:c["id"])
    ids = [c["id"] for c in comments]
    with store.locked() as state:
        cursors = state["cursors"]
        if "issue413" not in cursors:
            epoch = ids[-1] if ids else None
            cursors["issue413"] = {"last_comment_id": epoch, "installed_epoch_comment_id": epoch}
            return
        last = cursors["issue413"]["last_comment_id"]
    if last is not None and last not in ids:
        raise Blocked("incomplete comment history at cursor")
    for comment in comments[ids.index(last) + 1 if last is not None else 0:]:
        poll_issue(store.directory, comments=[comment], **adapters_)
        if isinstance(comment.get("body"), str) and len(comment["body"].encode()) <= 6000:
            import_product_comments(store.directory, comments=[comment])
            try:
                doc = json.loads(comment["body"])
            except ValueError:
                doc = {}
            if owner_document and isinstance(doc, dict) and doc.get("protocol") in ("sz-owner-v1","sz-policy-v1","sz-policy-revoke-v1","sz-approval-v1",
                                                                                   "sz-lab-admission-v1","sz-lab-revoke-v1"):
                owner_document(doc)
            if lab and isinstance(doc, dict) and doc.get("protocol") == "sz-lab-v1":
                lab(doc, comment)      # the comment carries the sender (author_id) from the GitHub API
        with store.locked() as state:
            state["cursors"]["issue413"]["last_comment_id"] = comment["id"]

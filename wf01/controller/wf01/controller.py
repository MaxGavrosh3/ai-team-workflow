"""One controller owns scheduling, durable state and delivery. Units own processes."""
import fcntl
import json
import logging
import os
import sys
import time
import traceback
import uuid
from contextlib import contextmanager
from pathlib import Path
from . import adapters, bridge, broker, coordinator, core, labx, metadata, policy, publish, responses, supervisor, taskprofile
from .config import installed, artifact_sha, regular_stream, trusted_file, verify_manifest
from .worker import run_paths, stop_matches

logger = logging.getLogger(__name__)

CGROUP_ROOT = Path("/sys/fs/cgroup")
STOP_CONFIRM_SECONDS = 30
ERRORS = (OSError, ValueError, TypeError, KeyError, UnicodeError)


@contextmanager
def singleton(store):
    with (store.directory / ".controller.lock").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def systemctl(action, unit):
    args = ["systemctl", action, unit]
    if action not in ("show", "start"):
        raise core.Blocked("unsupported manager operation")
    if action == "show":
        args += ["--all", "--property=Id,LoadState,ActiveState,InvocationID,MainPID,ControlGroup"]
    elif unit.startswith(("sz-wf01-mirror@", "sz-wf01-publish@")):
        args.insert(2, "--no-block")  # a slice build may take longer than the manager call may wait
    result = adapters.command(args, cwd="/", timeout=15)
    if result.returncode:
        raise core.Blocked("systemctl " + action + " failed")
    if action == "show":
        return dict(line.split("=", 1) for line in result.stdout.splitlines())


def require_empty_group(marker, info):
    if "populated" in info and info["populated"] is not False:
        raise core.Blocked("worker control group populated or occupancy unknown")
    group = info["ControlGroup"]
    bound = marker.get("control_group")
    if group == "":
        group = bound
    if not group or bound and group != bound:
        raise core.Blocked("worker control group unknown or replaced")
    path = Path(group)
    if not path.is_absolute() or ".." in path.parts or path.name != marker["unit"]:
        raise core.Blocked("invalid manager control group")
    directory = CGROUP_ROOT / group.lstrip("/")
    try:
        rows = (directory / "cgroup.events").read_text().splitlines()
    except FileNotFoundError:
        # ENOENT on the events file alone does not establish group removal.
        (CGROUP_ROOT / "cgroup.controllers").stat()
        try:
            directory.lstat()
        except FileNotFoundError:
            return
        raise core.Blocked("control group occupancy unavailable")
    if [row.split() for row in rows if row.split()[:1] == ["populated"]] != [["populated", "0"]]:
        raise core.Blocked("worker control group populated or occupancy unknown")


class Controller:
    def __init__(self, cfg, *, unit=systemctl, clock=time.time, observer=supervisor.observe,
                 test_broker=None, comments=None, delivery=None):
        self.cfg, self.unit, self.clock, self.observe = cfg, unit, clock, observer
        self.store = core.StateStore(cfg["state"])
        self.broker = test_broker or (lambda req: broker.run_tests_via_broker(cfg, req))
        self.comments = comments or adapters.handoff_comments
        self.delivery = delivery or (bridge.flush_issue, bridge.flush_kanban, bridge.flush_telegram)
        self.recovering = set()
        self.last_comments = []
        self.next_poll = 0
        self.digests = supervisor.StreamDigests()

    def startup(self):
        core.migrate_state(self.store)
        with self.store.locked() as state:
            self.recovering = {k for k, v in state["runs"].items() if v["status"] in ("launching","running")}
            if state["active"] and state["active"][1] not in state["runs"]:
                raise core.Blocked("legacy active run requires reconciliation")

    def signed(self, doc):
        if doc.get("protocol") in ("sz-lab-admission-v1", "sz-lab-revoke-v1"):
            if self.cfg.get("lab_exchange"):
                with self.store.locked() as state:
                    labx.owner_document(state, doc, self.cfg)
            return
        if doc.get("protocol") == "sz-approval-v1":
            from .gate import approval_record
            with self.store.locked() as state:
                task = state["tasks"][doc["task_id"]]
                if doc["action"] == "start":
                    sha, scope = task["registration_sha"], task["registration"]["owner_scope_receipt"]
                else:
                    sha, scope = task["versions"][-1]["spec_sha256"], "example:" + task["work_key"]
                if doc["nonce"] in state["receipts"]:
                    raise core.Blocked("approval replay")
                record = approval_record(doc, public_key=trusted_file(self.cfg["owner_pub"]), state_dir=self.store.directory,
                                         task_id=doc["task_id"], action=doc["action"], code_sha256=sha, scope=scope)
                state["receipts"][doc["nonce"]] = record
                core.apply_task_approval(state, doc, record["receipt"], self.cfg)
            return
        with self.store.locked() as state:
            if doc.get("protocol") == "sz-owner-v1":
                policy.verify_owner_command(doc, trusted_file(self.cfg["owner_pub"]))
                core.record_owner_command(state, doc)
            else:
                trusted_file(self.cfg["owner_pub"])
                policy.install_policy(state, doc, self.cfg)

    def inputs(self):
        inbox = self.store.directory / "inbox"
        for path in sorted(inbox.glob("*.json")):
            try:
                with regular_stream(path) as stream:
                    raw = stream.read(16385)
                if len(raw) > 16384:
                    raise core.Blocked("invalid inbox file")
                doc = json.loads(raw)
                if not isinstance(doc, dict):
                    raise core.Blocked("invalid inbox document")
                self.signed(doc)
                status = ".processed"
            except ERRORS as exc:
                status = ".rejected"
                with self.store.locked() as state:
                    state.setdefault("inbox_rejections", {})[core.digest(path.name)] = (
                        str(exc) if isinstance(exc, core.Blocked) else type(exc).__name__)
            path.rename(path.with_suffix(status))
        if self.cfg.get("issue_transport_verified"):
            with self.store.locked() as state:
                pending = list(state.get("pending_create", {}).values())
                pol = state.get("policy")
                can_create = bool(pol and not state.get("policy_revoked") and "kanban_write" in pol["actions"]
                                  and policy.instant(pol["expires_at"]).timestamp() > self.clock())
            kw = dict(create=adapters.kanban_create if can_create else None, search=adapters.kanban_search)
            for item in pending:
                if item.get("body"):
                    bridge.poll_issue(self.store.directory, comments=[item], **kw)
            def import_signed(doc):
                try:
                    self.signed(doc)
                except ERRORS:
                    with self.store.locked() as state:
                        state.setdefault("rejected_documents", {})[core.digest(doc)] = "rejected"
            comments = self.comments()
            lab = None
            if self.cfg.get("lab_exchange"):
                def lab(doc, comment):
                    with self.store.locked() as state:
                        labx.ingest(state, doc, author=comment.get("author_id"))
            bridge.consume_comments(self.store, comments, owner_document=import_signed, lab=lab, **kw)
            self.last_comments = comments
            self.lab_history_fresh = True

    def evidence(self, marker, directory):
        summary = {}
        for name in ("stdout","stderr"):
            p = directory / name
            try:
                if p.exists() and not p.is_symlink() and p.is_file():
                    summary[name] = dict(bytes=p.stat().st_size, sha256=artifact_sha(p))
            except (OSError, core.Blocked):
                continue
        result = {"streams": summary}
        with self.store.locked() as state:
            task = state["tasks"][marker["task_id"]]
            reg = task.get("registration")
            try:
                cfg = taskprofile.for_task(self.cfg, marker["task_id"], task)
            except core.Blocked as exc:
                cfg, result["scope_reason"] = self.cfg, str(exc)
        if reg and marker.get("start_files"):
            try:
                result["preserved_changes"] = coordinator.preserve_changes(self.store, marker, reg["dev_root"])
            except (OSError, core.Blocked) as exc:
                logger.warning("preserving partial changes of %s: %s", marker["run_id"], exc, exc_info=True)
                result["preserve_error"] = type(exc).__name__
        if reg:
            try:
                sha, files = adapters.installed_scope(reg, cfg["mirror"])
                result.update(snapshot_sha256=sha, changed_files_count=len(files))
            except ERRORS as exc:
                result["scope_reason"] = str(exc) if isinstance(exc,core.Blocked) else type(exc).__name__
        return result

    def reject(self, marker, directory, exc):
        """Refuse one model answer: keep the original privately, record why, call no model again."""
        raw = exc.answer.encode("utf-8", "backslashreplace")
        folder = self.store.directory / "rejected-responses"
        folder.mkdir(mode=0o700, exist_ok=True)
        core.atomic_file(folder / (marker["run_id"] + ".txt"), raw, 0o600)
        self.uncertain(marker, directory, "model response rejected: " + str(exc), response=dict(
            file="rejected-responses/" + marker["run_id"] + ".txt", bytes=len(raw), sha256=core.digest(raw)))

    def uncertain(self, marker, directory, reason, response=None, developer=None):
        # An accepted stop must reach a durable decision even if evidence I/O
        # or the manager is unavailable. Use the last persisted observation.
        ev = ({"streams": marker.get("stream_summary", {})} if marker.get("stop_accepted")
              else self.evidence(marker, directory))
        if response:
            ev = dict(ev, response=response)
        if developer:
            ev = dict(ev, developer=developer)
        with self.store.locked() as state:
            m = state["runs"][marker["run_id"]]
            if m["status"] == "uncertain":
                return
            m["stream_summary"] = ev["streams"]
            core.mark_run_uncertain(state, m, reason, ev)
            state["active"] = [m["task_id"], m["run_id"]]
            if m.get("stop_accepted"):
                m["awaiting_stop_confirmation"] = True

    def finish_exit(self, marker, directory, record, summary):
        try:
            supervisor.verify_exit(marker, directory, record)
            self.require_terminated(marker, directory, self.unit("show", marker["unit"]), verified_exit=True)
            coordinator.complete(self.store, marker["run_id"], directory, self.cfg, summary=summary)
        except metadata.Pending as exc:
            # A bounded delivery grace starts only after verified exit. No model relaunch.
            now = self.clock()
            with self.store.locked() as state:
                first = state["runs"][marker["run_id"]].setdefault("waiting_for_projection_at", now)
            if 0 <= now - first < 120:
                return
            self.uncertain(marker, directory, str(exc))
        except responses.ResponseRejected as exc:
            self.reject(marker, directory, exc)
        except coordinator.DeveloperNotAccepted as exc:
            self.uncertain(marker, directory, str(exc), developer=exc.developer)
        except ERRORS as exc:
            self.uncertain(marker, directory, str(exc) if isinstance(exc, core.Blocked) else type(exc).__name__)
        except Exception as exc:
            # A defect in handling one run's result must not stop every other task.
            traceback.print_exc()
            self.uncertain(marker, directory, "internal error while completing the run: " + type(exc).__name__)
        self.recovering.discard(marker["run_id"])
        for name in ("stdout", "stderr"):
            self.digests.cache.pop(directory / name, None)

    def different_invocation(self, marker, info):
        iid = marker.get("systemd_invocation_id", "")
        if not isinstance(info, dict):
            return True
        current = info.get("InvocationID")
        return (not core.valid_invocation(iid)
                or info.get("Id") != marker["unit"]
                or (current != iid and (current not in ("", "0" * 32)
                                        or info.get("ActiveState") not in ("failed", "inactive"))))

    def require_terminated(self, marker, directory, info, *, verified_exit=False):
        if (self.different_invocation(marker, info) or info.get("LoadState") != "loaded"
                or info.get("ActiveState") not in ("inactive", "failed")):
            raise core.Blocked("worker termination unconfirmed by manager")
        require_empty_group(marker, info)
        if not verified_exit:
            record = supervisor.read_record(directory, "exit.json")
            if record is not None:
                supervisor.verify_exit(marker, directory, record, stopped=True)
            elif info["InvocationID"] != marker["systemd_invocation_id"]:
                raise core.Blocked("cleared invocation lacks bound exit record")
            return record

    def confirm_stop(self, marker, directory):
        # A manager timeout, a still-populated cgroup or a bad exit record
        # cannot establish termination. Never submit the stop a second time.
        try:
            info = self.unit("show", marker["unit"])
            if self.different_invocation(marker, info):
                self.uncertain(marker, directory, "stop target replaced")
                return
            if info["ActiveState"] in ("failed", "inactive"):
                record = self.require_terminated(marker, directory, info)
                ev = None if marker.get("awaiting_stop_confirmation") else self.evidence(marker, directory)
                with self.store.locked() as state:
                    m = state["runs"][marker["run_id"]]
                    if state["active"] != [m["task_id"], m["run_id"]]:
                        raise core.Blocked("stop confirmation run mismatch")
                    m["stop_confirmed_at"] = self.clock()
                    if record is not None:
                        m["stop_exit_returncode"] = record["returncode"]
                    if m.pop("awaiting_stop_confirmation", False):
                        m.update(status="stopped_by_owner" if m["stop_reason"] == "owner" else "stopped_critical",
                                 liveness="exited")
                        task = state["tasks"][m["task_id"]]
                        task["reason"] = "stop confirmed after uncertainty"
                        task["history"].append(dict(stage=task["stage"], run_id=m["run_id"], reason=task["reason"]))
                        state["active"] = None
                    else:
                        end = core.stop_by_owner if m["stop_reason"] == "owner" else core.stop_critical
                        m["stream_summary"] = ev["streams"]
                        end(state, m, m["stop_reason"], ev)
                return
        except ERRORS:
            pass
        elapsed = self.clock() - marker.get("stop_accepted_at", 0)
        if not marker.get("awaiting_stop_confirmation") and not 0 <= elapsed < STOP_CONFIRM_SECONDS:
            self.uncertain(marker, directory, "accepted stop unconfirmed")

    def stop(self, marker, directory, info):
        if self.different_invocation(marker, info):
            self.uncertain(marker, directory, "stop target systemd invocation uncertain")
            return
        record = supervisor.read_record(directory, "exit.json")
        if (record is not None and marker.get("completion_race") and not marker.get("stop_requested")):
            streams = self.evidence(marker, directory)["streams"]
            if all(item["bytes"] <= self.cfg["output_cap_bytes"] for item in streams.values()):
                self.finish_exit(marker, directory, record, streams)
                return
        started = supervisor.read_record(directory, "started")
        if info.get("populated"):
            self.uncertain(marker, directory, "worker control group still populated")
            return
        if info["ActiveState"] == "deactivating":
            return
        if marker.get("stop_requested") and info["ActiveState"] not in ("failed", "inactive"):
            if not marker.get("stop_accepted"):
                self.uncertain(marker, directory, "invocation stop acknowledgement missing")
            return
        if info["ActiveState"] not in ("failed", "inactive"):
            if (not started or started.get("invocation_id") != info["InvocationID"]
                    or started.get("unit") != marker["unit"] or started.get("job_sha256") != marker["job_sha256"]
                    or marker.get("fingerprint") and marker["fingerprint"] != started):
                self.uncertain(marker, directory, "stop target identity uncertain")
                return
            with self.store.locked() as state:
                state["runs"][marker["run_id"]].update(stop_requested=True, stop_requested_at=self.clock(),
                                                      fingerprint=started)
            try:
                spool, _ = run_paths(self.cfg, marker["role"], marker["run_id"])
                core.atomic_file(spool / "stop.json", core.canonical({
                    "invocation_id": marker["systemd_invocation_id"], "job_sha256": marker["job_sha256"]}))
            except ERRORS:
                self.uncertain(marker, directory, "invocation stop outcome uncertain")
                return
            with self.store.locked() as state:
                m = state["runs"][marker["run_id"]]
                m.update(stop_accepted=True, stop_accepted_at=self.clock())
            self.confirm_stop(m, directory)
            return
        try:
            self.require_terminated(marker, directory, info)
        except ERRORS:
            self.uncertain(marker, directory, "worker termination unconfirmed")
            return
        ev = self.evidence(marker, directory)
        with self.store.locked() as state:
            m = state["runs"][marker["run_id"]]
            m["stream_summary"] = ev["streams"]
            end = core.stop_by_owner if m["stop_reason"] == "owner" else core.stop_critical
            end(state, m, m["stop_reason"], ev)

    def monitor(self, marker):
        rid = marker["run_id"]
        spool, directory = run_paths(self.cfg, marker["role"], rid)
        if (marker.get("stop_requested") and not marker.get("stop_accepted")
                and stop_matches(spool / "stop.json", marker.get("systemd_invocation_id"), marker["job_sha256"])):
            # Recover a crash between publishing the request and saving acceptance.
            with self.store.locked() as state:
                marker = state["runs"][rid]
                marker.update(stop_accepted=True, stop_accepted_at=marker.get("stop_requested_at", 0))
        if marker.get("stop_accepted"):
            self.confirm_stop(marker, directory)
            return
        try:
            info = self.unit("show", marker["unit"])
            if not isinstance(info, dict) or not info.get("ActiveState"):
                raise core.Blocked("manager state unavailable")
        except ERRORS:
            if marker["status"] == "stopping" or (directory / "exit.json").is_file():
                self.uncertain(marker, directory, "worker termination unconfirmed by manager")
                return
            raise
        if self.different_invocation(marker, info):
            self.uncertain(marker, directory, "active systemd invocation uncertain")
            return
        if (not marker.get("control_group") and info.get("ControlGroup")
                and info["InvocationID"] == marker["systemd_invocation_id"]):
            with self.store.locked() as state:
                marker["control_group"] = state["runs"][rid]["control_group"] = info["ControlGroup"]
        if marker["status"] == "stopping":
            if marker["stop_reason"] != "owner" and "completion_race" not in marker:
                # Earlier markers do not say whether stop was already submitted or
                # distinguish mutable attributes from a kernel identity mismatch.
                self.uncertain(marker, directory, "legacy stop outcome uncertain")
                return
            self.stop(marker, directory, info)
            return
        now = self.clock()
        obs = self.observe(marker, directory, info, now=now)
        summary = marker.get("stream_summary", {})
        if max(obs.get("stdout_bytes",0),obs.get("stderr_bytes",0)) <= self.cfg["output_cap_bytes"] and not obs.get("disk_full"):
            try:
                summary = self.digests.summary(directory, obs, summary)
            except (OSError, core.Blocked):
                if obs.get("exit") is None:
                    raise
                self.uncertain(marker, directory, "completed worker stream changed or unavailable")
                return
        recovering = rid in self.recovering
        action = supervisor.recover(marker, obs) if recovering else None
        if action == "uncertain":
            self.uncertain(marker, directory, "worker identity uncertain after restart")
            self.recovering.discard(rid)
            return
        prev = marker["observed"]
        if marker["role"] == "codex_dev" and now >= prev.get("scope_at", 0) + self.cfg["scope_check_seconds"]:
            with self.store.locked() as state:
                task = state["tasks"][marker["task_id"]]
                reg = task["registration"]
                try:
                    scope_cfg = taskprofile.for_task(self.cfg, marker["task_id"], task)
                except core.Blocked:
                    scope_cfg = None
            try:
                if scope_cfg is None:
                    raise core.Blocked("task profile unavailable")
                adapters.installed_scope(reg, scope_cfg["mirror"])
            except adapters.OutsideScope:
                obs["scope_violation"] = True
            except (OSError, core.Blocked) as exc:
                if str(exc) != "no changed files":
                    obs["scope_unavailable"] = True
            obs["scope_at"] = now
        else:
            obs["scope_at"] = prev.get("scope_at", 0)
            if prev.get("scope_unavailable"):
                obs["scope_unavailable"] = True
        live = supervisor.classify(prev, obs, cap=self.cfg["output_cap_bytes"], heartbeat_interval=self.cfg["heartbeat_interval"])
        if live == "exited":
            self.finish_exit(marker, directory, obs["exit"], summary)
            return
        if live == "uncertain":
            self.uncertain(marker, directory, "worker missing without exit record")
            return
        with self.store.locked() as state:
            m = state["runs"][rid]
            if m["status"] not in ("running","launching"):
                return
            if obs.get("started") and obs["identity"]:
                m.update(status="running", fingerprint=obs["started"])
                if obs.get("child_fingerprint"):
                    m["child_fingerprint"] = obs["child_fingerprint"]
            m["liveness"] = live
            m["stream_summary"] = summary
            obs["beat_changed_at"] = now if obs.get("seq") != prev.get("seq") else prev.get("beat_changed_at", now)
            m["observed"] = {k:v for k,v in obs.items() if k not in ("started","exit")}
            if recovering:
                core.enqueue(state, "resume:" + rid + ":" + str(now), "observation_resumed", m["task_id"], rid)
            self.recovering.discard(rid)
            if live in ("blocked_confirmed","critical"):
                m.update(status="stopping", stop_reason=live,
                         completion_race=not (obs.get("disk_full") or obs.get("scope_violation")
                                              or max(obs.get("stdout_bytes", 0), obs.get("stderr_bytes", 0)) > self.cfg["output_cap_bytes"]))
            threshold = self.cfg["limits"]["developer_seconds" if m["role"] == "codex_dev" else "review_seconds"]
            if live in ("idle_silent", "supervision_lost"):
                since = prev.get("silent_since", now)
                m["observed"]["silent_since"] = since
                notified = m["notified"].get(live)
                if ((live == "supervision_lost" or now - since >= threshold)
                        and (notified is None or now - notified >= (state.get("policy") or {}).get("notify", {}).get("silence_digest_seconds", self.cfg["silence_digest_seconds"]))):
                    core.enqueue(state, f"{live}:{rid}:{now}", live, m["task_id"], rid)
                    m["notified"][live] = now
            else:
                m["notified"].pop("idle_silent", None)
        if live in ("blocked_confirmed","critical"):
            self.stop(m, directory, self.unit("show", m["unit"]))

    def dispatch(self):
        with self.store.locked() as state:
            active = state["active"]
            if active:
                held = state["runs"][active[1]]
                if held["status"] != "uncertain" or held.get("awaiting_stop_confirmation"):
                    return
            pol = state.get("policy")
            policy_mismatch = pol and (pol["profiles_sha256"] != self.cfg["profiles_sha256"]
                                       or pol["dev_mirror"] != self.cfg["mirror"])
            # An ambiguous live unit keeps the physical executor occupied.
            uncertain = [m for m in state["runs"].values() if m["status"] == "uncertain" and not m.get("slot_released")]
            tasks = sorted(state["tasks"].items(), key=lambda item: (item[1].get("history") or [{}])[0].get("at",""))
        for marker in uncertain:
            _, directory = run_paths(self.cfg, marker["role"], marker["run_id"])
            try:
                self.require_terminated(marker, directory, self.unit("show", marker["unit"]))
            except ERRORS:
                return
            with self.store.locked() as state:
                current = state["runs"][marker["run_id"]]
                if current["status"] != "uncertain" or current.get("awaiting_stop_confirmation"):
                    return
                current["slot_released"] = True
                if state["active"] == [marker["task_id"], marker["run_id"]]:
                    state["active"] = None
        for tid, task in tasks:
            stage = task["stage"]
            role = {"received":"claude_review" if task.get("work_kind") == "review" else "claude_spec",
                    "spec_frozen":"workspace_prepare", "draft":"codex_dev", "rework":"codex_dev",
                    "technical_review":"claude_review", "tests_blocked":"claude_review", "idea_draft":"claude_idea",
                    "idea_ready":"claude_review"}.get(stage)
            grant = task.get("task_approval", {})
            product_pending = (stage == "product_review" and not task.get("request")
                               and (task.get("frozen_path") or task.get("idea_report")))
            if not (role or stage == "development_finished" or product_pending):
                continue
            consumed = grant.get("consumed", False)
            if task.get("stale_version") or not task.get("versions"):
                if consumed:
                    self.remember(tid, core.Blocked("approved task version unavailable"), permanent=True)
                continue
            if policy_mismatch:
                if consumed:
                    self.remember(tid, core.Blocked("installed policy scope mismatch"), permanent=True)
                continue
            standalone = role in ("codex_dev","claude_idea") and grant and not grant.get("consumed")
            if not pol and not standalone:
                if consumed:
                    self.remember(tid, core.Blocked("task approval consumed; no active policy for " + stage), permanent=True)
                elif stage == "tests_blocked":
                    self.remember(tid, core.Blocked("test review lacks admission"), permanent=True)
                continue
            if role:
                rid = "R-" + uuid.uuid4().hex
                try:
                    m = coordinator.prepare_run(self.store, tid, rid, None if standalone else pol, self.cfg, role,
                                            *((self.unit,) if self.cfg.get("task_profiles") else ()))
                except ERRORS as exc:
                    if not consumed and stage != "tests_blocked" and not isinstance(exc, core.Blocked):
                        raise
                    self.remember(tid, exc, permanent=consumed or stage == "tests_blocked")
                    continue
                try:
                    self.unit("start", m["unit"])
                    # Only bind the manager's reply immediately after our successful start.
                    # After a crash or ambiguous start the original invocation is unknowable.
                    info = self.unit("show", m["unit"])
                    iid = info.get("InvocationID", "")
                    if info.get("Id") == m["unit"] and core.valid_invocation(iid):
                        with self.store.locked() as state:
                            state["runs"][rid]["systemd_invocation_id"] = iid
                            if info.get("ControlGroup"):
                                state["runs"][rid]["control_group"] = info["ControlGroup"]
                except ERRORS:
                    # An I/O error cannot establish whether systemd received the start.
                    self.recovering.add(rid)
                return
            if stage == "development_finished" or product_pending:
                try:
                    if stage == "development_finished":
                        coordinator.run_test_stage(self.store, tid, self.broker, self.cfg)
                    else:
                        coordinator.build_product_request(self.store, tid, self.cfg)
                except ERRORS as exc:
                    self.remember(tid, exc, permanent=consumed or not isinstance(exc,core.Blocked) or str(exc) not in ("invalid validity interval","no active policy","stage outside policy"))
                return

    def pending_digests(self):
        now = self.clock()
        with self.store.locked() as state:
            for tid, task in state["tasks"].items():
                if task["stage"] != "product_review" or not task.get("request"):
                    continue
                last = task.setdefault("product_digest_at", now)
                if now - last >= 86400:
                    task["product_digest_at"] = now
                    core.enqueue(state, "pending:" + tid + ":" + str(now), "PRODUCT_PENDING", tid, task["run_id"])

    def remember(self, tid, exc, permanent=False):
        reason = str(exc) if isinstance(exc, core.Blocked) else type(exc).__name__
        with self.store.locked() as state:
            task = state["tasks"][tid]
            if permanent:
                core.block_stage(state,tid,reason)
                return
            if task.get("reason") != reason:
                task["reason"] = reason
                core.transition(state, tid, "blocked", core.digest(reason))

    def publications(self):
        with self.store.locked() as state:
            todo = [tid for tid, t in state["tasks"].items() if t.get("publish_requested") and not t.get("publication")]
        for tid in todo:
            publish.controller_step(self.store, self.cfg, tid, self.unit, clock=self.clock)

    def tick(self):
        # Only a successfully consumed poll on this tick can justify a retry after an uncertain POST.
        self.lab_history_fresh = False
        if self.clock() >= self.next_poll:
            self.next_poll = self.clock() + self.cfg["poll_seconds"]
            self.attempt(self.inputs)
        with self.store.locked() as state:
            markers = [m for m in state["runs"].values() if m["status"] in ("launching","running","stopping")
                       or m.get("awaiting_stop_confirmation")]
        for m in markers:
            try:
                self.monitor(m)
            except ERRORS:
                with self.store.locked() as state:
                    current = state["runs"][m["run_id"]]
                    if current["status"] in ("launching","running","stopping"):
                        current["liveness"] = "supervision_lost"
                        if "supervision_lost" not in current["notified"]:
                            current["notified"]["supervision_lost"] = self.clock()
                            core.enqueue(state,"observer:"+m["run_id"],"supervision_lost",m["task_id"],m["run_id"])
        self.attempt(self.dispatch)
        if self.cfg.get("lab_exchange"):
            self.attempt(self.lab_step)
        self.attempt(self.pending_digests)
        self.attempt(self.publications)
        if self.cfg.get("transport_verified"):
            with self.store.locked() as state:
                pol = state.get("policy")
                actions = set(pol["actions"]) if pol and not state.get("policy_revoked") and policy.instant(pol["expires_at"]).timestamp() > self.clock() else set()
            for fn in self.delivery:
                if fn is bridge.flush_issue:
                    if self.cfg.get("issue_transport_verified"):
                        self.attempt(lambda: fn(self.store.directory, comments=self.last_comments, cfg=self.cfg,
                                                lab_history_fresh=self.lab_history_fresh))
                elif fn is bridge.flush_kanban and "kanban_write" not in actions:
                    continue
                elif fn is bridge.flush_telegram and "notify" not in actions:
                    continue
                else:
                    self.attempt(lambda: fn(self.store.directory))

    def lab_step(self):
        with self.store.locked() as state:
            labx.step(state, self.cfg)

    @staticmethod
    def attempt(fn):
        try:
            fn()
        except ERRORS as exc:
            print("WF01 observation or I/O unavailable", type(exc).__name__, file=sys.stderr, flush=True)


def main():
    release = verify_manifest()
    cfg = installed()
    if release["profiles_sha256"] != cfg["profiles_sha256"] or cfg["cli_pins"] != release["cli_pins"]:
        raise core.Blocked("installed pins differ from release")
    from .baseline import verify_mirror
    verify_mirror(cfg["slice"], cfg["mirror"])
    control = Controller(cfg)
    with singleton(control.store):
        control.startup()
        while True:
            control.tick()
            time.sleep(cfg["tick_seconds"])


if __name__ == "__main__":
    main()

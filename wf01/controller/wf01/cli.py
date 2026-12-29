"""Read state and submit signed documents to the installed controller."""
import argparse
import json
import os
import pwd
import sys
from pathlib import Path
from . import core, bridge
from .config import RELEASE, file_sha, installed, verify_manifest


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in ("manifest-verify","status","migrate","submit","--help","-h"):
        raise core.Blocked("controller-owned")
    p = argparse.ArgumentParser(prog="sz-wf01")
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("manifest-verify").add_argument("--dev-checkout", action="store_true")
    sub.add_parser("status").add_argument("task_id")
    sub.add_parser("migrate").add_argument("--dry-run", action="store_true", required=True)
    sub.add_parser("submit").add_argument("document")
    args = p.parse_args(argv)
    if args.action == "manifest-verify":
        verify_manifest(dev_checkout=args.dev_checkout)
        print(file_sha(RELEASE / "MANIFEST.json"))
        return
    if args.action == "submit" and pwd.getpwuid(os.geteuid()).pw_name != "sz-wf01-ctl":
        raise core.Blocked("submit requires sz-wf01-ctl")
    cfg = installed()
    store = core.StateStore(cfg["state"])
    if args.action == "migrate":
        result = core.migrate_state(store, dry_run=True)
    elif args.action == "status":
        state = json.loads((store.directory / "state.json").read_bytes())
        result = bridge.status_body(state, args.task_id, "LOCAL-STATUS")
    else:
        path = Path(args.document)
        if path.stat().st_size > 16384:
            raise core.Blocked("document size")
        data = path.read_bytes()
        doc = json.loads(data)
        if doc.get("protocol") not in ("sz-policy-v1","sz-policy-revoke-v1","sz-owner-v1","sz-approval-v1") or not doc.get("signature"):
            raise core.Blocked("signed document required")
        core.atomic_file(store.directory / "inbox" / (core.digest(data) + ".json"), data, 0o600)
        result = {"submitted_sha256": core.digest(data)}
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError) as exc:
        sys.exit("BLOCKED " + str(exc))

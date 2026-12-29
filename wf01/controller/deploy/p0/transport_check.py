"""One read-only namespace check. Only print finite labels, totals and checked cursors."""
import json
import os
import pwd
import re
import subprocess
import sys
from pathlib import Path

RELEASE = Path("/opt/sz-wf01/current")
BOARD = Path("/run/sz-wf01-board-view/kanban/boards/example")
ISSUE = "https://github.com/example-org/example-repo/issues/413"
QUERY = """query($endCursor:String) {
  repository(owner:"example-org",name:"example-repo"){issue(number:413){url
    comments(first:100,after:$endCursor){totalCount pageInfo{hasNextPage endCursor}
      nodes{id url body}}}}}"""


def require(ok):
    if not ok:
        raise ValueError("gate")


def compare(comments, pages):
    rows = []
    ends = set()
    for i, page in enumerate(pages):
        require("errors" not in page)
        issue = page["data"]["repository"]["issue"]
        connection = issue["comments"]
        info = connection["pageInfo"]
        require(issue["url"] == ISSUE and connection["totalCount"] == len(comments))
        require(info["hasNextPage"] is (i < len(pages) - 1))
        nodes = connection["nodes"]
        require(0 < len(nodes) <= 100 and (not info["hasNextPage"] or len(nodes) == 100))
        require(isinstance(info["endCursor"], str) and info["endCursor"] and info["endCursor"] not in ends)
        ends.add(info["endCursor"])
        rows.extend(nodes)

    require(len(pages) >= 2 and len(rows) == len(comments) > 100)
    ids = []
    rest = set()
    for row, comment in zip(rows, comments):
        node = comment["id"]
        number = comment["rest_id"]
        require(isinstance(node, str) and re.fullmatch(r"[a-zA-Z0-9_+=/-]{1,256}", node))
        require(type(number) is int and number > 0 and number not in rest)
        require(comment["url"] == ISSUE + "#issuecomment-" + str(number))
        require(row == {k: comment[k] for k in ("id", "url", "body")})
        ids.append(node)
        rest.add(number)
    require(len(set(ids)) == len(ids))
    return {"comments": len(ids), "pages": len(pages), "last_comment_id": ids[-1],
            "last_rest_id": comments[-1]["rest_id"]}


def match_cursor(comments, history, epoch, last):
    require(any(c["id"] == epoch for c in comments) and last == history["last_comment_id"])
    return dict(history, installed_epoch_comment_id=epoch)


def signed_boundary():
    from datetime import datetime, timezone
    from wf01 import config, gate, policy

    cfg = config.installed()
    base = Path("/etc/sz-wf01/handoff")
    polfile = config.trusted_file(base / "policy.signed.json")
    pub = config.trusted_file(cfg["owner_pub"])
    pol = policy.verify_policy(json.loads(polfile.read_bytes()), pub)
    cp = json.loads(config.trusted_file(base / "cursor.signed.json").read_bytes())
    gate.verify_signature(cp, pub)
    require(set(cp) == set("project board issue installed_epoch_comment_id last_comment_id manifest_sha256 "
                           "profiles_sha256 policy_sha256 expires_at signature".split()))
    require(all(cp[k] == pol[k] for k in ("board", "issue", "project", "profiles_sha256")))
    require(cp["manifest_sha256"] == config.file_sha(config.RELEASE / "MANIFEST.json")
            and cp["policy_sha256"] == config.file_sha(polfile) and cp["profiles_sha256"] == cfg["profiles_sha256"]
            and pol["dev_mirror"] == cfg["mirror"] and pol["base_commit"] == cfg["slice"]["baseline"]
            and pol["allowed_path_prefixes"] == cfg["slice"]["writable"]
            and policy.instant(cp["expires_at"]) > datetime.now(timezone.utc))
    boundary = {k: cp[k] for k in ("installed_epoch_comment_id", "last_comment_id")}
    statefile = Path(cfg["state"]) / "state.json"
    if statefile.exists():
        state = json.loads(statefile.read_bytes())
        require(not state.get("active") and not any(r["status"] in ("uncertain", "launching", "running", "stopping")
                                                    for r in state.get("runs", {}).values()))
        old = state.get("cursors", {}).get("issue413")
    else:
        old = None
    require(old == boundary if old is not None else boundary["installed_epoch_comment_id"] == boundary["last_comment_id"])
    return boundary


def main():
    stage = "namespace"
    try:
        sys.path.insert(0, str(RELEASE))
        from wf01 import adapters

        unit, board_identity = sys.argv[1:]
        require(re.fullmatch(r"sz-wf01-transport-check-[a-f0-9-]{36}\.service", unit))
        require(os.getuid() == pwd.getpwnam("sz-wf01-ctl").pw_uid)
        attrs = BOARD.stat()
        require(f"{attrs.st_dev}:{attrs.st_ino}" == board_identity and os.statvfs(BOARD).f_flag & os.ST_RDONLY)
        mounted = Path("/run/credentials") / unit
        require(Path(os.environ["CREDENTIALS_DIRECTORY"]) == mounted)
        require((Path(os.environ["HOME"]) / ".config/sz-handoff/token").samefile(mounted / "github-token"))

        stage = "stock-hermes-show"
        require(adapters.kanban_task("t_b9bf3cbb")["id"] == "t_b9bf3cbb")
        print("board=example card=t_b9bf3cbb access=read-only", flush=True)
        stage = "rest-all-pages"
        comments = adapters.handoff_comments()
        stage = "graphql-all-pages"
        env = adapters.minimal_env()
        gh = Path(os.environ["PATH"].split(":")[0]) / "gh"
        env.update(GH_TOKEN=(mounted / "github-token").read_text().strip(), GH_CONFIG_DIR=str(gh.parent),
                   GH_PROMPT_DISABLED="1", GH_NO_UPDATE_NOTIFIER="1")
        result = subprocess.run([gh, "api", "--hostname", "github.com", "--paginate", "graphql",
                                 "-f", "query=" + QUERY], env=env, capture_output=True, check=True)
        pages = json.loads(subprocess.run(["/usr/bin/jq", "-es", "."], input=result.stdout,
                                          capture_output=True, check=True).stdout)
        stage = "history-and-cutover"
        history = compare(comments, pages)
        print(f"observed_count={history['comments']} pages={history['pages']} "
              f"tip={history['last_comment_id']} rest_id={history['last_rest_id']}", flush=True)
        stage = "signed-policy-cursor"
        cursor = signed_boundary()
        print(json.dumps(match_cursor(comments, history, cursor["installed_epoch_comment_id"], cursor["last_comment_id"])))
    except Exception:
        print("BLOCKED stage=" + stage, flush=True)
        raise SystemExit(1)


if __name__ == "__main__":
    sys.stdout = open("/run/sz-wf01-p0-result", "w", buffering=1)
    main()

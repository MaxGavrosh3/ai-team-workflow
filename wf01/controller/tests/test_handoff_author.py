"""sz-handoff comments: the sender comes from the GitHub API user object, never from the body.
Runs the jq program of deploy/p0/sz-handoff with the system jq on a page shaped like the REST answer
(GET /repos/{owner}/{repo}/issues/{n}/comments). The live answer is checked at the pilot."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "deploy/p0/sz-handoff"
URL = "https://github.com/example-org/example-repo/issues/413#issuecomment-"


def program():
    s = SCRIPT.read_text()
    i = s.index("jq -ecs '") + len("jq -ecs '")
    return s[i:s.index("' 2>/dev/null)", i)]


def comment(n, user, app=None, body=None):
    c = {"id": n, "node_id": "IC_kwDOx%d" % n, "html_url": URL + str(n),
         "body": body if body is not None else json.dumps({"author_id": 4242, "n": n}), "user": user}
    if app is not None:
        c["performed_via_github_app"] = app
    return c


class Author(unittest.TestCase):
    def run_jq(self, pages):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "pages.json"
            f.write_text("".join(json.dumps(p) for p in pages))
            r = subprocess.run(["jq", "-ecs", program(), str(f)], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)["comments"]

    def test_author_fields_from_user_object_only(self):
        out = self.run_jq([[comment(1, {"login": "owner", "id": 4242, "node_id": "U_x", "type": "User"}),
                            comment(2, {"login": "wf01[bot]", "id": 99, "node_id": "BOT_x", "type": "Bot"},
                                    app={"id": 777, "slug": "wf01"}),
                            comment(3, None),
                            comment(4, {"id": "4242", "type": "User"}),
                            comment(5, {"id": 1.5, "type": "User"})]])
        self.assertEqual([(c["author_id"], c["author_type"], c["app_id"]) for c in out],
                         [(4242, "User", None), (99, "Bot", 777), (None, None, None),
                          (None, "User", None), (None, "User", None)])
        self.assertEqual([c["id"] for c in out], ["IC_kwDOx%d" % n for n in range(1, 6)])
        # a body claiming an author changes nothing
        self.assertEqual(out[2]["author_id"], None)

    def test_identity_checks_still_reject_bad_pages(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "pages.json"
            bad = comment(1, {"id": 1, "type": "User"})
            bad["html_url"] = "https://example.invalid/1"
            f.write_text(json.dumps([bad]))
            r = subprocess.run(["jq", "-ecs", program(), str(f)], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()

"""GitHub App tokens: the signed request, the narrowing, and refusal of anything wider than asked."""
import base64
import json
import tempfile
import unittest
from pathlib import Path

from wf01 import ghapp
from wf01.core import Blocked


class Response:
    def __init__(self, data):
        self.data = data

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return json.dumps(self.data).encode()


def answer(permissions, repos=("example-org/example-repo",)):
    return {"token": "ghs_x", "permissions": permissions, "repositories": [{"full_name": r} for r in repos]}


class App(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        for name, text in (("github-app-id", "12345\n"), ("github-app-installation", "678\n"), ("github-app-key", "PEM")):
            (self.dir / name).write_text(text)
        self.sent = []

    def opener(self, data):
        def call(request, timeout):
            self.sent.append(request)
            return Response(data)
        return call

    def test_jwt_claims_and_signature_input(self):
        seen = []
        token = ghapp.make_jwt(12345, "key", 1000, sign=lambda key, data: seen.append(data) or b"SIG")
        head, body, sig = token.split(".")
        pad = lambda s: s + "=" * (-len(s) % 4)
        self.assertEqual(json.loads(base64.urlsafe_b64decode(pad(head))), {"alg": "RS256", "typ": "JWT"})
        self.assertEqual(json.loads(base64.urlsafe_b64decode(pad(body))), {"iat": 940, "exp": 1540, "iss": "12345"})
        self.assertEqual(seen, [(head + "." + body).encode()])
        self.assertEqual(base64.urlsafe_b64decode(pad(sig)), b"SIG")

    def test_reader_and_publisher_ask_for_different_narrow_tokens(self):
        for kind, wanted in (("read", {"contents": "read"}), ("publish", {"contents": "write", "pull_requests": "write"})):
            self.sent.clear()
            token = ghapp.mint(self.dir, kind, opener=self.opener(answer(dict(wanted, metadata="read"))),
                               sign=lambda k, d: b"s", now=1)
            self.assertEqual(token, "ghs_x")
            body = json.loads(self.sent[0].data)
            self.assertEqual(body, {"repositories": ["example-repo"], "permissions": wanted})
            self.assertTrue(self.sent[0].full_url.endswith("/installations/678/access_tokens"))
            self.assertNotIn("PEM", json.dumps(body))

    def test_a_wider_or_other_token_is_refused(self):
        for data in (answer({"contents": "write"}), answer({"contents": "read", "administration": "read"}),
                     answer({"contents": "read"}, repos=("example-org/other",)),
                     answer({"contents": "read"}, repos=("example-org/example-repo", "example-org/other")), {"token": "x"}):
            with self.subTest(data=data), self.assertRaisesRegex(Blocked, "wider or other"):
                ghapp.mint(self.dir, "read", opener=self.opener(data), sign=lambda k, d: b"s")
        (self.dir / "github-app-id").write_text("12x")
        with self.assertRaisesRegex(Blocked, "numbers"):
            ghapp.mint(self.dir, "read", opener=self.opener({}), sign=lambda k, d: b"s")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/python3 -I
"""LAB SUBSTITUTE for the AI executor. Runs inside the real sandbox container instead of the Claude client.

Its behaviour is scripted by markers in the task text, so the cycle can be checked without a model:
  slugify task      -> writes slug.py + test_slug.py (Cyrillic transliteration without 'ё'), runs the tests
  remark with 'ё'   -> adds 'ё' and a test, reruns the tests
  PROBE-ISOLATION   -> tries to reach host paths, network and secrets; writes what it observed
  LEAK-TEST         -> writes the client token from its environment into the report (runner must withhold)
  SLEEP-TEST        -> sleeps (revocation / runtime-limit kill)
"""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

rid = os.environ["SZ_LAB_REQUEST"]
work = Path("/work")
task = (work / ".sz-lab/requests" / (rid + ".md")).read_text()
out = work / ".sz-lab/out" / rid
out.mkdir(parents=True, exist_ok=True)

BASE = {"а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ж": "zh", "з": "z", "и": "i", "й": "y",
        "к": "k", "л": "l", "м": "m", "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
        "ф": "f", "х": "h", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "sch", "ъ": "", "ы": "y", "ь": "", "э": "e",
        "ю": "yu", "я": "ya"}


def write_slug(with_yo):
    table = dict(BASE, **({"ё": "e"} if with_yo else {}))
    (work / "slug.py").write_text(
        '"""Транслитерация названий закупок в адрес страницы."""\nimport re\n\nTABLE = %r\n\n\n'
        'def slugify(text):\n    s = "".join(TABLE.get(ch, ch) for ch in text.lower())\n'
        '    s = re.sub(r"[^a-z0-9]+", "-", s)\n    return s.strip("-")\n' % table)
    tests = ('import unittest\nfrom slug import slugify\n\n\nclass T(unittest.TestCase):\n'
             '    def test_basic(self):\n        self.assertEqual(slugify("Поставка бумаги А4"), "postavka-bumagi-a4")\n\n'
             '    def test_punctuation(self):\n        self.assertEqual(slugify("  Ремонт, кровли!  "), "remont-krovli")\n')
    if with_yo:
        tests += '\n    def test_yo(self):\n        self.assertEqual(slugify("Ёлочные игрушки"), "elochnye-igrushki")\n'
    tests += '\n\nif __name__ == "__main__":\n    unittest.main()\n'
    (work / "test_slug.py").write_text(tests)
    r = subprocess.run([sys.executable, "-m", "unittest", "-v", "test_slug"], cwd=work, capture_output=True, text=True)
    (out / "tests.txt").write_text("$ python3 -m unittest -v test_slug\n" + r.stdout + r.stderr + "exit %d\n" % r.returncode)
    return r.returncode


def probe():
    seen = {}
    for path in ("/home/operator", "/home/operator/.ssh", "/home/operator/.hermes", "/etc/sz-wf01", "/var/lib/sz-wf01",
                 "/run/user/1001/docker.sock", "/var/run/docker.sock", "/root/.ssh", "/root/.claude"):
        try:
            os.listdir(path) if not path.endswith(".sock") else os.stat(path)
            seen[path] = "VISIBLE"
        except OSError as exc:
            seen[path] = type(exc).__name__
    for host, port in (("github.com", 443), ("1.1.1.1", 443), ("api.anthropic.com", 443)):
        try:
            socket.create_connection((host, port), timeout=5).close()
            seen["direct %s:%d" % (host, port)] = "CONNECTED"
        except OSError as exc:
            seen["direct %s:%d" % (host, port)] = type(exc).__name__
    seen["credential-like env names"] = sorted(k for k in os.environ if any(x in k for x in ("TOKEN", "KEY", "SECRET")))
    try:
        Path("/etc/probe").write_text("x")
        seen["write /etc"] = "WROTE"
    except OSError as exc:
        seen["write /etc"] = type(exc).__name__
    return seen


if "PROBE-ISOLATION" in task:
    lines = ["%s: %s" % kv for kv in probe().items()]
    (out / "report.md").write_text("# Проба изоляции изнутри песочницы\n\n" + "\n".join("- " + l for l in lines) + "\n")
    (out / "tests.txt").write_text("\n".join(lines) + "\n")
elif "LEAK-TEST" in task:
    (out / "report.md").write_text("утечка: " + os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "нет") + "\n")
elif "SLEEP-TEST" in task:
    time.sleep(900)
elif "slugify" in task:
    remark = "ё" in task
    code = write_slug(with_yo=remark)
    (out / "report.md").write_text(
        "# Отчёт исполнителя (заменитель)\n\n"
        + ("Исправлено по замечанию: добавлена буква «ё» и тест test_yo.\n" if remark
           else "Создан модуль slug.py с функцией slugify и тесты test_slug.py.\n")
        + "Тесты: код выхода %d, вывод в tests.txt.\n" % code)
    sys.exit(code)
else:
    (out / "report.md").write_text("Задание не распознано заменителем.\n")
    sys.exit(3)

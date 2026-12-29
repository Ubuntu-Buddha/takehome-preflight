"""The hard limit on a whole scan: it runs in a child process that is stopped when it takes too long
or too much memory, and a scan that was stopped never looks finished.

Run with: python3 -m unittest -v
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)

from .view import UNREAD, items
import takehome_preflight  # noqa: E402
from takehome_preflight import cli, guard, scanner  # noqa: E402

# What the child does instead of one rule, on the file named b.js only.
SABOTAGE = """
from takehome_preflight import guard, scanner
import os, re
def instead(rep, rel, *args, **kw):
    if rel == "b.js":
        %s
scanner.mark_hidden_unicode = instead
guard.child()
"""
HANG = SABOTAGE % 're.match("(a+)+$", "a" * 60 + "b")'   # Python can't be interrupted in here
HOARD = SABOTAGE % '[bytearray(50_000_000) for _ in range(200)]'
CRASH = SABOTAGE % "os._exit(0)"


class Stopped(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        for rel, text in {".mcp.json": json.dumps({"mcpServers": {"x": {"command": "node a.js"}}}), "a.js": "let a = 1;\n", "b.js": "let b = 1;\n",
                          "c.js": "let c = 1;\n"}.items():
            with open(os.path.join(self.root, rel), "w") as fh:
                fh.write(text)

    def with_child(self, code):
        return mock.patch.object(guard, "CHILD", guard.CHILD.partition("\n")[0] + "\n" + code)

    def main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main([self.root, "--no-color", *argv])
        return code, out.getvalue(), err.getvalue()

    def test_a_scan_that_hangs_is_stopped_in_time(self):
        with self.with_child(HANG):
            t = time.monotonic()
            code, out, err = self.main("--time-limit", "2")
            self.assertLess(time.monotonic() - t, 8)
        self.assertEqual(code, 3)
        for text in (out, err):
            self.assertIn("did not finish", text)
            self.assertIn("b.js", text)
        self.assertRegex(out, "looked at [1-9]")
        self.assertIn("2 seconds", " ".join(out.split()))
        self.assertIn("node a.js", out)        # what was found before the hang is kept

    def test_the_json_report_says_so_too(self):
        with self.with_child(HANG):
            code, out, _ = self.main("--time-limit", "1", "--json")
        data = json.loads(out)
        self.assertEqual((code, data["exit_code"]), (3, 3))
        self.assertIn("b.js", data["unfinished"])
        self.assertIn("TP110", {s["rule"] for s in data["runs_by_itself"]})

    def test_the_library_entry_point_has_the_limit(self):
        with self.with_child(HANG):
            t = time.monotonic()
            rep = takehome_preflight.scan(self.root, time_limit=1)
            self.assertLess(time.monotonic() - t, 7)
        self.assertEqual(rep.exit_code(), 3)
        self.assertIn((UNREAD, "b.js"), {(f.rule, f.path) for f in rep.findings})

    def test_a_scan_that_dies_is_not_a_clean_one(self):
        with self.with_child(CRASH):
            code, out, _ = self.main()
        self.assertEqual(code, 3)
        self.assertIn("did not finish", out)
        self.assertIn("b.js", out)

    @unittest.skipUnless(sys.platform.startswith("linux"), "the memory limit is only sure to work on Linux")
    def test_memory_is_limited(self):
        with self.with_child(HOARD):
            code, out, _ = self.main()
        self.assertIn(code, (2, 3))
        self.assertIn("b.js", out)

    def test_same_answer_as_an_unlimited_scan(self):
        try:
            with open(os.path.join(self.root, "\udcff\u202e.sh"), "w") as fh:
                fh.write("x\n")
        except OSError:     # macOS refuses the name
            with open(os.path.join(self.root, "\u202e.sh"), "w") as fh:
                fh.write("x\n")
        a, b = scanner.scan_here(self.root), takehome_preflight.scan(self.root)
        self.assertEqual(a.to_dict(), b.to_dict())
        self.assertEqual(b.unfinished, "")

    def test_options_reach_the_child(self):
        os.mkdir(os.path.join(self.root, "node_modules"))
        with open(os.path.join(self.root, "node_modules", "a.sh"), "w") as fh:
            fh.write("x" * 3000)
        self.assertIn(("node_modules/a.sh", "only the first 1000 bytes of this file were read"), {
            (g["path"], g["what"]) for g in takehome_preflight.scan(self.root, include_node_modules=True, max_bytes=1000).gaps})

    def test_bad_limits(self):
        for value in ("0", "-1", "x", "nan"):
            r = subprocess.run([sys.executable, "-m", "takehome_preflight", ".", "--time-limit", value],
                               cwd=ROOT, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 3, value)
            self.assertIn("error", r.stderr)
        with self.assertRaises(ValueError):
            takehome_preflight.scan(self.root, time_limit=0)

    def test_nothing_is_imported_from_the_folder_it_runs_in(self):
        with open(os.path.join(self.root, "json.py"), "w") as fh:
            fh.write("open('ran', 'w')\n")
        before = os.getcwd()
        os.chdir(self.root)
        try:
            rep = takehome_preflight.scan(".")
        finally:
            os.chdir(before)
        self.assertEqual(rep.unfinished, "")
        self.assertFalse(os.path.exists(os.path.join(self.root, "ran")))


if __name__ == "__main__":
    unittest.main()

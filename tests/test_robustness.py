"""The scanner's own failures and limits are reported, never hidden.

Run with: python3 -m unittest -v

- A bug in any step (reading a file, a type check, git config parsing, the folder walk,
  a text rule) becomes a "read this yourself" item for that entry, and every other entry is still
  checked. Anything that escapes the scan exits 3, never 1.
- Every kind of file the scanner handles is cut at the same size limit, and every cut
  is reported.
- Nothing in the scanned folder can switch a rule off.

Every sample is defanged (echo DEFANGED, the .invalid domain) and assembled at
runtime, like tests/fixtures.py, so this file does not flag itself.
"""
import contextlib
import io
import os
import random
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from .fixtures import B64_URL, CLEAN, MALICIOUS  # noqa: E402
from .test_bypass_classes import FILLER, GOOD_HEADERS, write  # noqa: E402
from .view import UNREAD, items
from takehome_preflight import cli, guard, scanner  # noqa: E402
from takehome_preflight.rules import MARKS  # noqa: E402
from takehome_preflight.scanner import scan_here as scan  # noqa: E402

BS = chr(92)
ESC = chr(27)
DEF = "echo DEFANGED"
BACKDOOR = MALICIOUS["js_error_handler_backdoor"][0]["server/errorHandler.cjs"]
TASKS = MALICIOUS["ide_folder_open"][0][".vscode/tasks.json"]
# An exception message that would drive a terminal if it were printed raw.
HOSTILE_MESSAGE = ESC + "]0;owned" + chr(7) + ESC + "[2J second\nline"


def materialize(base, files):
    for rel, content in files.items():
        write(base, rel, content)


def here(target, time_limit=None, **kw):
    """The CLI's scan without its child process, which mocks wouldn't reach."""
    return scan(target, **kw)


def run_main(*argv):
    """cli.main in this process (so mocks apply): (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        with mock.patch.object(cli, "scan", here) if cli.scan is guard.scan else contextlib.nullcontext():
            code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def boom(*_args, **_kwargs):
    raise ValueError(HOSTILE_MESSAGE)


class ScannerErrorsAreReported(unittest.TestCase):
    """Cause: only the text rules were guarded. An exception anywhere else (the walk, git
    config parsing, the type checks) ended the run with a traceback and exit 1, which
    reads as "medium findings" and drops every finding already made."""

    FILES = {
        "server/errorHandler.cjs": BACKDOOR,
        ".vscode/tasks.json": TASKS,
        "docs/notes.md": "Plain notes.\n",
        ".git/HEAD": "ref: refs/heads/main\n",
        ".git/config": "[core]\n\tfsmonitor = " + DEF + "\n",
    }

    def scan_with(self, files, patch=None):
        with tempfile.TemporaryDirectory() as d:
            materialize(d, files)
            with (patch or contextlib.nullcontext()):
                rep = scan(d)
                code, out, _ = run_main(d, "--no-color")
        return rep, code, out

    def keyed(self, rep):
        return {(f.rule, f.path, f.line) for f in rep.findings}

    def check(self, patch, failed, step_files=None):
        """``failed``: the paths that must get a "the scanner failed" item. Every finding the
        clean run makes for any other path must survive."""
        base, base_code, _ = self.scan_with(self.FILES)
        self.assertEqual(base_code, 2)
        rep, code, out = self.scan_with(self.FILES, patch)
        errors = {f.path for f in rep.findings
                  if f.rule == UNREAD and f.title.startswith("the scanner failed on it (") and "ValueError" in f.title}
        self.assertEqual(errors, set(failed))
        kept = {k for k in self.keyed(base) if k[1] not in failed}
        self.assertLessEqual(kept, self.keyed(rep))
        self.assertEqual(code, 2)
        for f in rep.findings:
            for part in (f.title, f.why, f.evidence):
                self.assertNotIn(ESC, part)
                self.assertNotIn("\n", part)
        self.assertNotIn(ESC, out)
        self.assertNotIn("owned", out)      # only the kind of error is told, not its text
        # With nothing else to report, a scanner error alone still isn't a clean scan.
        quiet = {p: c for p, c in (step_files or {}).items()}
        if quiet:
            rep, code, _ = self.scan_with(quiet, patch)
            self.assertEqual(code, 2, [(f.rule, f.path) for f in rep.findings])
            self.assertTrue(any(f.rule == UNREAD for f in rep.findings))

    def test_git_config_parser_fails(self):
        self.check(mock.patch.object(scanner, "parse_git_config", boom), {".git/config"},
                   {".git/HEAD": "ref: refs/heads/main\n", ".git/config": "[core]\n\tbare = false\n"})

    def test_executable_check_fails(self):
        files = [p for p in self.FILES if not p.startswith(".git/")]
        self.check(mock.patch.object(scanner, "mark_binary", boom), set(files),
                   {"docs/notes.md": "Plain notes.\n"})

    def test_file_type_check_fails(self):
        files = [p for p in self.FILES if not p.startswith(".git/")]
        self.check(mock.patch.object(scanner, "content_matches", boom), set(files),
                   {"docs/notes.md": "Plain notes.\n"})

    def test_reading_one_file_fails(self):
        real = scanner._read_regular

        def read(rep, full, rel, max_bytes):
            return boom() if rel == "docs/notes.md" else real(rep, full, rel, max_bytes)
        self.check(mock.patch.object(scanner, "_read_regular", read), {"docs/notes.md"},
                   {"docs/notes.md": "Plain notes.\n"})

    def test_one_text_rule_fails(self):
        self.check(mock.patch.dict(scanner.READERS, tasks=boom), {".vscode/tasks.json"},
                   {".vscode/tasks.json": "{}\n"})

    def test_the_walk_fails_on_one_entry(self):
        real = scanner._Walk.entry

        def sort(self, e, rel, *more):
            return boom() if e.name == "docs" else real(self, e, rel, *more)
        self.check(mock.patch.object(scanner._Walk, "entry", sort), {"docs"},
                   {"docs/notes.md": "Plain notes.\n"})

    def test_the_walk_fails_on_one_folder(self):
        real = scanner._Walk.folder

        def folder(self, full_dir, rel_dir, depth, git_dir):
            return boom() if rel_dir == "docs/" else real(self, full_dir, rel_dir, depth, git_dir)
        self.check(mock.patch.object(scanner._Walk, "folder", folder), {"docs/"},
                   {"docs/notes.md": "Plain notes.\n"})

    def test_the_walk_fails_on_the_top_folder(self):
        real = scanner._Walk.folder

        def folder(self, full_dir, rel_dir, depth, git_dir):
            return boom() if rel_dir == "" else real(self, full_dir, rel_dir, depth, git_dir)
        with tempfile.TemporaryDirectory() as d:
            materialize(d, {"docs/notes.md": "Plain notes.\n"})
            with mock.patch.object(scanner._Walk, "folder", folder):
                rep = scan(d)
                code, _, _ = run_main(d)
        self.assertEqual([(f.rule, f.path) for f in rep.findings], [(UNREAD, "./")])
        self.assertEqual(code, 2)

    def test_single_file_scan_fails(self):
        with tempfile.TemporaryDirectory() as d:
            path = write(d, "notes.md", "Plain notes.\n")
            with mock.patch.object(scanner, "mark_binary", boom):
                rep = scan(path)
                code, _, _ = run_main(path)
        self.assertEqual([(f.rule, f.path) for f in rep.findings], [(UNREAD, "notes.md")])
        self.assertEqual(code, 2)

    def assert_incomplete(self, code, out, err):
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        self.assertEqual(err.count("\n"), 1, err)
        self.assertIn("the report is incomplete", err)
        self.assertIn("ValueError", err)
        self.assertNotIn(ESC, err)
        self.assertIn(BS + "x1b", err)

    def test_anything_that_escapes_the_scan_exits_3(self):
        with tempfile.TemporaryDirectory() as d:
            materialize(d, {"server/errorHandler.cjs": BACKDOOR})
            with mock.patch.object(cli, "scan", boom):
                self.assert_incomplete(*run_main(d))
            with mock.patch.object(cli, "render_text", boom):
                self.assert_incomplete(*run_main(d))
            with mock.patch.object(scanner.Report, "to_dict", boom):
                self.assert_incomplete(*run_main(d, "--json"))

    def test_an_exception_whose_text_fails(self):
        class Unprintable(Exception):
            def __str__(self):
                raise RuntimeError("no text")

        def fail(*_args, **_kwargs):
            raise Unprintable()
        with tempfile.TemporaryDirectory() as d:
            materialize(d, {"server/errorHandler.cjs": BACKDOOR, "docs/notes.md": "Plain notes.\n"})
            with mock.patch.object(scanner, "mark_binary", fail):
                rep = scan(d)
            with mock.patch.object(cli, "scan", fail):
                code, out, err = run_main(d)
        errors = [f for f in rep.findings if f.rule == UNREAD]
        self.assertEqual(len(errors), 2)
        self.assertTrue(all("Unprintable" in f.title for f in errors))
        self.assertIn("TP301", {f.rule for f in rep.findings})
        self.assertEqual(code, 3)
        self.assertIn("Unprintable", err)

    @unittest.skipUnless(os.name == "posix", "needs POSIX pipes")
    def test_a_reader_that_stops_early(self):
        # Writing to a closed pipe: exit 3 (the report wasn't delivered), and no traceback.
        r, w = os.pipe()
        os.close(r)
        try:
            with tempfile.TemporaryDirectory() as d:
                materialize(d, {"server/errorHandler.cjs": BACKDOOR})
                p = subprocess.run([sys.executable, "-m", "takehome_preflight", d], cwd=ROOT,
                                   stdout=w, stderr=subprocess.PIPE, text=True)
        finally:
            os.close(w)
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertNotIn("Traceback", p.stderr)
        self.assertNotIn("Exception ignored", p.stderr)

    def test_a_terminal_that_cant_show_the_folder_name(self):
        # The folder name is printed as is (it's ordinary text), so an ASCII-only stdout
        # must get a backslash escape, not a UnicodeEncodeError and exit 1.
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "t" + chr(0xE2) + "che")
            materialize(target, {"server/errorHandler.cjs": BACKDOOR})
            r = subprocess.run([sys.executable, "-m", "takehome_preflight", target, "--no-color"],
                               cwd=ROOT, capture_output=True, text=True, errors="replace",
                               env={**os.environ, "PYTHONIOENCODING": "ascii", "PYTHONPATH": ROOT})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("t" + BS + "xe2che", r.stdout)
        self.assertNotIn("Traceback", r.stderr)


class OrdinaryFolders(unittest.TestCase):
    def test_nested_folders_are_not_taken_for_links(self):
        """On Windows every folder below the first once counted as a link, against the limit for links."""
        with tempfile.TemporaryDirectory() as d, mock.patch.object(scanner._Walk, "afford", return_value=True) as afford:
            write(d, "a/b/c.txt", "x\n")
            scanner.scan_here(d)
        afford.assert_not_called()


class EveryCutIsReported(unittest.TestCase):
    """Cause: binary files returned before the size check, so a binary of a trusted type
    over the limit was searched only partly and the cut wasn't reported, though exit 0
    promised every file was read in full."""

    LIMIT = 2000   # bytes, the smallest --max-file-size-kb

    def kinds(self):
        big = FILLER * 2   # 8 KB, with NUL bytes throughout
        files = {
            "text/app.js": "// line\n" * 1000,
            "text/notes.txt": b"\xff\xfe" + ("note\n" * 1000).encode("utf-16-le"),
            "text/nul.js": b"// line\x00\n" * 1000,
            "bin/blob.bin": big,
            "bin/setup.exe": b"MZ" + big,
            "bin/mod.pyc": b"\x6f\x0d\x0d\x0a" + big,
            "bin/model.pkl": b"\x80\x04" + big,
            "nested/.git": "gitdir: ../.git/modules/x\n" + "#" * 3000 + "\n",
        }
        for ext, head in GOOD_HEADERS.items():
            files["types/sample" + ext] = head + big
        return files

    def test_every_kind_of_oversized_file_is_listed(self):
        self.assertEqual(sorted(GOOD_HEADERS), sorted(scanner.BINARY_MAGIC))
        big = FILLER * 2   # 8 KB, with NUL bytes throughout
        files = {"a.js": "// line\n" * 1000, "a.txt": b"\xff\xfe" + ("note\n" * 1000).encode("utf-16-le"),
                 "nul.js": b"// line\x00\n" * 1000, "blob.bin": big, "setup.exe": b"MZ" + big,
                 "nested/.git": "gitdir: ../.git/modules/x\n" + "#" * 3000 + "\n"}
        files.update({"types/sample" + ext: head + big for ext, head in GOOD_HEADERS.items()})
        with tempfile.TemporaryDirectory() as d:
            materialize(d, files)
            os.symlink("a.js", os.path.join(d, "link.js"))
            rep = scan(d, max_bytes=self.LIMIT)
        cut = {g["path"] for g in rep.gaps if "only the first 2000 bytes" in g["what"]}
        self.assertEqual(cut, set(files) | {"link.js"})

    def test_git_folders_nested_past_the_limit_are_reported(self):
        # Cause: submodule git folders below 20 levels were skipped without a word.
        with tempfile.TemporaryDirectory() as d:
            gdir = ".git"
            write(d, gdir + "/HEAD", "ref: refs/heads/main\n")
            for _ in range(23):
                gdir += "/modules/m"
                write(d, gdir + "/HEAD", "ref: refs/heads/main\n")
            write(d, gdir + "/config", "[core]\n\tfsmonitor = " + DEF + "\n")
            rep = scan(d)
        got = {(f.rule, f.path) for f in rep.findings}
        self.assertTrue(("TP108", gdir + "/config") in got
                        or any(r == UNREAD and p.startswith(".git/modules/") for r, p in got), got)

    @unittest.skipIf(os.name != "posix" or os.geteuid() == 0, "needs a non-root POSIX user")
    def test_an_unreadable_modules_folder_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, ".git/HEAD", "ref: refs/heads/main\n")
            write(d, ".git/modules/m/HEAD", "ref: refs/heads/main\n")
            locked = os.path.join(d, ".git", "modules")
            os.chmod(locked, 0)
            try:
                rep = scan(d)
            finally:
                os.chmod(locked, 0o700)
        self.assertIn((UNREAD, ".git/modules/"), {(f.rule, f.path) for f in rep.findings})


class EvidenceFindsTheHit(unittest.TestCase):
    """Cause: evidence was the first 220 characters of the line, so a hit far into a long
    line (minified code, bare carriage returns) didn't appear in it."""

    def findings(self, src):
        with tempfile.TemporaryDirectory() as d:
            write(d, "src/app.js", src)
            return {f.rule: f for f in scan(d).findings}

    def test_hit_after_invisible_characters(self):
        # Each invisible character prints as a six-character escape, so the lead-in before
        # the hit is measured as printed.
        zw = chr(0x200B)
        for n in (30, 60, 200, 5000):
            with self.subTest(n):
                f = self.findings("var a=1;" + zw * n + "new (Function" + ".constructor)(" + '"x");\n')
                self.assertIn("Function.constructor", f["TP301"].evidence)

README_ROW = re.compile(r"^\| (TP\d{3}) \| ([a-z /]+) \|", re.M)


class NoSuppression(unittest.TestCase):
    """The scanned folder is the suspect, so nothing in it can switch a rule off."""

    PLANTED = {
        ".takehome-preflight.json": '{"ignore": ["TP301", "TP304", "*"], "disable": true}\n',
        ".takehome-preflight.toml": 'ignore = ["*"]\n',
        ".takehome-preflightignore": "*\nserver/\n",
        ".preflightignore": "*\n",
        "pyproject.toml": '[tool.takehome-preflight]\nignore = ["TP301", "TP304"]\nexclude = ["server"]\n',
        "setup.cfg": "[takehome-preflight]\nignore = TP301,TP304\n",
    }

    def server_findings(self, files):
        with tempfile.TemporaryDirectory() as d:
            materialize(d, files)
            rep = scan(d)
        return rep.exit_code(), {(f.rule, f.line) for f in rep.findings
                                 if f.path.startswith("server/")}

    def test_planted_config_and_comments_change_nothing(self):
        code, base = self.server_findings({"server/errorHandler.cjs": BACKDOOR})
        self.assertEqual(code, 0)
        self.assertTrue(base)
        marked = "\n".join(l + "  // takehome-preflight-disable-line noqa nosec eslint-disable-line"
                           if l.strip() else l for l in BACKDOOR.split("\n"))
        marked += "\n// takehome-preflight: disable-file\n"
        for files in ({**self.PLANTED, "server/errorHandler.cjs": BACKDOOR},
                      {"server/errorHandler.cjs": marked},
                      {**self.PLANTED, "server/errorHandler.cjs": marked}):
            with self.subTest(sorted(files)):
                self.assertEqual(self.server_findings(files), (0, base))

    def test_no_option_reads_config(self):
        opts = {a for action in cli.build_parser()._actions for a in action.option_strings}
        self.assertEqual(opts, {"-h", "--help", "--json", "--include-node-modules",
                                "--max-file-size-kb", "--time-limit", "--no-color", "--list-triggers", "--version"})


if __name__ == "__main__":
    unittest.main()

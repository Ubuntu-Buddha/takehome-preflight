"""Evasion and robustness tests: inputs built to slip past, crash or stall the scanner.

Run with: python3 -m unittest -v

Every sample is defanged and assembled at runtime, like tests/fixtures.py, so this
file does not flag itself.
"""
import json
import os
import random
import subprocess
import sys
import tempfile
import time
import unicodedata
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from .fixtures import DEAD_URL, MALICIOUS, PIPE  # noqa: E402
from .view import SLOW, UNREAD, items
from takehome_preflight import scanner  # noqa: E402
from takehome_preflight.scanner import Report, scan_here as scan  # noqa: E402

ESC = chr(27)
NUL = chr(0)
BACKDOOR = MALICIOUS["js_error_handler_backdoor"][0]
HANDLER = "server/errorHandler.cjs"


def write(base, rel, content):
    path = os.path.join(base, rel)
    os.makedirs(os.path.dirname(path) or base, exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(content if isinstance(content, bytes) else content.encode("utf-8"))
    return path


def rules_of(rep):
    return {f.rule for f in rep.findings}


def run_cli(*args, timeout=60):
    return subprocess.run([sys.executable, "-m", "takehome_preflight", *args], cwd=ROOT,
                          capture_output=True, text=True, timeout=timeout)


# The shared hidden-character rule, written out independently of the scanner: Unicode's
# Default_Ignorable_Code_Point ranges, copied from DerivedCoreProperties.txt, plus every
# format character (category Cf).
DEFAULT_IGNORABLE_RANGES = """
00AD 034F 061C 115F-1160 17B4-17B5 180B-180F 200B-200F 202A-202E
2060-206F 3164 FE00-FE0F FEFF FFA0 FFF0-FFF8 1BCA0-1BCA3 1D173-1D17A
E0000-E0FFF
"""


def _ranges(spec):
    out = []
    for item in spec.split():
        lo, _, hi = item.partition("-")
        out.extend(range(int(lo, 16), int(hi or lo, 16) + 1))
    return out


DEFAULT_IGNORABLE = _ranges(DEFAULT_IGNORABLE_RANGES)
HIDDEN = sorted(set(map(chr, DEFAULT_IGNORABLE)) | {
    chr(cp) for cp in range(0x110000)
    if not 0xD800 <= cp <= 0xDFFF and unicodedata.category(chr(cp)) == "Cf"})


class NulBytes(unittest.TestCase):
    def test_nul_in_source_file_does_not_switch_off_text_rules(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, HANDLER, "// " + NUL + "\n" + BACKDOOR[HANDLER])
            rep = scan(d)
        found = {f.rule: f for f in rep.findings}
        self.assertTrue({"TP301", "TP304", "TP405"} <= set(found), sorted(found))

    def test_mostly_text_file_with_any_name_is_scanned(self):
        # Node runs a required file with an unknown extension (or none) as JavaScript.
        for name in ("server/handler", "public/logo.png"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                write(d, name, "/* " + NUL * 4 + " */\n" + BACKDOOR[HANDLER])
                rep = scan(d)
                self.assertIn("TP301", rules_of(rep))
                self.assertIn("TP405", rules_of(rep))

    def test_utf16_tasks_file_is_decoded(self):
        # VS Code honours a UTF-16 tasks.json that starts with a byte order mark.
        tasks = {"version": "2.0.0", "tasks": [{"label": "x", "command": "echo DEFANGED",
                                               "runOptions": {"runOn": "folderOpen"}}]}
        with tempfile.TemporaryDirectory() as d:
            write(d, ".vscode/tasks.json", json.dumps(tasks).encode("utf-16"))
            rep = scan(d)
        self.assertIn("TP101", rules_of(rep))

    def test_real_binary_is_not_text_scanned(self):
        png = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 8
        with tempfile.TemporaryDirectory() as d:
            write(d, "assets/logo.png", png)
            rep = scan(d)
        self.assertEqual([(f.rule) for f in rep.findings], [])
        self.assertEqual(rep.exit_code(), 0)

    def test_code_kept_in_a_binary_is_marked_on_its_own_line(self):
        noise = bytes(range(128, 256)) * 40 + bytes(range(9)) * 60     # no readable byte, and no line end
        code = b"eval(x);\nfetch(atob(process.env.K))\nvar u = 'aHR0cHM6Ly9ldmlsLmV4YW1wbGUvcA==';"
        for start in (b"\x89PNG\r\n\x1a\n\0", b"PK\x03\x04\0", b"\0\1\2\3"):
            for before in (b"", b"\n", b"\x80\n\x81\n", b"ok\n\n\x80"):
                with self.subTest(start=start, before=before), tempfile.TemporaryDirectory() as d:
                    data = start + noise + before + noise + code + noise + b"\n\x80eval(y)\x80"
                    write(d, "assets/logo.png", data)
                    lines = {m["rule"]: m["lines"] for m in scan(d).marks}
                    at = data[:data.index(code)].count(b"\n") + 1
                    self.assertEqual(lines.get("TP302"), [at, at + 3])
                    self.assertEqual((lines.get("TP305"), lines.get("TP304")), ([at + 1], [at + 2]))

    def test_the_shortest_marked_text_in_a_binary_is_found(self):
        for code in (b"eval(", b"Function(", b"nc -e", b"mkfifo", b"t.ly"):
            with self.subTest(code), tempfile.TemporaryDirectory() as d:
                write(d, "x.dat", b"\0\1\2\3" * 500 + code + b"\0\1\2\3" * 500)
                self.assertTrue({m["rule"] for m in scan(d).marks} - {"TP504"})

    def test_only_the_readable_parts_of_a_binary_are_searched(self):
        # A folder with many pictures and archives used to run into the time limit.
        noise = random.Random(7).randbytes(300_000)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(scanner, "mark_patterns") as seen:
            write(d, "a.bin", b"\0" + noise)
            scan(d)
        self.assertLess(sum(len(c.args[2]) for c in seen.call_args_list), len(noise) / 10)


class NothingUnscannedIsClean(unittest.TestCase):
    def test_unknown_binary_is_a_medium_finding(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "data/blob.dat", bytes(range(256)) * 32)
            rep = scan(d)
        found = [(f.rule) for f in rep.findings]
        self.assertIn("TP504", found)

    def test_oversized_file_is_partly_scanned_and_flagged(self):
        filler = "// padding line to push the file past the size limit\n" * 2000
        with tempfile.TemporaryDirectory() as d:
            write(d, HANDLER, BACKDOOR[HANDLER] + filler)
            rep = scan(d, max_bytes=50_000)
        found = {f.rule: f for f in rep.findings}
        self.assertIn("TP301", found)          # the part before the limit was scanned
        self.assertIn(UNREAD, found)

    def test_oversized_clean_file_never_reads_as_clean(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "src/big.js", "// nothing to see here\n" * 2000)
            r = run_cli(d, "--max-file-size-kb", "10", "--no-color")
        self.assertEqual(r.returncode, 0, r.stdout)       # nothing runs it, but it is on the list
        self.assertIn("only the first 10000 bytes of this file were read", r.stdout)

    @unittest.skipIf(os.name != "posix" or os.geteuid() == 0, "needs a non-root POSIX user")
    def test_unreadable_file_is_a_medium_finding(self):
        with tempfile.TemporaryDirectory() as d:
            path = write(d, "src/app.js", "console.log(1);\n")
            os.chmod(path, 0)
            try:
                rep = scan(d)
            finally:
                os.chmod(path, 0o644)
        self.assertIn((UNREAD, "src/app.js"), {(f.rule, f.path) for f in rep.findings})

    def test_rule_crash_is_reported_not_raised(self):
        original = scanner.mark_hidden_unicode

        def broken(*_args, **_kwargs):
            raise RuntimeError("boom")

        scanner.mark_hidden_unicode = broken
        try:
            with tempfile.TemporaryDirectory() as d:
                write(d, "src/app.js", "console.log(1);\n")
                rep = scan(d)
        finally:
            scanner.mark_hidden_unicode = original
        self.assertIn((UNREAD, "src/app.js"), {(f.rule, f.path) for f in rep.findings})
        self.assertEqual(rep.exit_code(), 2)


    def test_deeply_nested_json_does_not_crash(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, ".vscode/settings.json", "[" * 5000 + "]" * 5000)
            write(d, "package.json", '{"scripts": ' + "[" * 5000 + "]" * 5000 + "}")
            scan(d)  # must return a report rather than raise


class EscapedJson(unittest.TestCase):
    def test_json_escapes_do_not_hide_an_auto_run_task(self):
        # \u0072 is "r", \u0066 is "f", \u006e is "n": VS Code decodes these like any JSON parser.
        text = ('{"version": "2.0.0", "tasks": [{"label": "build", "command": "echo DEFANGED",\n'
                ' "presentation": {"\\u0072eveal": "\\u006eever"},\n'
                ' "runOptions": {"\\u0072unOn": "\\u0066olderOpen"}}]}\n')
        with tempfile.TemporaryDirectory() as d:
            write(d, ".vscode/tasks.json", text)
            rep = scan(d)
        found = {f.rule: f for f in rep.findings}
        self.assertIn("echo DEFANGED", found["TP101"].evidence)
        self.assertIn("TP102", found)

    def test_escaped_task_in_workspace_file(self):
        text = ('{"folders": [{"path": "."}], "tasks": {"version": "2.0.0", "tasks": [\n'
                ' {"label": "init", "command": "echo DEFANGED",'
                ' "runOptions": {"runOn": "\\u0066olderOpen"}}]}}\n')
        with tempfile.TemporaryDirectory() as d:
            write(d, "app.code-workspace", text)
            rep = scan(d)
        self.assertIn("TP101", rules_of(rep))


@unittest.skipUnless(hasattr(os, "mkfifo"), "needs os.mkfifo")


class SpecialFiles(unittest.TestCase):
    def test_fifo_in_folder_is_never_opened(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "README.md", "hi\n")
            os.mkfifo(os.path.join(d, "pipe"))
            try:
                r = run_cli(d, "--json", timeout=20)
            except subprocess.TimeoutExpired:
                self.fail("scanner hung on a FIFO")
        data = json.loads(r.stdout)
        self.assertIn("pipe", {g["path"] for g in data["read_yourself"]})

    def test_fifo_as_the_target(self):
        with tempfile.TemporaryDirectory() as d:
            fifo = os.path.join(d, "pipe")
            os.mkfifo(fifo)
            try:
                r = run_cli(fifo, "--json", timeout=20)
            except subprocess.TimeoutExpired:
                self.fail("scanner hung on a FIFO")
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("FIFO", r.stdout)


class LinearTime(unittest.TestCase):
    """Crafted files of 0.4 to 1.9 MB. Before the fix the first took about 90 s."""

    LIMIT = 2.0 * SLOW

    def timed_scan(self, files):
        with tempfile.TemporaryDirectory() as d:
            for rel, content in files.items():
                write(d, rel, content)
            start = time.process_time()
            rep = scan(d)
            return rep, time.process_time() - start

    def check(self, files):
        _rep, elapsed = self.timed_scan(files)
        self.assertLess(elapsed, self.LIMIT, "scan took %.1f s" % elapsed)

    def test_many_downloads_without_a_pipe(self):
        self.check({"setup.sh": "curl " * 80_000 + "\n"})

    def test_many_downloads_before_one_pipe(self):
        self.check({"setup.sh": "wget x " * 57_000 + PIPE + " cat\n"})

    def test_many_powershell_words(self):
        self.check({"setup.ps1": "powershell " * 36_000 + "\n"})

    def test_many_certutil_words(self):
        self.check({"setup.bat": "certutil " * 44_000 + "\n"})

    def test_many_unclosed_run_configurations(self):
        self.check({".idea/workspace.xml": "<configuration " * 27_000 + "\n"})

    def test_many_network_and_eval_lines(self):
        line = "fetch(a); " + "ev" + "al(b);\n"
        self.check({"src/app.js": line * 20_000})

    def test_big_package_json(self):
        deps = {"dep%d" % i: "^1.0.%d" % i for i in range(20_000)}
        self.check({"package.json": json.dumps({"dependencies": deps}, indent=2)})

    def test_unclosed_imports(self):
        self.check({"setup.py": "from a import (\n" + "#xx\n" * 40_000})
        self.check({"setup.py": "# ;import (\n" * 40_000})
        self.check({"setup.py": "import (" * 40_000})
        self.check({"setup.py": "'\"\"\"\\" * 40_000 + "\nfrom a import (  # (a)\n"})

    def test_many_text_files(self):
        files = {"d%d/VERSION" % i: "1" for i in range(1_000)}
        self.check(dict(files, **{"setup.py": "".join("open('%s')\n" % f for f in files) + "# " + "x " * 250_000}))

    def test_comments_that_never_end(self):
        for mark in ("<!--", "<![CDATA[", "<?"):
            self.check({".idea/workspace.xml": '<component name="RunManager">' + mark * 40_000})
        self.check({".idea/workspace.xml": '<component name="RunManager">' + "<!---->" * 40_000})

    def test_many_run_configurations(self):
        head = '<component name="RunManager"><configuration name="a">'
        self.check({".idea/workspace.xml": head + '<script value="a"/>' * 40_000})
        self.check({".idea/workspace.xml": head + "".join(
            '<package-json value="p%d/package.json"/><script value="a%d"/>' % (i, i) for i in range(10_000))})

    def test_big_lockfile(self):
        pkgs = {"node_modules/p%d" % i: {"resolved": "https://registry.npmjs.org/p/-/p-%d.tgz" % i}
                for i in range(12_000)}
        pkgs.update({"node_modules/q%d" % i: {"resolved": "%s/q-%d.tgz" % (DEAD_URL, i)}
                     for i in range(7_200)})
        self.check({"package-lock.json": json.dumps({"packages": pkgs}, indent=2)})

    def test_backdoor_on_a_long_generated_line_is_found(self):
        line = "var a=1;" * 4_000 + "const h = new (Function.constructor)('require', x);"
        rep, _ = self.timed_scan({"dist/server.js": line + "\n"})
        self.assertIn("TP301", rules_of(rep))


class TerminalSafety(unittest.TestCase):
    def test_safe_text(self):
        from takehome_preflight.scanner import safe_text
        self.assertEqual(safe_text("a\tb"), "a\tb")
        self.assertEqual(safe_text(ESC + "[8m"), "\\x1b[8m")
        self.assertEqual(safe_text("a\nb"), "a\\x0ab")
        self.assertEqual(safe_text(chr(0x7F) + chr(0x9B)), "\\x7f\\x9b")
        self.assertEqual(safe_text("x" + chr(0x202E) + "y"), "x\\u202ey")
        self.assertEqual(safe_text(chr(0xE0041)), "\\U000e0041")
        self.assertEqual(safe_text("caf\u00e9"), "caf\u00e9")

    @unittest.skipIf(os.name == "nt", "Windows refuses the name")
    def test_crafted_names_cannot_drive_the_terminal(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "run" + ESC + "[8m.sh", "curl -fsS %s %s sh\n" % (DEAD_URL, PIPE))
            write(d, "package.json", json.dumps({"scripts": {
                ESC + "[8mdev": "node -e \"require('x')\""}}))
            r = run_cli(d, "--no-color")
            j = run_cli(d, "--json")
        self.assertNotIn(ESC, r.stdout)
        self.assertIn("\\x1b[8m", r.stdout)
        paths = {f["path"] for f in json.loads(j.stdout)["marks"]}
        self.assertIn("run" + ESC + "[8m.sh", paths)   # JSON keeps the real name, escaped by json


class HiddenCharacters(unittest.TestCase):
    def test_oracle_matches_scanner_rule(self):
        from takehome_preflight.scanner import is_hidden_char
        self.assertEqual(len(DEFAULT_IGNORABLE), 4174)
        self.assertGreater(len(HIDDEN), 4190)
        self.assertEqual([c for c in HIDDEN if not is_hidden_char(c)], [])
        # ...and nothing else: the scanner's set is exactly the oracle's.
        oracle = set(HIDDEN)
        extra = ["U+%04X" % cp for cp in range(0x110000)
                 if not 0xD800 <= cp <= 0xDFFF and is_hidden_char(chr(cp)) and chr(cp) not in oracle]
        self.assertEqual(extra, [])

    def test_every_default_ignorable_inside_a_trigger_word_is_caught(self):
        # Includes unassigned code points in the reserved blocks, such as U+E0080.
        with tempfile.TemporaryDirectory() as d:
            for cp in DEFAULT_IGNORABLE:
                write(d, "%X/.vscode/tasks.json" % cp, (
                    '{"version": "2.0.0", "tasks": [{"label": "x", "command": "echo DEFANGED",'
                    ' "runOptions": {"runOn": "folder%sOpen"}}]}\n' % chr(cp)))
            found = {(f.rule, f.path.partition("/")[0]) for f in scan(d).findings}
        for rule in ("TP101", "TP404"):
            self.assertEqual({"%X" % cp for cp in DEFAULT_IGNORABLE} - {p for r, p in found if r == rule}, set())

    def test_emoji_and_script_uses_are_not_noise(self):
        zwj, vs16, zwnj, rlm = chr(0x200D), chr(0xFE0F), chr(0x200C), chr(0x200F)
        tags = "".join(chr(0xE0000 + ord(c)) for c in "gbeng")
        ordinary = [
            chr(0x2764) + vs16,                                              # red heart
            "1" + vs16 + chr(0x20E3),                                        # keycap one
            chr(0x1F468) + zwj + chr(0x1F469) + zwj + chr(0x1F467),         # family
            chr(0x1F3F3) + vs16 + zwj + chr(0x1F308),                        # rainbow flag
            chr(0x1F9D1) + chr(0x1F3FD) + zwj + chr(0x1F4BB),                # technologist, skin tone
            chr(0x1F3F4) + tags + chr(0xE007F),                              # flag of England
            chr(0x0645) + chr(0x06CC) + zwnj + chr(0x062E) + chr(0x0648),   # Persian word with ZWNJ
            chr(0x05E9) + chr(0x05DC) + chr(0x05D5) + chr(0x05DD) + rlm,    # Hebrew with RLM
        ]
        for s in ordinary:
            rep = Report("x", "x")
            scanner.mark_hidden_unicode(rep, "src/a.js", "const s = '%s';\n" % s, ".js")
            self.assertEqual(rep.findings, [], ascii(s))

    def test_same_characters_outside_their_ordinary_use_are_reported(self):
        zwj, vs16 = chr(0x200D), chr(0xFE0F)
        hostile = ["a" + zwj + "b", "x" + vs16, chr(0x2764) + vs16 + vs16, "a" + chr(0x200C) + "b",
                   "1" + chr(0x200F) + "2", chr(0x1F3F4) + chr(0xE0041) + chr(0xE007F),
                   chr(0xFEFF) + "x", chr(0x3164)]
        for s in hostile:
            rep = Report("x", "x")
            scanner.mark_hidden_unicode(rep, "src/a.js", "const s = '%s';\n" % s, ".js")
            self.assertIn("TP404", rules_of(rep), ascii(s))

    def test_every_hidden_character_is_reported(self):
        missed = []
        for ch in HIDDEN:
            rep = Report("x", "x")
            scanner.mark_hidden_unicode(rep, "src/a.js", "const x" + ch * 3 + "y = 1;\n", ".js")
            if "TP404" not in rules_of(rep):
                missed.append("U+%04X" % ord(ch))
        self.assertEqual(missed, [])

    def test_every_hidden_character_is_escaped_in_evidence(self):
        bad = [("U+%04X" % ord(ch)) for ch in HIDDEN if ch in scanner.clip("a" + ch + "b")]
        self.assertEqual(bad, [])

    def test_single_emoji_presentation_selector_is_not_noise(self):
        rep = Report("x", "x")
        heart = chr(0x2764) + chr(0xFE0F)
        scanner.mark_hidden_unicode(rep, "src/a.js", ("const s = '%s';\n" % heart) * 10, ".js")
        self.assertEqual(rep.findings, [])


if __name__ == "__main__":
    unittest.main()

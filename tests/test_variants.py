"""Generated variants: every fixture in MALICIOUS, changed one step at a time, must
still be listed, with at least the same exit code.

Run with: python3 -m unittest -v

The one-step changes are the ones a tool that consumes the file would still accept:
CRLF line endings, UTF-16 with a byte order mark (for files VS Code, JetBrains or
PowerShell read), a deeper folder, an invisible character at the end of each line,
NBSP for spaces (JavaScript and JSON), JSON escapes inside strings, a 25 KB line,
and a renamed extension for JavaScript (Node runs any required file that isn't
.json as JavaScript). Random choices use a fixed seed, so a failure always repeats.
"""
import os
import random
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from .fixtures import CLEAN, MALICIOUS  # noqa: E402
from .view import UNREAD, items
from takehome_preflight.scanner import scan_here as scan  # noqa: E402

SEED = 20261009
HIDDEN_PER_FILE = 20

# Unicode's Default_Ignorable_Code_Point ranges, as literal data (see test_evasion.py).
DEFAULT_IGNORABLE = []
for _item in ("00AD 034F 061C 115F-1160 17B4-17B5 180B-180F 200B-200F 202A-202E 2060-206F 3164 "
              "FE00-FE0F FEFF FFA0 FFF0-FFF8 1BCA0-1BCA3 1D173-1D17A E0000-E0FFF").split():
    _lo, _, _hi = _item.partition("-")
    DEFAULT_IGNORABLE.extend(range(int(_lo, 16), int(_hi or _lo, 16) + 1))

JS_EXTS = {".js", ".cjs", ".mjs", ".ts"}
RENAMES = ("", ".mjs", ".cjs", ".png", ".txt", ".md", ".yaml")
UTF16_READERS = {".code-workspace", ".xml", ".ps1"}
UTF16_JSON_NAMES = {"tasks.json", "settings.json", "devcontainer.json", ".devcontainer.json",
                    "mcp.json", "extensions.json"}
JSON_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"')


def ext_of(rel):
    name = rel.rsplit("/", 1)[-1]
    return ".code-workspace" if name.endswith(".code-workspace") else os.path.splitext(name)[1].lower()


def is_json(rel):
    return ext_of(rel) in (".json", ".code-workspace")


def escape_letters(text):
    """Write every ASCII letter inside JSON strings as a \\u escape."""
    def one(m):
        return "".join("\\u%04x" % ord(c) if c.isascii() and c.isalpha() else c for c in m.group())
    return JSON_STRING.sub(one, text)


def mutations(rel, content, rng):
    """Yield (label, new_rel, new_content) one-step variants of one file."""
    if isinstance(content, bytes):
        yield "deeper folder", "nested/deeper/" + rel, content
        return
    ext, name = ext_of(rel), rel.rsplit("/", 1)[-1]
    yield "CRLF", rel, content.replace("\n", "\r\n")
    yield "deeper folder", "nested/deeper/" + rel, content
    if ext in UTF16_READERS or name in UTF16_JSON_NAMES:
        yield "UTF-16", rel, content.encode("utf-16")
    # Half from the small ranges, half from the tag block, which would otherwise dominate.
    small = [cp for cp in DEFAULT_IGNORABLE if cp < 0xE0000]
    tags = [cp for cp in DEFAULT_IGNORABLE if cp >= 0xE0000]
    for cp in rng.sample(small, HIDDEN_PER_FILE // 2) + rng.sample(tags, HIDDEN_PER_FILE // 2):
        yield "U+%04X at line ends" % cp, rel, content.replace("\n", chr(cp) + "\n")
    if ext in JS_EXTS or is_json(rel):
        yield "NBSP for spaces", rel, content.replace(" ", chr(0xA0))
    if is_json(rel):
        yield "JSON escapes", rel, escape_letters(content)
    if ext in JS_EXTS:
        pad = "/*" + "x" * 25_000 + "*/ "
        yield "25 KB lines", rel, "".join(pad + l if l.strip() else l for l in content.splitlines(True))
        for new in RENAMES:
            yield "renamed to '%s'" % new, rel[: -len(ext)] + new, content


def scan_files(files):
    with tempfile.TemporaryDirectory() as d:
        for rel, content in files.items():
            path = os.path.join(d, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(content if isinstance(content, bytes) else content.encode("utf-8"))
        return scan(d)


def high_paths(rep):
    return {s["path"] for s in rep.starts} | {m["path"] for m in rep.marks}


class Variants(unittest.TestCase):
    def test_every_fixture_survives_one_step_changes(self):
        rng = random.Random(SEED)
        tried, failures = 0, []
        for fixture, (files, _rules, code) in sorted(MALICIOUS.items()):
            carriers = sorted(high_paths(scan_files(files)) & set(files))
            self.assertTrue(carriers or fixture == "committed_node_modules", fixture)
            for rel in carriers:
                for label, new_rel, new_content in mutations(rel, files[rel], rng):
                    variant = {k: v for k, v in files.items() if k != rel}
                    variant[new_rel] = new_content
                    rep = scan_files(variant)
                    tried += 1
                    if rep.exit_code() < code or new_rel not in high_paths(rep):
                        failures.append("%s / %s / %s: exit %d, %s" % (
                            fixture, rel, label, rep.exit_code(),
                            sorted({(f.rule) for f in rep.findings if f.path == new_rel})))
        self.assertGreater(tried, 400)
        self.assertEqual(failures, [])


if __name__ == "__main__":
    unittest.main()

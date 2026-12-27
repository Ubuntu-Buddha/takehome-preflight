"""Rule 1, no silent yes: every limit that is hit shows in the report, and no limit exists outside limits.py."""
import ast
import json
import os
import re
import unittest

from takehome_preflight import cli, limits, reach, scanner, table

from .view import report

HERE = os.path.dirname(os.path.abspath(limits.__file__))
SETTINGS = ".claude/settings.json"


def hook(command):
    return {SETTINGS: json.dumps({"hooks": {"Stop": [{"hooks": [{"command": command}]}]}})}


def nested(depth):
    return "$(" * depth + "true" + ")" * depth


def included(count):
    files = {".git/config": "[include]\n\tpath = c1\n"}
    files.update({".git/c%d" % n: "[include]\n\tpath = c%d\n" % (n + 1) for n in range(1, count)})
    return files


# One repo that hits each limit, and one just like it that doesn't. The value of the limit comes from limits.py.
HITS = {
    "FILE_BYTES": lambda n: ({"package.json": '{"name": "x"}' + " " * n}, {}),
    "FOLDER_DEPTH": lambda n: ({"d/" * (n + 1) + "a.txt": "x"}, {}),
    "LINK_WALKS": lambda n: ({"d%d/a.txt" % i: "x" for i in range(n + 1)},
                             {".claude/skills/s%d" % i: "../../d%d" % i for i in range(n + 1)}),
    "LINK_BYTES": lambda n: ({"a.txt": "x" * 1_900_000}, {"l%d.txt" % i: "a.txt" for i in range(n // 1_900_000 + 1)}),
    "GIT_DEPTH": lambda n: (included(n + 2), {}),
    "NESTING": lambda n: (hook("echo " + nested(n + 2)), {}),
    "JSON_DEPTH": lambda n: ({".claude/settings.json": '{"a": %s}' % ("[" * n + "]" * n)}, {}),
    "CODE_LINE": lambda n: ({**hook("node a.js"), "a.js": "x = [" + "0, " * (n // 3 + 1) + "require(process.env.X)];\n"}, {}),
    "CHOICES": lambda n: (hook("".join("A=%d; " % i for i in range(n + 1)) + "node ./$A.js"), {}),
}
MISSES = {
    "FILE_BYTES": ({"package.json": '{"name": "x"}'}, {}),
    "FOLDER_DEPTH": ({"d/" * 40 + "a.txt": "x"}, {}),
    "LINK_WALKS": ({"d/a.txt": "x"}, {".claude/skills/s": "../../d"}),
    "LINK_BYTES": ({"a.txt": "x"}, {"l.txt": "a.txt"}),
    "GIT_DEPTH": (included(5), {}),
    "NESTING": (hook("echo " + nested(5)), {}),
    "JSON_DEPTH": ({".claude/settings.json": '{"a": %s}' % ("[" * 150 + "]" * 150)}, {}),
    "CODE_LINE": ({**hook("node a.js"), "a.js": "x = [0, require(process.env.X)];\n"}, {}),
    "CHOICES": (hook("A=1; A=2; node ./$A.js"), {}),
}
PRINTED = {"LINES_SHOWN", "EVIDENCE"}     # these shorten what is printed, never what is looked at


class EveryLimitReports(unittest.TestCase):
    def test_each_limit_has_a_case(self):
        self.assertEqual(set(HITS) | PRINTED, set(limits.LIMITS))
        self.assertEqual(set(HITS), set(MISSES))

    def test_hitting_a_limit_is_listed(self):
        for name, make in HITS.items():
            limit = limits.LIMITS[name]
            with self.subTest(name):
                rep = report(*make(limit.value))
                self.assertIn(limit.what % limit.value, [g["what"] for g in rep.gaps])
                self.assertIn(limit.what % limit.value, " ".join(cli.render_text(rep, False, 1000).split()))
                rep = report(*MISSES[name])
                self.assertNotIn(limit.what % limit.value, [g["what"] for g in rep.gaps])

    def test_a_limit_on_the_way_of_something_that_runs_gives_exit_2(self):
        for name in ("GIT_DEPTH", "NESTING", "JSON_DEPTH", "CODE_LINE", "CHOICES", "FILE_BYTES", "FOLDER_DEPTH"):
            with self.subTest(name):
                self.assertEqual(report(*HITS[name](limits.LIMITS[name].value)).exit_code(), 2)

    def test_a_smaller_file_limit_is_listed_too(self):
        rep = report({"a.js": "x\n" * 2000}, max_bytes=1000)
        self.assertEqual([(g["path"], g["what"]) for g in rep.gaps], [("a.js", "only the first 1000 bytes of this file were read")])

    def test_shortened_text_says_so(self):
        n = limits.EVIDENCE.value + 50
        rep = report(hook("echo " + "word " * n))
        self.assertRegex(rep.starts[0]["command"], r"\.\.\. \(\d+ more characters\)$")
        rep = report({"a.js": "eval(x);\n" * (limits.LINES_SHOWN.value + 3)})
        self.assertIn("and 3 more (all in --json)", " ".join(cli.render_text(rep, False).split()))
        self.assertEqual(rep.marks[0]["lines"], list(range(1, limits.LINES_SHOWN.value + 4)))


# Functions and names that may hold a number of their own, because no code goes unread through it.
FUNCTIONS = {
    "excerpt": "where a shown line starts",
    "content_matches": "the first bytes tell a file's type", "_describe_start": "the same",
    "_json_int": "how a long number is kept, not whether",
}
NAMES = {"TIME_LIMIT": "ends the scan with exit code 3", "MEMORY_LIMIT": "the same",
         "GIT_BINARY_WINDOW": "the bytes that git too looks at to call a file binary"}
SMALL = 20      # below this a number is a piece of syntax: two characters of an operator, the start of a magic number


def limits_in(source):
    """Numbers that look like a limit: a slice up to one, a comparison of a length with one, islice, or a constant."""
    found = []

    def number(node):
        try:
            value = ast.literal_eval(node) if not isinstance(node, ast.BinOp) else eval(  # noqa: S307 - own source
                compile(ast.Expression(node), "x", "eval"), {"__builtins__": {}})
        except Exception:  # noqa: BLE001 - not a number
            return False
        return isinstance(value, (int, float)) and not isinstance(value, bool) and value >= SMALL

    tree = ast.parse(source)
    for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name not in FUNCTIONS]:
        for n in ast.walk(fn):
            if isinstance(n, ast.Slice) and n.upper is not None and number(n.upper):
                found.append("%s: a slice up to %s" % (fn.name, ast.unparse(n.upper)))
            elif isinstance(n, ast.Compare) and any(map(number, n.comparators + [n.left])) and "len(" in ast.unparse(n):
                found.append("%s: %s" % (fn.name, ast.unparse(n)))
            elif isinstance(n, ast.Call) and "islice" in ast.unparse(n.func):
                found.append("%s: islice" % fn.name)
    for n in tree.body:
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None and number(n.value):
            name = ast.unparse(n.targets[0] if isinstance(n, ast.Assign) else n.target)
            found += [] if name in NAMES else ["%s is a number" % name]
    return sorted(set(found))


class NoLimitElsewhere(unittest.TestCase):
    def test_no_module_has_a_limit_of_its_own(self):
        for name in sorted(os.listdir(HERE)):
            if name.endswith(".py") and name != "limits.py":
                with self.subTest(name), open(os.path.join(HERE, name), encoding="utf-8") as f:
                    self.assertEqual(limits_in(f.read()), [])

    def test_the_check_sees_a_limit(self):
        for source in ("def f(x):\n    return x[:500]\n", "def f(x):\n    if len(x) > 4000: return\n", "MAX = 300\n",
                       "MAX: int = 2 << 20\n", "def f(x):\n    return list(islice(x, 9))\n"):
            self.assertEqual(len(limits_in(source)), 1, source)

    def test_no_reader_pattern_stops_counting(self):
        """``{1,99}`` in a pattern is a limit too. Only the patterns that hide secrets have such bounds."""
        for module in (reach, scanner, table):
            for name, value in vars(module).items():
                self.assertFalse(isinstance(value, list) and re.search(r"\{\d*,\d\d", str(value)) and "SECRET" not in name, name)
                if isinstance(value, re.Pattern) and not re.match(r"_(?:\w+_WORD|SECRET|BARE_VALUE)", name):
                    text = value.pattern if isinstance(value.pattern, str) else value.pattern.decode("latin-1")
                    self.assertEqual([b for b in re.findall(r"\{\d*,(\d+)\}", text) if int(b) >= 21], [], name)

    def test_only_the_helpers_use_a_limit(self):
        """A limit's value goes through over(), cut() or shown(), which all report."""
        for module in (reach, scanner, cli):
            with open(module.__file__, encoding="utf-8") as f:
                uses = re.findall(r"^.*\b(?:%s)\.value\b.*$" % "|".join(limits.LIMITS), f.read(), re.M)
            for line in uses:
                self.assertRegex(line, r"EVIDENCE\.value|JSON_DEPTH\.value|max_bytes|if depth > NESTING\.value:$", line)

    def test_toml_nested_too_deep_is_listed(self):
        """The TOML reader has no report at hand. It stops, and its caller lists the file."""
        deep = limits.NESTING.value + 5
        rep = report({".codex/config.toml": "a = " + "[" * deep + "]" * deep + "\n"})
        self.assertEqual([(g["path"], g["runs"]) for g in rep.gaps], [(".codex/config.toml", True)])


if __name__ == "__main__":
    unittest.main()

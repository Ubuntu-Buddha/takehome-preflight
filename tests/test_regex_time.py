"""Every regular expression in the scanner and its readers runs in linear time on hostile input.

Run with: python3 -m unittest -v

A scanner reads files written by an attacker, so one pattern that backtracks
(quadratic or worse) lets a crafted file stall it. Python can't interrupt a running
regex, so each check runs in a child process that reports as it goes; the parent kills
the child when one check overruns and records that check as a failure.

The patterns are found by walking the module (including lists, tuples and dicts of
patterns), not listed by hand, so a new pattern is covered without editing this file.
A second test makes sure no pattern hides inside a function body.
"""
import ast
import json
import os
import queue
import re
import subprocess
import sys
import threading
import unittest

from .view import SLOW

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MODULES = {"scanner": 100, "reach": 30, "table": 40}    # and the fewest patterns each should have
BUDGET = 2.0 * SLOW          # seconds per (pattern, input) check
STARTUP = 30.0        # seconds for the child to import the scanner and build its inputs

CHILD = r'''
import json, re, sys, time
sys.path.insert(0, sys.argv[1])
import importlib
scanner = importlib.import_module('takehome_preflight.' + sys.argv[3])

def found(obj, path, out, depth=0):
    if isinstance(obj, re.Pattern):
        out.append((path, obj))
    elif depth < 3 and isinstance(obj, (list, tuple)):
        for i, x in enumerate(obj):
            found(x, "%s[%d]" % (path, i), out, depth + 1)
    elif depth < 3 and isinstance(obj, dict):
        for k, x in obj.items():
            found(x, "%s[%r]" % (path, k), out, depth + 1)

patterns = []
source = open(scanner.__file__, encoding="utf-8").read()

def anchored(name):
    """Whether the module only ever asks if the text at one given place matches: no search, so no restarts."""
    uses = re.findall(r"(?<![\w.])%s\b(?:\[[^\]\n]*\])?(?:\.(\w+)\()?" % re.escape(re.split(r"[\[.]", name)[0]), source)
    return sorted(set(uses[1:])) in (["match"], ["fullmatch"], ["fullmatch", "match"]) and uses[0] == ""

for name in sorted(vars(scanner)):
    found(getattr(scanner, name), name, patterns)
if sys.argv[3] == "scanner":
    patterns.append(("_hidden_re()", scanner._hidden_re()))

def tokens(p):
    """Literal pieces of the pattern: words, and the punctuation it looks for."""
    src = p.pattern if isinstance(p.pattern, str) else p.pattern.decode("latin-1")
    words = re.findall(r"[A-Za-z_][A-Za-z0-9_-]+", src)
    puncts = re.findall(r"\\([^A-Za-z0-9])|([^\\\w\s()\[\]{}?*+|^$.])", src)
    return sorted(set(words + [a or b for a, b in puncts])) or ["x"]

def inputs(p):
    toks = tokens(p)
    joined = " ".join(toks) + " "
    glued = "".join(toks)
    yield "blank lines", "\n" * 2_000_000
    yield "spaces", " " * 1_000_000
    yield "tabs and NBSP", "\t\u00a0" * 500_000
    yield "tokens spaced", (joined * (400_000 // len(joined) + 1))[:400_000]
    yield "tokens glued", (glued * (400_000 // len(glued) + 1))[:400_000]
    yield "tokens then blanks", "".join(t + " " * 200 for t in toks) * (400_000 // (201 * len(toks)) + 1)
    yield "tokens per line", "\n".join(toks * (400_000 // (len(glued) + len(toks)) + 1))
    yield "near-miss runs", ("A" * 299 + "!" + "0" * 399 + "!" + "\\x41" * 59 + "!") * 400
    yield "word run", "a" * 1_000_000
    yield "quotes", '"' * 400_000
    yield "open tags", "<configuration " * 27_000
    # A run with one wrong character after it: what makes fullmatch and anchored tails retry.
    for label, run in (("blanks", " "), ("tabs", "\t"), ("dashes", "-"), ("backslashes", "\\"), ("backticks", "`"),
                       ("digits", "1"), ("letters", "a"), ("assignments", "A=1 "), ("options", "-E ")):
        yield label + " then x", run * (40_000 // len(run)) + "\nx"
    # A long run of each character the pattern is written with, and of each digit, which it may
    # only name as a class.
    src = p.pattern if isinstance(p.pattern, str) else p.pattern.decode("latin-1")
    for c in sorted(set(src + "0123456789")):
        yield "run of %r then x" % c, c * 120_000 + "x"
    for t in toks:
        yield "quote and run of " + t, '"' + t * (80_000 // len(t))

start = int(sys.argv[2])
checks = [(i, name, label) for i, (name, p) in enumerate(patterns) for label, _ in inputs(p)]
print(json.dumps({"total": len(checks), "patterns": len(patterns)}), flush=True)
k = 0
for i, (name, p) in enumerate(patterns):
    for label, s in inputs(p):
        if k >= start:
            data = s if isinstance(p.pattern, str) else s.encode("utf-8")
            print(json.dumps({"start": k, "name": name, "input": label}), flush=True)
            t = time.monotonic()
            for _ in p.finditer(data) if not anchored(name) else ():   # what search, sub and split do too
                pass
            p.match(data)
            p.fullmatch(data)
            print(json.dumps({"done": k, "secs": time.monotonic() - t}), flush=True)
        k += 1
print(json.dumps({"end": True}), flush=True)
'''


def _reader(proc, q):
    for line in proc.stdout:
        q.put(line)
    q.put(None)


class LinearRegexes(unittest.TestCase):
    def test_scanner(self):
        self.check("scanner")

    def test_reach(self):
        self.check("reach")

    def test_table(self):
        self.check("table")

    def check(self, module):
        slow, start, total, ran, patterns = [], 0, None, 0, 0
        while total is None or start < total:
            proc = subprocess.Popen([sys.executable, "-c", CHILD, ROOT, str(start), module],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            q = queue.Queue()
            threading.Thread(target=_reader, args=(proc, q), daemon=True).start()
            current, timeout = None, STARTUP
            try:
                while True:
                    try:
                        line = q.get(timeout=timeout)
                    except queue.Empty:
                        proc.kill()
                        if current is None:
                            self.fail("child process stalled before its first check")
                        slow.append("%s on %s: over %.0f s (killed)" % (
                            current["name"], current["input"], timeout))
                        start = current["start"] + 1
                        break
                    if line is None:
                        err = proc.stderr.read()
                        self.assertEqual(proc.wait(), 0, err)
                        start = total
                        break
                    msg = json.loads(line)
                    if "total" in msg:
                        total, patterns = msg["total"], msg["patterns"]
                    elif "start" in msg:
                        current, timeout = msg, BUDGET * 4
                    elif "done" in msg:
                        ran += 1
                        if msg["secs"] > BUDGET:
                            slow.append("%s on %s: %.2f s" % (current["name"], current["input"], msg["secs"]))
                    elif msg.get("end"):
                        timeout = STARTUP
            finally:
                proc.kill()
                proc.wait()
                proc.stdout.close()
                proc.stderr.close()
        # The patterns are discovered, so their number only grows as rules are added. This
        # floor catches a discovery that silently stops finding them.
        self.assertGreaterEqual(patterns, MODULES[module])
        self.assertGreater(total, patterns)   # several hostile inputs per pattern
        self.assertEqual(slow, [])


class NoHiddenPatterns(unittest.TestCase):
    """Patterns built inside functions would escape the timing test above."""

    ALLOWED = {"_hidden_re"}   # builds its character class once, from the shared hidden set
    RE_CALLS = {"compile", "search", "match", "fullmatch", "finditer", "findall", "sub", "subn", "split"}

    def test_no_regex_is_compiled_inside_a_function(self):
        bad = []
        functions = []
        for name in MODULES:
            with open(os.path.join(ROOT, "takehome_preflight", name + ".py"), encoding="utf-8") as fh:
                functions.extend(ast.walk(ast.parse(fh.read())))
        for fn in functions:
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or fn.name in self.ALLOWED:
                continue
            for node in ast.walk(fn):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name) and node.func.value.id == "re"
                        and node.func.attr in self.RE_CALLS):
                    bad.append("%s line %d: re.%s" % (fn.name, node.lineno, node.func.attr))
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()

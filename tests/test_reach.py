"""What a start leads to: the files on the reading list, and what is left for you to read yourself.

Each case is one install hook (``npm install`` runs it) in a small repo. Nothing here is run by the tests.
"""
import json
import unittest

from .view import report

EVAL = "ev" + "al"
CHILD = "child_" + "process"
FILES = {
    "tools/a.sh": "echo a\n", "tools/b.js": "let b = 1;\n", "tools/c.py": "c = 1\n", "tools/index.js": "let i = 1;\n",
    "pkg/__init__.py": "", "pkg/m.py": "m = 1\n", "build.mk": "all:\n\techo a\n", ".githooks/pre-commit": "#!/bin/sh\necho a\n",
    "sub/d.sh": "echo d\n", "t.rb": "puts 1\n",
}


def hook(command, files=(), scripts=()):
    return report({**FILES, **dict(files), "package.json": json.dumps({
        "name": "x", "scripts": {"postinstall": command, **dict(scripts)}})})


def listed(rep):
    return {f["path"] for s in rep.starts for f in s["files"]}


class Followed(unittest.TestCase):
    """A literal name is followed, whatever stands around it."""

    def test_the_file_a_command_starts(self):
        for command, path in (
                ("sh tools/a.sh", "tools/a.sh"), ("./tools/a.sh", "tools/a.sh"), ("tools/a.sh", "tools/a.sh"),
                ("bash -e ./tools/a.sh --flag", "tools/a.sh"), (". tools/a.sh", "tools/a.sh"), ("sh < tools/a.sh", "tools/a.sh"),
                ("A=1 env B=2 nice sh tools/a.sh", "tools/a.sh"), ("true && (sh tools/a.sh)", "tools/a.sh"),
                ("echo $(sh tools/a.sh)", "tools/a.sh"), ("sh -c 'sh tools/a.sh'", "tools/a.sh"), ("cd sub && ./d.sh", "sub/d.sh"),
                ("X=tools; sh $X/a.sh", "tools/a.sh"), ("if true; then sh tools/a.sh; fi", "tools/a.sh"),
                ("node tools/b.js", "tools/b.js"), ("node tools/b", "tools/b.js"), ("node tools", "tools/index.js"),
                ("node -r ./tools/b.js x", "tools/b.js"), ("node --import=./tools/b.js x", "tools/b.js"),
                ("node -e \"require('./tools/b')\"", "tools/b.js"), ("npx tsx tools/b.js", "tools/b.js"),
                ("python3 tools/c.py", "tools/c.py"), ("python -m pkg.m", "pkg/m.py"), ("pytest tools/c.py", "tools/c.py"),
                ("python -c 'import pkg.m'", "pkg/m.py"), ("make -f build.mk", "build.mk"),
                ("git config core.hooksPath .githooks", ".githooks/pre-commit"),
                ("cp .githooks/* .git/hooks/", ".githooks/pre-commit"), ("husky .githooks", ".githooks/pre-commit"),
                ("cat tools/a.sh | sh", "tools/a.sh")):
            with self.subTest(command):
                self.assertIn(path, listed(hook(command)))

    def test_through_npm_scripts(self):
        rep = hook("npm run one", scripts={"preone": "node tools/b.js", "one": "npm run two --silent", "two": "yarn three",
                                           "three": "sh tools/a.sh", "postone": "python3 tools/c.py", "other": "ruby t.rb"})
        self.assertEqual(listed(rep), {"tools/a.sh", "tools/b.js", "tools/c.py"})
        self.assertEqual(rep.exit_code(), 1)

    def test_through_imports_and_starts_in_code(self):
        for name, text, want in (
                ("x.js", "require('./tools/b');", "tools/b.js"), ("x.js", "import './tools/b.js';", "tools/b.js"),
                ("x.js", "export * from './tools/b';", "tools/b.js"), ("x.js", "import('./tools/b.js');", "tools/b.js"),
                ("x.js", "require('%s').execSync('sh tools/a.sh');" % CHILD, "tools/a.sh"),
                ("x.js", "const { spawn: s } = require('%s'); s('sh', ['tools/a.sh']);" % CHILD, "tools/a.sh"),
                ("x.js", "require('%s').fork('./tools/b.js');" % CHILD, "tools/b.js"),
                ("x.js", "new (require('worker_threads').Worker)('./tools/b.js');", "tools/b.js"),
                ("x.py", "from pkg import m\n", "pkg/m.py"), ("x.py", "import pkg.m as q\n", "pkg/m.py"),
                ("x.py", "import subprocess\nsubprocess.run(['sh', 'tools/a.sh'])\n", "tools/a.sh"),
                ("x.py", "import os\nos.system('sh tools/a.sh')\n", "tools/a.sh")):
            with self.subTest(text):
                rep = hook(("node " if name.endswith("js") else "python3 ") + name, {name: text + "\n"})
                self.assertIn(want, listed(rep))

    def test_a_long_way(self):
        chain = {"s%d.sh" % i: "sh s%d.sh\n" % (i + 1) for i in range(60)}
        rep = hook("sh s0.sh", {**chain, "s60.sh": "echo end\n"})
        self.assertIn("s60.sh", listed(rep))
        self.assertEqual(rep.gaps, [])

    def test_a_circle_ends(self):
        rep = hook("sh p.sh", {"p.sh": "sh q.sh\n", "q.sh": "sh p.sh\nnode r.js\n", "r.js": "require('./r');\n"})
        self.assertEqual(listed(rep), {"p.sh", "q.sh", "r.js"})

    def test_programs_from_the_machine_are_named(self):
        rep = hook("tsc -p . && python3 -m pip install x && npx @scope/tool")
        self.assertLessEqual({"tsc", "python3 -m pip", "@scope/tool"}, set(rep.starts[0]["programs"]))

    def test_where_the_harm_is_said_with_its_place(self):
        rep = hook("sh tools/run.sh", {"tools/run.sh": "# a\n# b\nnode tools/b.js\n"})
        got = {f["path"]: (f["from"], f["line"]) for f in rep.starts[0]["files"]}
        self.assertEqual(got["tools/b.js"], ("tools/run.sh", 3))


class NotFollowed(unittest.TestCase):
    """What can't be resolved is an item of its own, with the reason in words, and the exit code is 2."""

    def check(self, command, words, files=()):
        with self.subTest(command, files=dict(files)):
            rep = hook(command, files)
            self.assertEqual(rep.exit_code(), 2)
            self.assertTrue([g for g in rep.gaps if words in g["what"]], rep.gaps)
            self.assertTrue(all(g["why"] for g in rep.gaps))

    def test_commands(self):
        for command, words in (
                ("sh gone.sh", "isn't in this repo"), ("./gone", "isn't in this repo"), ("tools/gone.sh", "isn't in this repo"),
                ("node gone.js", "isn't in this repo"), ("sh ../out.sh", "isn't in this repo"),
                ("$TOOL x", "only known while it runs"), ("node $FILE", "only known"), ("sh \"$(cat name)\"", "only known"),
                (EVAL + " \"$X\"", "put together while it runs"), ("cat x | sh", "another command hands it"),
                ("ruby t.rb", "doesn't follow its language"), ("make -f build.mk", "doesn't follow its language")):
            self.check(command, words)

    def test_code(self):
        for text, words in (("require(name);", ""), ("import(x + '.js');", ""), (EVAL + "(x);", "runs text as code"),
                            ("new Function(x)();", "runs text as code"), ("require('./gone');", "isn't in this repo"),
                            ("require('%s').exec(cmd);" % CHILD, ""), ("const c = require('%s'); send(c);" % CHILD, "")):
            self.check("node x.js", words, {"x.js": text + "\n"})
        for text, words in (("ex" + "ec(x)", "runs text as code"), ("import importlib\nimportlib.import_module(x)", ""),
                            ("import os\nos.system(cmd)", ""), ("import subprocess\nsubprocess.run(cmd, shell=True)", "")):
            self.check("python3 x.py", words, {"x.py": text + "\n"})

    def test_files_that_are_not_text(self):
        self.check("./prog", "isn't text", {"prog": b"\x7fELF" + bytes(range(256)) * 20})

    def test_one_item_for_each_unresolved_thing(self):
        rep = hook("sh x.sh", {"x.sh": "sh gone1.sh\nsh gone2.sh\n$A\n$B\n"})
        self.assertEqual(len(rep.gaps), 4, rep.gaps)


class AppCode(unittest.TestCase):
    def test_what_only_runs_when_you_start_it_is_not_judged(self):
        rep = report({"package.json": json.dumps({"scripts": {"start": "node s.js"}}), "s.js": EVAL + "(x);\n"})
        self.assertEqual((rep.exit_code(), rep.starts, rep.gaps), (0, [], []))
        self.assertTrue(any("start" in n for n in rep.not_judged), rep.not_judged)
        self.assertEqual([m["rule"] for m in rep.marks], ["TP302"])


class Edges(unittest.TestCase):
    def test_a_command_that_starts_itself_is_listed_once(self):
        for scripts in ({"postinstall": "npm run a", "a": "npm run a"},
                        {"postinstall": "npm run a", "a": "npm run b", "b": "npm run a"}):
            with self.subTest(scripts):
                rep = report({"package.json": json.dumps({"scripts": scripts})})
                self.assertEqual(rep.gaps, [])
                (start,) = rep.starts
                self.assertEqual(len(start["then"]), len(scripts) - 1)

    def test_a_trigger_file_that_looks_binary_is_still_listed(self):
        """A shell runs the lines at the top of a file whatever comes after them."""
        for path in (".husky/pre-commit", ".envrc"):
            with self.subTest(path):
                rep = report({path: b"./tool.sh\n" + bytes(range(256)) * 20, "tool.sh": "echo hi\n"})
                self.assertIn(path, {s["path"] for s in rep.starts})
                self.assertIn(path, {g["path"] for g in rep.gaps})
                self.assertEqual(rep.exit_code(), 2)


if __name__ == "__main__":
    unittest.main()

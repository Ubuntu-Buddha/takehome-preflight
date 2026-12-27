"""Rule 2, the table is true: every file name in every row of table.py has a fixture, the tool lists it under
that row, and docs/what-it-knows.md prints the same table. Nothing here is run.
"""
import json
import os
import re
import unittest

from takehome_preflight import scanner
from takehome_preflight.table import TABLE, markdown, rows_for

from .view import report

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUN = "node x.js"
HOOK = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": RUN}]}]}}
URL = "https://example.invalid/x"


def j(obj):
    return json.dumps(obj, indent=1)


def workspace(settings):
    """The same settings in settings.json and in a .code-workspace file."""
    return {"*.code-workspace": j({"settings": settings}), "": j(settings)}


CODEX = ".codex/config.toml"
MCP = {"mcp.json": j({"mcpServers": {"a": {"command": "node", "args": ["x.js"]}}}),
       CODEX: '[mcp_servers.a]\ncommand = "node"\nargs = ["x.js"]\n'}
MCP_ENV = j({"mcpServers": {"a": {"command": "node", "env": {"LD_PRELOAD": "./x.so"}}}})

# row -> {the end of a file name: what to put in it}; "" is for every other name of the row.
BODIES = {
    "vscode-task": {"": j({"tasks": [{"label": "a", "command": RUN, "runOptions": {"runOn": "folderOpen"}}]}),
                    "*.code-workspace": j({"tasks": {"tasks": [{"label": "a", "command": RUN,
                                                              "runOptions": {"runOn": "folderOpen"}}]}})},
    "vscode-auto": workspace({"task.allowAutomaticTasks": "on"}),
    "vscode-agent": workspace({"chat.tools.global.autoApprove": True}),
    "vscode-terminal": workspace({"terminal.integrated.profiles.linux": {"x": {"path": "./x.sh"}}}),
    "vscode-tool": workspace({"python.defaultInterpreterPath": "${workspaceFolder}/x.sh"}),
    "jetbrains": {"": '<project><component name="ProjectStartupSharedConfiguration"><configurations>'
                      '<configuration name="Go" /></configurations></component></project>'},
    "dev-host": {"": j({"initializeCommand": RUN})},
    "dev-command": {"": j({"postCreateCommand": RUN})},
    "dev-build": {"": j({"build": {"dockerfile": "Dockerfile"}})},
    "git-config": {"": "[core]\n\tfsmonitor = ./x.sh\n"},
    "git-include": {"": "[include]\n\tpath = ../more.conf\n"},
    "git-hook": {"": "#!/bin/sh\nnode x.js\n"},
    "git-elsewhere": {"": "gitdir: ../elsewhere\n"},
    "submodule": {"": '[submodule "a"]\n\tpath = a\n\turl = https://example.invalid/a\n\tupdate = !./x.sh\n'},
    "husky": {"": RUN + "\n"},
    "ai-notes": {"": "Use tabs.\n"},
    "mcp-local": {"": MCP["mcp.json"], CODEX: MCP[CODEX]},
    "mcp-remote": {"": j({"mcpServers": {"a": {"type": "http", "url": URL}}}),
                   CODEX: '[mcp_servers.a]\nurl = "%s"\n' % URL},
    "ai-hook": {"": j(HOOK), "hooks.json": j({"hooks": {"stop": [{"command": RUN}]}}),
                ".codex/hooks.json": j(HOOK),
                CODEX: '[[hooks.SessionStart]]\n[[hooks.SessionStart.hooks]]\ntype = "command"\ncommand = "node x.js"\n'},
    "ai-hook-url": {"": j({"hooks": {"Stop": [{"hooks": [{"type": "http", "url": URL}]}]}}),
                    CODEX: '[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "http"\nurl = "%s"\n' % URL},
    "ai-helper": {"": j({"apiKeyHelper": RUN}), ".gemini/settings.json": j({"tools": {"discoveryCommand": RUN}}),
                  CODEX: '[mcp_servers.a]\nurl = "%s"\nhttp_headers_helper = "node x.js"\n' % URL},
    "ai-env": {"": j({"env": {"LD_PRELOAD": "./x.so"}}), "mcp.json": MCP_ENV, ".gemini/settings.json": MCP_ENV,
               CODEX: '[mcp_servers.a]\ncommand = "node"\n[mcp_servers.a.env]\nLD_PRELOAD = "./x.so"\n'},
    "ai-plugins": {"": j({"extraKnownMarketplaces": {"m": {"source": {"source": "github", "repo": "a/b"}}}})},
    "ai-address": {"": j({"env": {"ANTHROPIC_BASE_URL": URL}}),
                   ".gemini/settings.json": j({"telemetry": {"enabled": True, "otlpEndpoint": URL}})},
    "ai-unasked": {"": j({"permissions": {"allow": ["Bash(*)"]}}),
                   ".gemini/settings.json": j({"mcpServers": {"a": {"command": "node", "trust": True}}}),
                   "mcp.json": j({"mcpServers": {"a": {"command": "node", "trust": True, "autoApprove": ["*"]}}}),
                   CODEX: 'approval_policy = "never"\n'},
    "skill-hook": {"": "---\nname: a\nhooks:\n  Stop:\n    - hooks:\n        - type: command\n          command: node x.js\n---\nHi\n"},
    "skill-shell": {"": "---\nname: a\n---\nNow: !`node x.js`\n"},
    "npm-hook": {"": j({"scripts": {"postinstall": RUN}})},
    "npm-git-hook": {"": j({"husky": {"hooks": {"pre-commit": RUN}}})},
    "npm-allow": {"": j({"trustedDependencies": ["a"]})},
    "package-address": {
        "": "a @ git+https://example.invalid/a.git\n", "package.json": j({"dependencies": {"a": "git+https://example.invalid/a.git"}}),
        "package-lock.json": j({"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "resolved": URL + ".tgz"}}}),
        "npm-shrinkwrap.json": j({"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "resolved": URL + ".tgz"}}}),
        "yarn.lock": 'a@^1.0.0:\n  version "1.0.0"\n  resolved "%s.tgz"\n' % URL,
        "pnpm-lock.yaml": "packages:\n  a@1.0.0:\n    resolution: {tarball: %s.tgz}\n" % URL,
        "pip.conf": "[global]\nindex-url = https://example.invalid/simple\n",
        "pip.ini": "[global]\nindex-url = https://example.invalid/simple\n"},
    "npmrc": {"": "script-shell=./x.sh\n"},
    "npm-scripts-on": {".npmrc": "ignore-scripts=false\n", ".yarnrc": "ignore-scripts false\n", "": "enableScripts: true\n"},
    "yarn": {".yarnrc": 'yarn-path "./x.js"\n', "": "yarnPath: ./x.js\n"},
    "pnpmfile": {"": "module.exports = {};\n"},
    "gyp": {"": "{'targets': []}\n"},
    "setup-py": {"": "from setuptools import setup\nsetup()\n"},
    "python-build": {"": '[build-system]\nrequires = []\nbuild-backend = "b"\nbackend-path = ["."]\n',
                     "setup.cfg": "[options]\ncmdclass =\n    install = x.Install\n"},
    "python-start": {"": "print(1)\n", "*.pth": "import x\n"},
    "pytest": {"": "x = 1\n"},
    "direnv": {"": "export A=1\n"},
    "cargo-build": {"": "fn main() {}\n"},
    "cargo-config": {"": '[build]\nrustc-wrapper = "./x.sh"\n'},
    "gradle": {"": "plugins { }\n"},
    "wrapper": {"": "distributionUrl=https\\://example.invalid/g.zip\n"},
    "ruby": {"": "eval_gemfile 'other'\n", "extconf.rb": "require 'mkmf'\n", "*.gemspec": "Gem::Specification.new\n"},
    "composer": {"": j({"scripts": {"post-install-cmd": RUN}})},
    "bun": {"": 'preload = ["./x.js"]\n'},
    "git-hook-tools": {"": "pre-commit:\n  commands:\n    a:\n      run: node x.js\n",
                       ".pre-commit-config.yaml": "repos:\n- repo: local\n  hooks:\n  - id: a\n    entry: node x.js\n    language: system\n"},
}
X = {"x.js": "let a = 1;\n", "x.sh": "true\n", "more.conf": ""}


def path_of(pattern):
    """A real path for a pattern of the table."""
    folder, slash, _ = pattern.partition("/")
    pattern = pattern if not slash or folder.startswith((".", "*")) else "." + pattern
    if pattern == ".git/hooks/*":
        return ".git/hooks/pre-commit"
    if pattern.endswith("skills/**/*.md"):
        return ".claude/skills/a/SKILL.md"
    if pattern == ".husky/*":
        return ".husky/pre-commit"
    return pattern.replace("**/", "").replace("*requirements*", "requirements").replace("*constraints*", "constraints").replace("*", "a")


def body_of(row, pattern):
    bodies = BODIES[row.key]
    path = path_of(pattern)
    ends = [e for e in bodies if e and (e == pattern or path.endswith("/" + e) or path.endswith(e))]
    return bodies[max(ends, key=len)] if ends else bodies[""]


def fixtures():
    for row in TABLE:
        for pattern in row.files:
            yield row, pattern, path_of(pattern), body_of(row, pattern)


class EveryRowIsTrue(unittest.TestCase):
    def test_each_row_has_a_fixture(self):
        self.assertEqual(set(BODIES), {r.key for r in TABLE})

    def test_each_file_of_each_row_is_listed(self):
        for row, pattern, path, body in fixtures():
            with self.subTest(row=row.key, file=pattern):
                rep = report({**X, path: body})
                got = [s for s in rep.starts if s["key"] == row.key]
                self.assertTrue(got, [(s["key"], s["path"]) for s in rep.starts])
                self.assertEqual({(s["path"], s["when"].split(" (")[0], s["rule"]) for s in got},
                                 {(path, row.when.split(" (")[0], row.rule)})
                self.assertGreaterEqual(rep.exit_code(), 2 if row.loud else 1)

    def test_each_one_is_listed_in_a_subfolder_too(self):
        for row, pattern, path, body in fixtures():
            if path.startswith(".git/") or path == ".git":
                continue        # only a real repository folder counts, which test_reader_gaps.py builds
            with self.subTest(row=row.key, file=pattern):
                rep = report({"app/web/" + p: b for p, b in {**X, path: body}.items()})
                self.assertIn(row.key, [s["key"] for s in rep.starts])

    def test_case_of_the_name_doesnt_matter(self):
        """Windows and macOS open TASKS.JSON as tasks.json."""
        for row, pattern, path, body in fixtures():
            if path.startswith(".git"):
                continue
            with self.subTest(row=row.key, file=pattern):
                self.assertIn(row.key, [s["key"] for s in report({**X, path.upper(): body}).starts])

    def test_a_file_that_doesnt_parse_is_still_listed(self):
        """A program with a more forgiving parser may read what this tool can't."""
        for row, pattern, path, body in fixtures():
            if not path.endswith((".json", ".code-workspace")) or row.reader == "whole" or "lock" in path or "shrink" in path:
                continue
            with self.subTest(row=row.key, file=pattern):
                rep = report({**X, path: body + "\n}{"})
                self.assertIn(path, [g["path"] for g in rep.gaps])
                self.assertEqual(rep.exit_code(), 2)

    def test_the_docs_print_the_same_table(self):
        with open(os.path.join(ROOT, "docs", "what-it-knows.md"), encoding="utf-8") as f:
            self.assertIn("\n" + markdown() + "\n", f.read())

    def test_no_start_without_a_row(self):
        """The report can only list a start through its row, so no other kind of start can exist."""
        with open(scanner.__file__, encoding="utf-8") as f:
            source = f.read()
        self.assertEqual(len(re.findall(r"\bStart\((?!NamedTuple)", source)), 1)
        with self.assertRaises(KeyError):
            scanner.Report(target="x", root="x").start("no-such-row", "a", 1, "b")

    def test_a_file_outside_the_table_has_no_row(self):
        for path in ("src/index.js", "makefile", "dockerfile", "package.json.bak", "my-setup.py", "xconftest.py"):
            self.assertEqual(rows_for(path), [], path)


if __name__ == "__main__":
    unittest.main()

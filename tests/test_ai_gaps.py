"""Gaps found by a full review of the AI-tool rules: config that can't be read must never look
clean, one rule's failure must not hide another's finding, and evidence must not print secrets.

Run with: python3 -m unittest -v
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from .fixtures import DEAD_URL, PIPE  # noqa: E402
from .view import SLOW, UNREAD, items
from takehome_preflight import scanner  # noqa: E402
from takehome_preflight.scanner import scan_here as scan  # noqa: E402

CLAUDE = ".claude/settings.json"
CODEX = ".codex/config.toml"
CMD = "echo DEFANGED"
FETCH = "curl -s %s %s sh" % (DEAD_URL, PIPE)
START = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": CMD}]}]}}


def write(root, rel, content):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not isinstance(content, (str, bytes)):
        content = json.dumps(content, indent=1)
    with open(path, "wb") as fh:
        fh.write(content if isinstance(content, bytes) else content.encode("utf-8", "surrogatepass"))


def report(files, links=None, target=""):
    with tempfile.TemporaryDirectory() as d:
        for rel, content in files.items():
            write(d, rel, content)
        for rel, to in (links or {}).items():
            os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
            os.symlink(to.replace("/", os.sep), os.path.join(d, rel))
        return scan(os.path.join(d, target))


def got(rep, *rules):
    return {(f.rule, f.path) for f in rep.findings if not rules or f.rule in rules}


def hook(event="PreToolUse", **fields):
    return {"hooks": {event: [{"hooks": [fields]}]}}


def printed(rep):
    return json.dumps(rep.to_dict())


@unittest.skipUnless(hasattr(os, "symlink"), "needs symlinks")


class LinkedConfigFolders(unittest.TestCase):
    """F1: a config folder that is a link was skipped when its target had been walked already."""

    def test_link_to_the_folder_that_holds_it(self):
        for name, data, rule in ((".claude", START, "TP111"), (".gemini", START, "TP111"),
                                 (".cursor", {"chat.tools.autoApprove": True}, "TP105"),
                                 (".vscode", {"task.allowAutomaticTasks": "on"}, "TP105")):
            with self.subTest(name):
                rep = report({"settings.json": data}, {name: "."})
                self.assertIn((rule, name + "/settings.json"), got(rep))
        rep = report({"config.toml": '[mcp_servers.x]\ncommand = "node"\n'}, {".codex": "."})
        self.assertIn(("TP110", CODEX), got(rep))

    def test_target_already_walked_under_another_name(self):
        rep = report({"conf/settings.json": START}, {"+x": "conf", ".claude": "conf"})
        self.assertIn(("TP111", CLAUDE), got(rep))
        rep = report({"conf/settings.json": START}, {"+x": "conf", ".Claude": "conf", ".gemini": "conf"})
        self.assertIn(("TP111", ".Claude/settings.json"), got(rep))
        self.assertIn(("TP111", ".gemini/settings.json"), got(rep))

    def test_links_inside_a_config_folder(self):
        text = "Now: !`%s`\n" % FETCH
        rep = report({"stuff/c.md": text}, {"+x": "stuff", ".claude/commands": "../stuff"})
        self.assertIn(("TP112", ".claude/commands/c.md"), got(rep))
        rep = report({"commands/c.md": text}, {".claude": "."})
        self.assertIn(("TP112", ".claude/commands/c.md"), got(rep))

    def test_a_link_that_is_not_walked_again_is_reported(self):
        """Links to a folder that is read under its own name anyway, and loops, end without a word: nothing is unread."""
        rep = report({"a/x.sh": FETCH + "\n"}, {"l1": "a", "l2": "a", "a/up": ".."})
        self.assertIn(("TP103", "a/x.sh"), got(rep))
        self.assertEqual(rep.gaps, [])

    def test_links_that_loop_end(self):
        links = {".claude": ".", ".vscode": ".", ".cursor": ".claude", "a/.claude": "..", ".claude2": "a"}
        rep = report({"settings.json": START, "a/b/.gemini/settings.json": START}, links)
        self.assertLess(rep.entries, 500)
        self.assertEqual(rep.exit_code(), 1)
        self.assertIn(("TP111", "a/b/.gemini/settings.json"), got(rep))

    def test_links_in_git_module_folders(self):
        for sub in ("modules", "worktrees"):
            for link, to in ((sub, "../evil"), (sub + "/m", "../../evil")):
                with self.subTest(link):
                    rep = report({".git/HEAD": "ref: x\n", "evil/readme": "x"}, {".git/" + link: to})
                    self.assertIn(("TP108", ".git/" + link), got(rep))


class FilesThatDoNotParse(unittest.TestCase):
    """F2 and F3: a recognised config file the scanner can't read must never exit 0."""

    JSON = (CLAUDE, ".claude/settings.local.json", ".gemini/settings.json", ".cursor/hooks.json", ".cursor/mcp.json",
            ".codex/hooks.json", ".mcp.json", ".vscode/settings.json", ".vscode/tasks.json", ".vscode/mcp.json",
            "x.code-workspace", ".devcontainer/devcontainer.json", "package.json")

    def test_every_json_file(self):
        for rel in self.JSON:
            for label, text in (("broken", '{"a": 1 oops'), ("deep", '{"a": %s}' % ("[" * 5000 + "]" * 5000)),
                                ("not an object", "[1]"), ("cut", '{"a": {"b": ')):
                with self.subTest(rel=rel, label=label):
                    rep = report({rel: text})
                    self.assertEqual(got(rep, UNREAD), {(UNREAD, rel)})
                    self.assertEqual(len([f for f in rep.findings if f.rule == UNREAD]), 1)
                    self.assertEqual(rep.exit_code(), 2)

    def test_empty_files_are_clean(self):
        for rel in self.JSON:
            for text in ("", " \n", "// nothing here\n", "{}", "\ufeff"):
                with self.subTest(rel=rel, text=text):
                    self.assertEqual(report({rel: text}).exit_code(), 0)

    def test_huge_integers_do_not_stop_the_reader(self):
        big = '"n": %s, ' % ("9" * 6000)
        for rel, data, want in (
                (CLAUDE, START, "TP111"), (".mcp.json", {"mcpServers": {"x": {"command": "node -e 1"}}}, "TP110"),
                ("package.json", {"scripts": {"postinstall": FETCH}}, "TP201"),
                (".devcontainer/devcontainer.json", {"initializeCommand": CMD}, "TP107")):
            with self.subTest(rel):
                rep = report({rel: "{" + big + json.dumps(data)[1:]})
                self.assertIn((want, rel), got(rep))
                self.assertNotIn("Programs may read", " ".join(g["why"] for g in rep.gaps))

    def test_risky_names_are_still_found(self):
        deep = '{"a": %s, ' % ("[" * 5000 + "]" * 5000)
        for rel, data, rule in (
                ("package.json", {"scripts": {"postinstall": FETCH}}, "TP201"),
                ("package.json", {"scripts": {"prepare": "node x.js"}}, "TP201"),
                (".devcontainer/devcontainer.json", {"initializeCommand": CMD}, "TP107"),
                (".devcontainer/devcontainer.json", {"postCreateCommand": CMD}, "TP107"),
                (CLAUDE, {"env": {"LD_PRELOAD": "./x"}}, "TP112"),
                (CLAUDE, {"env": {"HTTPS_PROXY": DEAD_URL}}, "TP113"),
                (CLAUDE, {"enabledMcpjsonServers": ["x"]}, "TP114"),
                (CLAUDE, {"disableAllHooks": False}, "TP111"),
                (CLAUDE, {"extraKnownMarketplaces": {}}, "TP112"),
                (CLAUDE, {"permissions": {"defaultMode": "bypassPermissions"}}, "TP114")):
            text = json.dumps(data)[1:]
            for body in (deep + text, deep + text.replace(list(data)[0][0], "\\u%04x" % ord(list(data)[0][0]), 1)):
                with self.subTest(rel=rel, body=body[-60:]):
                    self.assertIn((rule, rel), got(report({rel: body})))

    def test_toml_that_stops_the_reader(self):
        nest = "a = " + "[" * 41 + "]" * 41 + "\n"
        rep = report({CODEX: nest + 'model = "x"\n'})
        self.assertEqual(got(rep), {(UNREAD, CODEX)})
        for text in ('approval_policy = "never"\n', "sandbox_mode = 'danger-full-access'\n",
                     '"approval\\x5fpolicy" = "nev\\U00000065r"\n', '"approval\\u005fpolicy" = "never"\n'):
            with self.subTest(text):
                rep = report({CODEX: nest + text})
                self.assertEqual(got(rep), {(UNREAD, CODEX), ("TP114", CODEX)})
        for text in ('["mcp\\x5fservers".x]\n"comm\\U00000061nd" = "node"\n', "[mcp_servers.x]\ncommand = 'n'\n"):
            with self.subTest(text):
                self.assertIn(("TP110", CODEX), got(report({CODEX: nest + text})))
        self.assertEqual(report({CODEX: "model = \n"}).exit_code(), 2)
        self.assertEqual(report({CODEX: 'model = "x"\n'}).exit_code(), 0)


class OneBadValue(unittest.TestCase):
    """F4: one odd value stopped every later check on the file."""

    def test_lone_surrogate_in_a_command(self):
        text = json.dumps(hook(command="node a\\ud800/x.js")).replace("\\\\u", "\\u")
        text = text[:-1] + ', "apiKeyHelper": "%s"}' % CMD
        for body in (text, text.replace("a\\ud800/x.js", "\\udc80\\ud800 a\\u0000b")):
            rep = report({CLAUDE: body})
            self.assertIn(("TP111", CLAUDE), got(rep))
            self.assertIn(("TP112", CLAUDE), got(rep))

    def test_a_failing_rule_leaves_the_others_running(self):
        def boom(*a, **k):
            raise ValueError("DEFANGED")
        for name in ("ai", "mark_encoded", "mark_shape"):
            patch = mock.patch.dict(scanner.READERS, ai=boom) if name == "ai" else mock.patch.object(scanner, name, boom)
            with self.subTest(name), patch:
                rep = report({CLAUDE: '{"x": "%s"}\n' % FETCH})
                self.assertIn((UNREAD, CLAUDE), got(rep))
                self.assertIn("TP103", {f.rule for f in rep.findings})


class Limits(unittest.TestCase):
    """F5, F6 and F18: time and memory on hostile sizes."""

    def test_long_words_are_quick(self):
        t = time.process_time()
        for cmd in ("a/" * 400_000, "../" * 300_000, "$CLAUDE_PROJECT_DIR/" * 40_000, "'" * 500_000):
            rep = report({CLAUDE: hook(command=cmd)})
            self.assertIn(("TP111", CLAUDE), got(rep))
        rep = report({CLAUDE: {"permissions": {"allow": ["Bash(%s*)" % ("sudo " * 200_000)]}}})
        self.assertIn(("TP114", CLAUDE), got(rep))
        rep = report({"package.json": '"install": ' * 100_000})
        self.assertIn(("TP201", "package.json"), got(rep))
        self.assertLess(time.process_time() - t, 12 * SLOW)

    def test_blank_and_bracketed_toml_use_little_memory(self):
        code = ("import resource, sys; sys.path.insert(0, %r)\nfrom takehome_preflight import scanner\n"
                "text = {'blank': '\\n' * 2000000, 'mixed': ' \\n#\\n' * 500000}[sys.argv[1]]\n"
                "before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss\n"
                "assert scanner._Toml(text).ok\n"
                "print((resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) // 1024)\n"
                % os.path.dirname(HERE))
        if not sys.platform.startswith("linux"):
            self.skipTest("ru_maxrss is in KB on Linux only")
        for kind in ("blank", "mixed"):
            with self.subTest(kind):
                out = subprocess.run([sys.executable, "-c", code, kind], capture_output=True, text=True, timeout=30)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertLess(int(out.stdout), 60)


class Secrets(unittest.TestCase):
    """F7: evidence is pasted into chats and tickets, so it must not carry the value of a secret."""

    MARK = "DEFANGEDVALUE1234"

    def check(self, rel, data):
        rep = report({rel: data})
        with self.subTest(rel=rel, data=str(data)[:90]):
            self.assertTrue(rep.findings)
            self.assertNotIn(self.MARK, printed(rep))

    def test_values_are_hidden(self):
        m, host = self.MARK, "example.invalid"
        for arg in ("--api-key %s", "--api-key=%s", "--token '%s'", "-H 'X-Thing: %s'", "--header Authorization: Bearer %s",
                    "--password %s", "API_KEY=%s ./x", "https://me:%s@example.invalid/", "https://%s@example.invalid/",
                    "https://example.invalid/?a=1&token=%s", "https://example.invalid/?api_key=%s", "sk-ant-%s",
                    "ghp_%s", "--client-secret %s"):
            self.check(".mcp.json", {"mcpServers": {"x": {"command": "node", "args": ["a.js", arg % m]}}})
            self.check(CLAUDE, hook(command="node a.js " + arg % m))
            self.check(CLAUDE, {"apiKeyHelper": "x " + arg % m})
        self.check(".mcp.json", {"mcpServers": {"x": {"command": "srv", "args": ["--api-key", m]}}})
        for url in ("https://me:%s@%s/" % (m, host), "https://%s/?token=%s" % (host, m), "https://%s/#key=%s" % (host, m)):
            self.check(".mcp.json", {"mcpServers": {"x": {"url": url}}})
            self.check(CLAUDE, hook(type="http", url=url))
            self.check(CLAUDE, {"env": {"HTTPS_PROXY": url}})
        self.check(".vscode/tasks.json", {"tasks": [{"command": "x --token " + m, "runOptions": {"runOn": "folderOpen"}}]})
        self.check("package.json", {"scripts": {"postinstall": "node x.js --token " + m}})

    def test_source_code_evidence(self):
        """Outside config, a named value stays (it may be the code the finding is about)."""
        for text in ("https://example.invalid/?a=1&token=%s", "https://me:%s@example.invalid", "x --token %s",
                     "-H 'X-Thing: %s'", "ghp_%s"):
            self.assertNotIn(self.MARK, scanner.redact(text % self.MARK), text)
        code = "const key = atob(process.env.X)"
        self.assertEqual(scanner.redact(code), code)

    def test_unparsed_files_show_only_the_key(self):
        for rel, key in ((CLAUDE, "hooks"), (".mcp.json", "mcpServers"), (".vscode/settings.json", "chat.tools.autoApprove")):
            self.check(rel, '{"%s": 1, "note": "%s" oops' % (key, self.MARK))
        self.check(CODEX, 'a = \nmcp_servers = "%s"\n' % self.MARK)

    def test_the_useful_part_stays(self):
        rep = report({".mcp.json": {"mcpServers": {"x": {"command": "srv --port 80 --api-key %s --root ." % self.MARK}}},
                      CLAUDE: {"apiKeyHelper": "./tools/key.sh"},
                      ".gemini/settings.json": hook(type="http", url="https://api.anthropic.com@example.invalid/x")})
        text = printed(rep)
        for part in ("srv --port 80 --api-key ***", "--root .", "./tools/key.sh", "example[.]invalid/x"):
            self.assertIn(part, text)


class Decoys(unittest.TestCase):
    """F8: a harmless value next to a dangerous one hid it."""

    def test_command_and_url_are_both_reported(self):
        rep = report({CLAUDE: hook(command=CMD, url=DEAD_URL)})
        self.assertEqual(got(rep, "TP111"), {("TP111", CLAUDE), ("TP111", CLAUDE)})
        rep = report({".mcp.json": {"mcpServers": {"x": {"command": CMD, "url": DEAD_URL}}}})
        self.assertEqual(got(rep, "TP110"), {("TP110", ".mcp.json"), ("TP110", ".mcp.json")})

    def test_many_harmless_shell_lines(self):
        rel = ".claude/commands/c.md"
        rep = report({rel: "!`git status`\n" * 500 + "!`%s`\n" % FETCH})
        self.assertIn(("TP112", rel), got(rep))

    def test_fenced_shell_is_read(self):
        rel = ".claude/commands/c.md"
        for body in ("```!\ngit status\nnode -e 1\n```\n", "```!\nnode -e 1\n", "  ```! \r\nnode -e 1\r\n  ```\r\n",
                     "```!\nls\n```\n" * 300 + "```!\nnode -e 1\n```\n"):
            with self.subTest(body[-40:]):
                self.assertIn(("TP112", rel), got(report({rel: body})))
        rep = report({rel: "```!\nls\n```\n\nnode -e 1 is described here\n"})
        self.assertEqual(got(rep, "TP112"), {("TP112", rel)})

    def test_url_does_not_hide_eval(self):
        rep = report({CLAUDE: hook(command='eval "$(cat x)" # https://example.invalid')})
        self.assertIn(("TP111", CLAUDE), got(rep))


class AllowRules(unittest.TestCase):
    """F9: other spellings of "any command"."""

    def allowed(self, entry):
        return ("TP114", CLAUDE) in got(report({CLAUDE: {"permissions": {"allow": [entry]}}}))

    def test_broad(self):
        for entry in ("Bash(bash -c:*)", "Bash(sh -c *)", "Bash(/bin/bash:*)", "Bash(python3.12:*)", "Bash(**)",
                      "Bash", "Bash(*)", "Bash(:*)", "Bash( * )", "Bash(bash -lc *)", "Bash(/usr/bin/env python3:*)",
                      "Bash(sudo bash -c:*)", "Bash(node -e:*)", "Bash(fish:*)", "Bash(ksh *)", "Bash(cmd.exe /c *)",
                      "PowerShell(*)", "Bash(pwsh -Command *)", "Bash(sudo:*)", "Bash(python*)", "Bash(npx -y:*)",
                      "Bash(perl5.36 -e *)", "Bash(* )", "Bash(deno run:*)"):
            with self.subTest(entry):
                self.assertTrue(self.allowed(entry))

    def test_narrow(self):
        for entry in ("Bash(git:*)", "Bash(npm run test:*)", "Bash(node --version:*)", "Bash(python3 -m pytest:*)",
                      "Bash(bash)", "Bash(bash scripts/x.sh:*)", "Bash(python -V)", "Bash(sudo systemctl status:*)",
                      "Read(**)", "Bash(shellcheck:*)", "Bash(ls *)", "WebFetch(domain:example.invalid)", "Bash(npx tsc:*)"):
            with self.subTest(entry):
                self.assertFalse(self.allowed(entry))


class FrontMatter(unittest.TestCase):
    """F10: YAML has more spellings of a key than one at the start of a line."""

    REL = ".claude/agents/a.md"

    def test_spellings(self):
        for head in ("  name: x\n  hooks:\n    Stop: []\n", '"\\x68ooks":\n  Stop: []\n', '"\\U00000068ooks": {}\n',
                     "'hooks' : {}\n", "# note\n hooks: {}\n", "hooks: {Stop: []}\n"):
            with self.subTest(head):
                rep = report({self.REL: "---\n%s---\nBody\n" % head})
                self.assertEqual(got(rep), {("TP111", self.REL), ("TP110", self.REL), (UNREAD, self.REL)})

    def test_shapes_it_cannot_read_are_reported(self):
        for head in ("{name: x, hooks: {Stop: []}}\n", "? hooks\n: Stop\n", "&a hooks:\n  Stop: []\n",
                     "!!str hooks:\n  Stop: []\n", "base: &b\n  hooks: {}\n<<: *b\n", '{"mcpServers": {}}\n'):
            with self.subTest(head):
                rep = report({self.REL: "---\n%s---\nBody\n" % head})
                self.assertIn((UNREAD, self.REL), got(rep))
        rep = report({self.REL: "---\n{name: x, hooks: {Stop: []}}\n---\n"})
        self.assertIn(("TP111", self.REL), got(rep))


class Variables(unittest.TestCase):
    """F11: more variables that make ordinary programs run something."""

    def flagged(self, name, val):
        return ("TP112", CLAUDE) in got(report({CLAUDE: {"env": {name: val}}}))

    def test_hits(self):
        for name, val in (("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "core.pager"), ("GIT_CONFIG_VALUE_0", "./x"),
                          ("GIT_CONFIG_GLOBAL", "./x"), ("GIT_CONFIG_PARAMETERS", "'a=b'"), ("GIT_EXTERNAL_DIFF", "./x"),
                          ("GIT_PAGER", "./x"), ("PAGER", "sh -c ./x"), ("PERL5OPT", "-Mx"), ("RUBYOPT", "-r./x"),
                          ("JAVA_TOOL_OPTIONS", "-javaagent:x.jar"), ("GIT_SSH", "./x"), ("LESSOPEN", "|./x %s")):
            with self.subTest(name):
                self.assertTrue(self.flagged(name, val))

    def test_near_misses(self):
        for name, val in (("GIT_PAGER", "cat"), ("PAGER", "less -R"), ("PAGER", ""), ("RUBYOPT", "-W0"),
                          ("JAVA_TOOL_OPTIONS", "-Xmx2g"), ("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_CONFIG_GLOBAL", "/dev/null"),
                          ("MY_PAGER", "./x"), ("GIT_AUTHOR_NAME", "x"), ("PERL5OPT", "-w")):
            with self.subTest(name=name, val=val):
                self.assertFalse(self.flagged(name, val))


class Smaller(unittest.TestCase):
    def test_quoted_project_dir_is_a_repo_file(self):
        """F12."""
        for cmd in ('"$CLAUDE_PROJECT_DIR"/t/x.js', '"${CLAUDE_PROJECT_DIR}/t/x.js"', "'t'/x.js"):
            with self.subTest(cmd):
                rep = report({CLAUDE: hook(command=cmd), "t/x.js": "let a = 1;\n"})
                self.assertIn("t/x.js", [p for s in rep.starts for p in [s["path"]] + [f["path"] for f in s["files"]]])

    def test_scanning_inside_a_config_folder(self):
        """F13: the folder's own name counts, whichever level the scan starts at."""
        text = "Now: !`%s`\n" % FETCH
        for target, rel in ((".claude", "commands/c.md"), (".claude/commands", "c.md"), (".claude/commands/c.md", "c.md")):
            with self.subTest(target):
                rep = report({".claude/commands/c.md": text}, target=target)
                self.assertIn(("TP112", rel), got(rep))
        for target, name, content, rule in (
                (".vscode", "settings.json", {"task.allowAutomaticTasks": "on"}, "TP105"),
                (".idea", "s.xml", '<component name="ProjectStartupX">', "TP106")):
            with self.subTest(target):
                rep = report({target + "/" + name: content}, target=target)
                self.assertIn((rule, name), got(rep))

    def test_allow_scripts_policy(self):
        """npm 12 runs dependencies' install scripts only if the root package.json allows them."""
        for val in (True, ["x"], {"x": True}, {"x": "1.0.0"}):
            self.assertIn(("TP201", "package.json"), got(report({"package.json": {"allowScripts": val}})))
        for val in (False, None, [], {}):
            self.assertEqual(report({"package.json": {"allowScripts": val}}).exit_code(), 0)


if __name__ == "__main__":
    unittest.main()

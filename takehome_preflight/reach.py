"""Which files a command starts, followed by literal names only.

Nothing is run and nothing is guessed. A name that is put together while the program runs, a file that
isn't in the repo and a language this module doesn't read all end in ``gap``: "read this yourself".
Whether code is good or bad is not decided here.
"""
from __future__ import annotations

import bisect
import fnmatch
import itertools
import posixpath
import re
from collections import Counter, deque
from typing import Dict, List, NamedTuple, Optional, Tuple

from .limits import CHOICES, CODE_LINE, NESTING, over

OPEN = "\x00"                       # a part of a word that is only known while the program runs
UNKNOWN = "$UNKNOWN"                # how OPEN is written in text that is read again; quotes don't make it known
VAR = re.compile("\x01([^\x01\x02]*)\x02")   # a variable, looked up when the word is used
ROOT = "\x03"                       # the repo's own top folder
BIN = "\x04"                        # before a folder that only bare names are looked up in; "?" is any folder
_NOT_MARKS = dict.fromkeys(range(5), 0xFFFD)
MENTIONED = "mentioned"             # how a file is listed that is only spoken of: it isn't started

SH = {"sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "source", "."}
JS = {"node", "nodejs", "tsx", "ts-node", "ts-node-esm", "deno", "bun", "nodemon", "babel-node", "vite-node",
      "electron", "esno", "jiti", "zx"}
OTHER = {"ruby", "perl", "php", "lua", "pwsh", "powershell", "cmd", "osascript", "rscript", "java", "wscript",
         "cscript", "mshta", "rundll32"}
NPM = {"npm", "pnpm", "yarn", "bun", "run-s", "run-p", "npm-run-all", "npm-run-all2", "concurrently", "turbo",
       "nx", "lerna", "ni", "nr", "wireit", "deno", "corepack"}
NEXT_IS_PROGRAM: Dict[str, tuple] = dict.fromkeys((      # and the options that take a value
    "nohup", "command", "builtin", "cross-env", "cross-env-shell", "bunx", "setsid", "winpty", "pipenv", "pdm", "hatch",
    "rye", "pipx", "start", "call", "busybox", "unbuffer", "caffeinate", "watch", "direnv"), ())
NEXT_IS_PROGRAM.update({
    "sudo": ("-u", "-g", "-h", "-p", "-C", "-U", "-r", "-t", "-D", "--user", "--group"), "doas": ("-u", "-C"),
    "env": ("-u", "-C", "--unset", "--chdir"), "exec": ("-a",), "time": ("-f", "-o"), "nice": ("-n",),
    "ionice": ("-c", "-n", "-p"), "timeout": ("-s", "-k", "--signal", "--kill-after"), "stdbuf": ("-i", "-o", "-e"),
    "xargs": ("-n", "-P", "-I", "-L", "-d", "-s", "-E", "-a"), "npx": ("-p", "--package"), "uvx": ("--from", "--with"),
    "dotenv": ("-e", "-f", "-c", "-p", "-v"), "uv": ("--with", "-p", "--python", "--group", "--extra", "--directory"),
    "poetry": ("-C", "-P")})
STEPS = {"exec", "x", "dlx", "run", "tool"}          # npm exec P, uv run P
NPM_ALIASES = {"t": "test", "tst": "test", "run-script": "run", "rum": "run", "urn": "run", "task": "run"}
SPREAD = {"-w", "-ws", "-F", "-r", "-A", "workspace", "workspaces"}         # npm scripts of other packages
SPREAD_FLAGS = ("--workspace", "--filter", "--recursive", "--scope", "--all", "--parallel")
BUILT_IN = {"install", "i", "add", "ci", "build", "create", "pm", "update", "task", "fmt", "lint", "check", "compile",
            "publish", "pack", "link", "unlink", "remove", "rm", "audit", "outdated", "why", "init", "config", "cache",
            "version", "global", "set", "store", "import", "rebuild", "prune", "dedupe", "login", "logout", "info", "list",
            "ls", "node", "up", "upgrade", "workspace", "workspaces", "policies", "plugin", "constraints", "fetch",
            "help", "root", "bin", "patch", "deploy", "licenses", "generate-lock-entry"}
SPEAKS = {"echo", "printf", "export", "local", "readonly", "declare", "typeset", "unset", "mkdir", "rm", "touch",
          "chmod", "cp", "mv", "test", "[", "[[", "which", "type", "hash", "read", "set", "shift", "return",
          "exit", "true", "false", ":", "cd", "pushd", "popd", "grep", "sed", "awk", "kill", "pkill", "ls", "cat"}
KEYWORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "esac", "time",
            "coproc"}
EXPORTS = {"export", "local", "readonly", "declare", "typeset", "env", "cross-env", "cross-env-shell", "set", "sudo"}
FOLDER_ENV = {"PATH", "NODE_PATH", "PYTHONPATH"}
COMMAND_ENV = {"GIT_SSH", "GIT_SSH_COMMAND", "GIT_PAGER", "PAGER", "GIT_EDITOR", "EDITOR", "VISUAL", "BROWSER", "GIT_ASKPASS",
               "SSH_ASKPASS", "GIT_EXTERNAL_DIFF", "PROMPT_COMMAND", "RUSTC_WRAPPER", "RUSTC", "CC", "CXX", "LD", "SHELL",
               "CLAUDE_CODE_SHELL_PREFIX"}
FILE_ENV = {"BASH_ENV", "ENV", "PYTHONSTARTUP", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "MAKEFILES", "MAKEFLAGS"}
OPTION_ENV = {"NODE_OPTIONS": "node", "RUBYOPT": "ruby", "PERL5OPT": "perl", "JAVA_TOOL_OPTIONS": "java",
              "_JAVA_OPTIONS": "java", "JDK_JAVA_OPTIONS": "java"}
STDIN = {"-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"}
SUBCOMMANDS = {"deno": ("run", "test", "serve", "bench"), "bun": ("run", "test", "x", "serve"), "tsx": ("watch",),
               "node": ("inspect", "debug"), "nodejs": ("inspect",)}
SHELL_FLAGS = {"nodemon": ("-x", "--exec")}          # options whose value is a command line
_VALUES = ("-o", "-w", "-x", "-c", "--conditions", "--env-file", "--env-file-if-exists", "--ext", "-p", "--project",
           "--tsconfig", "--inspect-port", "--stack-size", "--title", "--test-name-pattern", "--test-reporter", "-i",
           "--watch-path", "--cwd", "--delay", "--watch", "--ignore", "--input-type")
VALUE_FLAGS = {                        # options whose value is no code, for one program ("" for the others)
    "": tuple(v for v in _VALUES if v not in ("-p", "--watch")), "nodemon": _VALUES, "ts-node": ("-p", "-o", "--project", "-c"),
    "pwsh": ("-executionpolicy", "-ep", "-ex", "-version", "-windowstyle", "-w", "-inputformat", "-outputformat",
             "-configurationname", "-workingdirectory", "-wd")}
VALUE_FLAGS["powershell"] = VALUE_FLAGS["pwsh"]
LOAD_FLAGS = {"-r", "--require", "--import", "--loader", "--experimental-loader", "--preload", "-cp", "-classpath", "-jar",
              "-file", "-f", "--config", "--rcfile", "--init-file"}
CODE_FLAGS = {"-e", "-p", "-pe", "-ne", "-le", "-lne", "--eval", "--print", "-c", "-Command", "-command", "-EncodedCommand",
              "-enc", "-ec", "-E"}
FIND_RUNS = {"-exec", "-execdir", "-ok", "-okdir"}
RUNS_FOLDER = {"run-parts", "bats"}    # programs that start what is in a folder
SCRIPTED = {"awk", "gawk", "mawk", "nawk", "sed", "gsed"}
FROM_FILE = SCRIPTED | {"make", "gmake", "just", "rake", "ninja", "ant"}     # they run the file after -f, whatever its name
_FILE_FLAG = re.compile(r"-\w*?f(.*)|--(?:file|makefile|justfile|rakefile|buildfile|exec)(?:=(.*))?", re.S)
_AWK_FLAG = re.compile(r"-[Eil](.*)", re.S)
TOOL_FILES = {
    "make": ("Makefile", "makefile", "GNUmakefile"), "gmake": ("Makefile", "GNUmakefile"), "just": ("justfile",),
    "rake": ("Rakefile",), "docker": ("Dockerfile", "Containerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yaml",
                                      "compose.yml"),
    "docker-compose": ("docker-compose.yml", "docker-compose.yaml", "compose.yaml", "compose.yml"),
    "podman-compose": ("podman-compose.yml", "podman-compose.yaml", "docker-compose.yml", "docker-compose.yaml", "compose.yaml",
                       "compose.yml"),
    "bundle": ("Gemfile",), "tox": ("tox.ini",), "nox": ("noxfile.py",), "pytest": ("conftest.py",),
    "pre-commit": (".pre-commit-config.yaml",), "lefthook": ("lefthook.yml",), "task": ("Taskfile.yml",),
    "grunt": ("Gruntfile.js",), "gulp": ("gulpfile.js",), "tsc": ("tsconfig.json",), "mvn": ("pom.xml",),
    "gradle": ("build.gradle", "build.gradle.kts"), "cargo": ("build.rs",), "pip": ("setup.py",),
    "lint-staged": ("lint-staged.config.js", ".lintstagedrc"), "webpack": ("webpack.config.js",),
    "cmake": ("CMakeLists.txt",), "meson": ("meson.build",), "ninja": ("build.ninja",), "ant": ("build.xml",),
    "node-gyp": ("binding.gyp",), "composer": ("composer.json",)}

LANG = {".sh": "sh", ".bash": "sh", ".zsh": "sh", ".ksh": "sh", ".command": "sh", ".envrc": "sh", ".py": "py",
        ".pyw": "py", ".pyi": "py", ".pth": "py"}
LANG.update(dict.fromkeys((".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"), "js"))
LANG.update(dict.fromkeys((".rb", ".pl", ".php", ".ps1", ".psm1", ".bat", ".cmd", ".gradle", ".kts", ".groovy", ".rs",
                           ".go", ".lua", ".java", ".c", ".cc", ".cpp", ".vbs", ".fish", ".gemspec", ".mk", ".gyp",
                           ".gypi", ".kt", ".swift", ".scpt", ".applescript", ".r", ".jl", ".ex", ".exs"), "other"))
LANG.update(dict.fromkeys((".json", ".jsonc", ".md", ".txt", ".yml", ".yaml", ".toml", ".lock", ".css", ".scss",
                           ".svg", ".html", ".csv", ".ini", ".cfg", ".xml", ".snap", ".map"), "data"))
_OTHER_NAMES = {"makefile", "gnumakefile", "rakefile", "gemfile", "justfile", "vagrantfile", "podfile", "brewfile", "fastfile",
                "jenkinsfile", "cmakelists.txt", "meson.build", "build.ninja", "build.xml", "taskfile.yml", "taskfile.yaml", "build.gradle"}
# Files that hold no code, and tell a tool what to load or start.
TOOL_CONFIG = re.compile(r"(?:^|/)(?:[tj]sconfig[^/]*\.json|[^/]*\.config\.\w+|\.\w[\w-]*rc(?:\.\w+)?|turbo\.json|nx\.json|lerna\.json|"
                         r"tox\.ini|setup\.cfg|pytest\.ini|pyproject\.toml|\.?lefthook[^/]*\.\w+|\.pre-commit-config\.ya?ml|deno\.jsonc?|"
                         r"nodemon\.json|composer\.json|pom\.xml|[^/]*compose[^/]*\.ya?ml|\.mocharc[^/]*|babel\.config[^/]*)$", re.I)
# Well-known names without an ending. Code that only opens one of these reads text.
PLAIN_NAME = re.compile(r"(?<!\w)(?:licen[cs]e|copying|notice|version|authors|readme|changelog)(?!\w)", re.I)
_OPENED = re.compile(
    r"""(?<![\w.])(?:(?:io|codecs|fs|fsp|require\(\s*["'](?:node:)?fs["']\s*\))\s*\.\s*)?(?:open|readFile|readFileSync)\s*\(\s*"""
    r"""(?:(?:os\.path|path)\.(?:join|resolve)\s*\(\s*)?(?:(?:\w+|(?:os\.)?path\.dirname\s*\(\s*(?:(?:os\.)?path\.\w+\s*\(\s*)?__file__[\s)]*)"""
    r"""\s*,\s*)*["']([^"'\n]+)["']|"""
    r"""(?<![\w.])\(?(?:pathlib\.)?Path\s*\(\s*(?:__file__\s*\)(?:\.resolve\(\))?(?:\.parent)+\s*/\s*)?["']([^"'\n]+)["']\s*\)*"""
    r"""\s*\.\s*(?:read_text|read_bytes|open)\b""")
_RUNS_TEXT = re.compile(r"(?<![\w.])(?:exec|eval|compile|Function)\s*\(|\bvm\b|\brunIn\w+|\b_compile\b")
TSCONFIG = re.compile(r"[tj]sconfig[^/]*\.json", re.I)
COMPOSE = re.compile(r"(?:docker-|podman-)?compose[\w.-]*\.ya?ml", re.I)
PROGRAM_EXT = {"", ".so", ".node", ".exe", ".dll", ".dylib", ".wasm", ".pyd", ".pyc", ".jar", ".class", ".bin", ".sh", ".js",
               ".py", ".mjs", ".cjs", ".ts", ".a", ".o", ".msi", ".dmg", ".pkg", ".deb", ".rpm", ".app", ".com", ".scr"}
_JS_TRY = ("", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".json", ".node", ".vue", ".svelte",
           "/index.js", "/index.ts", "/index.tsx", "/index.jsx", "/index.mjs", "/index.cjs", "/index.json")
_PY_TRY = (".py", "/__init__.py", "/__main__.py", ".pyw", ".so", ".pyd")

_PATHLIKE = re.compile(r"[\w@.+~/\\-]+")
_QUOTED = re.compile(r"\"([^\"\n]*)\"|'([^'\n]*)'")
_OPTION_WORD = re.compile(r"(?:[^\s\"]|\"(?:[^\\\"]|\\.|\\\Z)*(?:\"|\Z))+", re.S)
_OPTION_SLASH = re.compile(r"\\(.)", re.S)
_OPTION_QUOTE = re.compile(r"\"((?:[^\\\"]|\\.|\\\Z)*)(?:\"|\Z)", re.S)
_SHEBANG = re.compile(r"\ufeff?#![^\n]*")
_SELF = r"[\"']?(?:\$0|\$\{?BASH_SOURCE(?:\[0\])?\}?|\$\{0\}|\$\{\(%\):-%[xN]\})[\"']?"
_HERE = re.compile(r"\s*(?:(?:CDPATH=\s+)?(?:cd|realpath|readlink\s+-f)\s+(?:-P\s+)?(?:--\s+)?)?[\"']?(?:\$\(\s*|`)?dirname\s+"
                   r"(?:--\s+)?" + _SELF + r"\s*(?:\)|`)?((?:/\.\.)*)/?[\"']?(?:\s*(?:&>|>|2>)\s*(?:/dev/null|&1))*"
                   r"(?:\s*(?:&&|;)\s*pwd(?:\s+-P)?)?\s*")
_TOP = re.compile(r"\s*git\s+rev-parse\s+--show-toplevel\s*(?:2>\s*/dev/null)?\s*(?:\|\|\s*(?:pwd|echo \.))?\s*")
_PWD = re.compile(r"\s*pwd(?:\s+-P)?\s*")
_WHICH = re.compile(r"\s*(?:which|command\s+-v|type\s+-p)\s+([\w.-]+)\s*(?:2>\s*/dev/null)?\s*")
PROJECT_VARS = {"CLAUDE_PROJECT_DIR", "GEMINI_PROJECT_DIR", "CURSOR_PROJECT_DIR", "CLAUDE_PLUGIN_ROOT", "PROJECT_DIR",
                "workspaceFolder", "workspaceRoot", "containerWorkspaceFolder", "localWorkspaceFolder", "INIT_CWD",
                "GITHUB_WORKSPACE", "extensionPath"}


NEWLINE = re.compile("\n")
BRACE_NAME = re.compile(r"[!#]?(?:\w+|[@*?$!#-])?(?:\[[^\[\]\n]*\])?")
ANSI_QUOTE = re.compile(r"\$'(?:[^'\\]|\\.)*'", re.S)
BRACKET = re.compile(r"[{}`\"]|\$\(")
ANSI_ESCAPE = re.compile(r"\\(?:x\{([0-9a-fA-F]+)\}?|x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|([0-7]{1,3})|c(\\\\|.)|(.))", re.S)
ANSI_LETTERS = {"n": "\n", "t": "\t", "r": "\r", "v": "\v", "f": "\f", "a": "?", "b": "?", "e": "?", "E": "?"}


def ansi_text(text: str) -> str:
    """What bash makes of the inside of ``$'...'``. It ends at a zero character; other control characters become ?."""
    def one(m: "re.Match[str]") -> str:
        if m.group(1):
            n = int(m.group(1)[-2:], 16)        # bash keeps the last byte
        elif m.group(2) or m.group(3) or m.group(4):
            n = int(m.group(2) or m.group(3) or m.group(4), 16)
        elif m.group(5):
            n = int(m.group(5), 8) & 255
        elif m.group(6):
            n = ord(m.group(6)[0]) & 31
        else:
            return ANSI_LETTERS.get(m.group(7), m.group(7) if m.group(7) in "\\'\"?" else m.group())
        return "\0" if n == 0 else chr(n) if n in (9, 10, 11, 12, 13) or 32 <= n < 0x110000 else "?"
    return ANSI_ESCAPE.sub(one, text).partition("\0")[0]


INDEX_PART = re.compile(r"(?<=\w)\[|[\[\]\"'\\`]|\$\(")
# What these are given can end up in a sum, or is one.
NUMBERS = {"let", "declare", "typeset", "local", "readonly", "export", "test", "[", "[[", "printf", "read", "unset", "set",
           "for", "select", "echo", "mapfile", "readarray"}
SETS_NAME = {"read", "printf", "for", "select", "getopts", "mapfile", "readarray"}
SUM_NAME = re.compile(r"\$\{?([A-Za-z_]\w*|[0-9])\}?")
SETS_PS4 = re.compile(r"PS4:?=")
ARRAY_ITEM = re.compile(r"\w+\[[@*0-9]+\]")
REDIRECT = re.compile(r"<<<|<<-?|[<>]")
SUBSTITUTION = re.compile(r"(?<!\\)(?:\$\(|`)")
PY_PREFIX = re.compile(r"[rRbBuUfF]{0,2}(?=[\"'])")
TEMPLATE_PART = re.compile(r"[^`\\$]+|\\.|\$(?!\{)", re.S)
PY_FIELD = re.compile(r"\{[^{}]*\}")
HEREDOC = re.compile(r"<<-?\s*[\"']?(\w+)[\"']?")
LETTERS = re.compile(r"[A-Za-z]*")
MEMBER = re.compile(r"\.(\w+)(\(\))?")
DOTTED = re.compile(r"(?:new\s+)?([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)")
BLANK = re.compile(r"\s")
ATTRIBUTE = re.compile(r"(?:\?\.|\.)\s*([\w$]+)\s*")
READ_CALL = re.compile(r"\(\s*(?:compile\s*\(\s*)?(?:(?:open|io\.open|Path)\s*\(|([\w.]+)\s*\.\s*read)")
SLASHES = re.compile(r"[\s/]+")
SCHEME = re.compile(r"[A-Za-z][\w+.-]*:")
PY_NAME = re.compile(r"python[0-9.]*")
DURATION_WORD = re.compile(r"[0-9.]+[smhd]?")
DOCKER_CONTINUES = re.compile(r"\\[ \t]*\r?\n")
DOCKER_LINE = re.compile(r"^[ \t]*(RUN|CMD|ENTRYPOINT|COPY|ADD|SHELL)[ \t]+((?:\\\n|[^\n])*)", re.M | re.I)
DOCKER_OPTIONS = re.compile(r"^(?:--[\w-]+(?:=\S+)?\s+)+")
FIRST_ARG = re.compile(r"\(\s*(\w+)")


class File(NamedTuple):
    path: str
    source: str                 # the file that names it
    line: int
    how: str
    lang: str = ""              # how it is read next: a language, "auto" (it is started) or "named"
    cwd: Tuple[str, ...] = ()   # the folders its own names can be seen from; the reader's own if empty


class Reading:
    """What one text starts. ``gaps`` are filled in through :meth:`gap`, so limits can report here."""

    def __init__(self, cwd: Tuple[str, ...] = ("",)) -> None:
        self.cwd, self.here = tuple(cwd), ""
        self.keep = set()                # folders that what it starts can work in too
        self.read = False                # whether a reader for its language went through the text
        self.js = False                  # whether it was read as JavaScript or TypeScript
        self.files: List[File] = []
        self.programs: List[str] = []
        self.steps: List[tuple] = []     # (text, lang, path, line, cwd, name): commands to follow next
        self.gaps: Dict[tuple, str] = {}

    def at(self, bases) -> Tuple[str, ...]:
        """The folders that what is started here can work in, out of those that names are looked up in here."""
        return tuple(sorted({b for b in bases if b in self.keep or b in self.cwd}))

    def gap(self, path: str, line: int, what: str, why: str, evidence: str = "", runs: bool = True) -> None:
        self.gaps.setdefault((path, line, what), why)


class Cmd:
    __slots__ = ("line", "words", "fed", "text", "stdin", "writes")

    def __init__(self, line: int, fed: bool = False) -> None:
        self.line, self.words, self.fed = line, [], fed     # fed: another command's output is piped in
        self.text: Optional[str] = None                     # a here-document
        self.stdin: Optional[str] = None                    # < file
        self.writes: List[str] = []                         # > file


# --------------------------------------------------------------------------
# Shell
# --------------------------------------------------------------------------
_PLAIN = re.compile(r"[^\s\\'\"`$|&;<>()#]+")
_NAME = re.compile(r"[A-Za-z_]\w*|[0-9@*#?!$-]")
LINK_ENDS = re.compile(r"^(?:\.\./)+|(?<![/*])/\*+$")
GIT_HOOKS = re.compile(r"core\.hookspath|\.git/hooks", re.I)
_ASSIGN = re.compile(r"([A-Za-z_]\w*)(?:\[[^\]]*\])?\+?=")
_DQ_PLAIN = re.compile(r"[^\\\"`$]+")


def index_command(text: str) -> bool:
    """Whether a command stands inside an array index, as in ``a[$(x)]``: bash runs it when the text is used as a
    number or a name. A ] that quotes or a backslash may hide isn't taken for the end of the index."""
    depth, kind, odd, mixed, hides = 0, "", False, False, False
    for m in INDEX_PART.finditer(text):
        c = m.group()
        if c == "[":
            depth += depth > 0 or text[m.start() - 1:m.start()].isidentifier() or text[m.start() - 1:m.start()].isdigit()
        elif not depth:
            continue
        elif c == "]":
            depth -= not hides
            kind = kind if depth else ""
        elif c in "\"'\\":
            # One kind of quote, closed again, hides nothing. Two kinds or a backslash: no telling.
            mixed = mixed or c == "\\" or c != (kind or c)
            kind, odd = c, not odd
            hides = odd or mixed
        else:
            return True
    return False


def option_words(value: str, program: str = "node") -> List[str]:
    """NODE_OPTIONS split as Node does: double quotes hold spaces, and a backslash works inside them.
    Ruby and Perl split at every space, and a quote is an ordinary character."""
    if program in ("ruby", "perl"):
        return value.split()
    words = [_OPTION_QUOTE.sub(lambda m: _OPTION_SLASH.sub(r"\1", m.group(1)), w) for w in _OPTION_WORD.findall(value)]
    # Node takes --a_b for --a-b.
    return [w.partition("=")[0].replace("_", "-") + w[len(w.partition("=")[0]):] if w[:2] == "--" else w for w in words]


class Shell:
    """Splits shell text into commands. Every part of the text ends up in some command: what is inside
    ``$(...)``, backticks, a subshell or a here-document is a command of its own."""

    def __init__(self, text: str, out: Reading, path: str, line: int = 1, depth: int = 0) -> None:
        self.t, self.out, self.path = text, out, path
        self.cmds: List[Cmd] = []
        self.values: Dict[str, List[str]] = {}
        self.functions = set()
        self.sums: List[Tuple[int, str]] = []
        self.missing = set()
        self.heredocs: List[tuple] = []
        self.starts = [0] + [m.end() for m in NEWLINE.finditer(text)]
        self.base = line
        i = 0
        while i < len(text):
            i = self.parse(i, "", depth)

    def line(self, i: int) -> int:
        return self.base + bisect.bisect_right(self.starts, i) - 1

    def find(self, what: str, i: int) -> int:
        """``str.find`` that doesn't search the rest of the text again for something that isn't there."""
        if what in self.missing:
            return -1
        at = self.t.find(what, i)
        if at < 0:
            self.missing.add(what)
        return at

    def unclosed(self, i: int, what: str) -> int:
        self.out.gap(self.path, self.line(i), "a %s is opened here and never closed" % what,
                     "Shells differ in what they make of that.")
        return len(self.t)

    def inner(self, text: str, i: int, depth: int) -> None:
        if not over(self.out, NESTING, depth, self.path, self.line(i)):
            sub = Shell(text, self.out, self.path, self.line(i), depth + 1)
            self.cmds.extend(sub.cmds)
            self.functions |= sub.functions
            self.sums.extend(sub.sums)
            for name, values in sub.values.items():
                self.values.setdefault(name, []).extend(values)

    def dollar(self, i: int, depth: int, quoted: bool = False) -> Tuple[str, int]:
        """The value of what starts with ``$`` or a backtick at ``i``, and where it ends."""
        t = self.t
        if t[i] == "`":
            j = i + 1
            while True:
                j = self.find("`", j)
                if j < 0:
                    return OPEN, self.unclosed(i, "backtick")
                if t[j - 1] != "\\":
                    break
                j += 1
            self.inner(t[i + 1:j].replace("\\`", "`"), i, depth)
            return self.known(t[i + 1:j]), j + 1
        nxt = t[i + 1:i + 2]
        if t.startswith("\\\n", i + 1):
            self.out.gap(self.path, self.line(i), "it has a $ at the end of a continued line", "The shell joins it to the next line.")
        if t.startswith("$((", i):
            return OPEN, self.arithmetic(i, depth)
        if nxt == "(":
            if over(self.out, NESTING, depth, self.path, self.line(i)):
                return OPEN, i + 2
            j = self.parse(i + 2, ")", depth + 1)
            return self.known(t[i + 2:j - 1]), j
        if nxt == "{":
            if over(self.out, NESTING, depth, self.path, self.line(i)):
                return OPEN, i + 2
            j = self.brace(i, depth, quoted)
            if j < 0:
                return OPEN, len(t)
            body = t[i + 2:j].replace("\\\n", "")
            if body.endswith("@P"):
                self.out.gap(self.path, self.line(i), "it has ${...@P} here", "Bash runs the commands held in that value.")
            if SETS_PS4.match(body):
                self.out.gap(self.path, self.line(i), "it sets PS4 here", "Bash runs the commands in it before every command it traces.")
            m = _NAME.match(body)
            if m and "[" in body and body[m.end():m.end() + 1] in (":", "=", "-", "+"):
                held = SUM_NAME.sub("\\1", body)      # a real $(...) in it is read where it stands
                self.sums.append((self.line(i), held if "'" in body else held.replace("$(", "").replace("`", "")))
            if m and m.end() == len(body) or ARRAY_ITEM.fullmatch(body):
                return "\x01%s\x02" % body.partition("[")[0], j + 1
            name, dash, default = body.partition(":-" if ":-" in body else "-")
            if dash and "$" not in default and "`" not in default:
                self.values.setdefault(body, []).extend(["\x01%s\x02" % name, default.strip("\"'")])
                return "\x01%s\x02" % body, j + 1
            return OPEN, j + 1
        if nxt == "'":
            return "$" * quoted, i + 1      # $'...': the quote is read next; in double quotes the $ is a $
        m = _NAME.match(t, i + 1)
        return ("\x01%s\x02" % m.group(), m.end()) if m else ("$", i + 1)

    def ansi(self, i: int) -> int:
        """Where the ``$'...'`` at ``i`` ends, or 0. Bash lets it hold an escaped quote; plain sh ends it there."""
        m = ANSI_QUOTE.match(self.t, i)
        if m and self.t.find("'", i + 2) != m.end() - 1:
            self.out.gap(self.path, self.line(i), "it has a quote inside $'...' here", "Shells differ in what they make of that.")
        return m.end() if m else 0

    def brace(self, i: int, depth: int, quoted: bool) -> int:
        """Where the ``${`` at ``i`` ends, or -1. A command can stand anywhere in it, whatever the operator is.
        ``quoted``: it stands in double quotes, where ' is an ordinary character unless a pattern follows the name."""
        t, j = self.t, i + 2
        m = BRACE_NAME.match(t, j)
        plain = quoted and t[m.end():m.end() + 1] not in ("#", "%", "/", "^", ",", "@")
        pair = -1
        while j < len(t):
            c, two = t[j], t[j:j + 2]
            if c == "}":
                return j
            if c == "\\" or two == "$$":
                j += 2
            elif c == '"':
                j = self.quoted(j + 1, depth + 1)[1]
            elif two == "$'" and not plain:
                j = self.ansi(j) or self.unclosed(j, "quote")
            elif two == "$'":       # in double quotes: bash decodes it and then reads the result again
                m = ANSI_QUOTE.match(t, j)
                if m and "\\" in m.group():
                    self.out.gap(self.path, self.line(j), "it has $'...' inside double quotes here", "Shells differ in what they make of that.")
                j += 1
            elif j == pair:
                j += 1
            elif c == "'":
                k = self.find("'", j + 1)
                if k >= 0 and quoted and BRACKET.search(t, j, k):       # bash pairs these, plain sh doesn't always
                    self.out.gap(self.path, self.line(j), "it has quotes and brackets here that this tool can't tell apart",
                                 "Shells differ in what they make of that.")
                pair = k
                j = j + 1 if plain else k + 1 if k >= 0 else self.unclosed(j, "quote")
            elif c == "`" or two in ("$(", "${"):
                j = self.dollar(j, depth + 1, quoted)[1]
            elif two in ("<(", ">(") and not quoted and not over(self.out, NESTING, depth, self.path, self.line(j)):
                j = self.parse(j + 2, ")", depth + 1)
            else:
                j += 1
        self.unclosed(i, "brace")
        return -1

    def arithmetic(self, i: int, depth: int) -> int:
        """Where the ``$((`` at ``i`` ends. Commands inside it run, so they are read too."""
        if over(self.out, NESTING, depth, self.path, self.line(i)):
            return i + 3
        t, j, open_, parts = self.t, i + 3, 0, []
        while j < len(t):
            c = t[j]
            if c == "\\":
                parts.append(t[j:j + 2])
                j += 2
            elif c == "`" or c == "$":
                value, j = self.dollar(j, depth + 1)
                parts.append(value)
            elif c == ")" and not open_:
                if t[j + 1:j + 2] == ")":
                    self.sums.append((self.line(i), "".join(parts)))
                    return j + 2
                self.out.gap(self.path, self.line(i), "it has brackets here that this tool can't tell apart",
                             "They can hold a sum or a command.")
                return j + 1
            else:
                open_ += (c == "(") - (c == ")")
                parts.append(c)
                j += 1
        return self.unclosed(i, "bracket")

    def known(self, inner: str) -> str:
        """Commands whose output only means "the project's folder" or a program's name."""
        m = _HERE.fullmatch(inner)
        if m:
            return "\x01HERE\x02" + m.group(1)
        if _TOP.fullmatch(inner):
            return ROOT
        if _PWD.fullmatch(inner):
            return "\x01PWD\x02"
        m = _WHICH.fullmatch(inner)
        return m.group(1) if m else OPEN

    def quoted(self, i: int, depth: int) -> Tuple[str, int]:
        """The double-quoted string whose first character is at ``i``."""
        t, parts, start = self.t, [], i
        while i < len(t):
            m = _DQ_PLAIN.match(t, i)
            if m:
                parts.append(m.group())
                i = m.end()
            elif t[i] == '"':
                return "".join(parts), i + 1
            elif t[i] == "\\":
                if t[i + 1:i + 2] != "\n":
                    parts.append(t[i + 1:i + 2] if t[i + 1:i + 2] in "\\\"`$" else t[i:i + 2])
                i += 2
            else:
                value, i = self.dollar(i, depth, True)
                parts.append(value)
        return "".join(parts), self.unclosed(start - 1, "quote")

    def parse(self, i: int, close: str, depth: int, items: Optional[List[Cmd]] = None) -> int:
        """Read commands from ``i`` to the ``close`` bracket; return where it ends. In an array the words are
        ``items`` and start nothing, but a ``$(...)`` among them is still a command."""
        t, n = self.t, len(self.t)
        cmd, word, begun = Cmd(self.line(i)), [], False
        cases = 0
        redirect = ""

        def end_word() -> None:
            nonlocal word, begun, redirect
            if begun:
                text = "".join(word)
                if redirect == "<":
                    cmd.stdin = text
                elif redirect == "<<<":
                    cmd.text = text
                elif redirect.startswith("<<"):
                    self.heredocs.append((cmd, text, redirect.endswith("-"), quoted_word))
                elif redirect:
                    cmd.writes.append(text)
                else:
                    cmd.words.append(text)
                word, begun, redirect = [], False, ""      # "> file": the blank between them ends nothing

        def end_cmd(fed: bool = False) -> None:
            nonlocal cmd, cases, redirect
            end_word()
            redirect = ""
            if cmd.words or cmd.stdin or cmd.writes or cmd.text is not None:
                first = cmd.words[0] if cmd.words else ""
                cases += (first == "case") - (first == "esac")
                (self.cmds if items is None else items).append(cmd)
            cmd = Cmd(self.line(min(i, n)), fed)

        quoted_word = False
        while i < n:
            c = t[i]
            m = _PLAIN.match(t, i)
            if m:
                if not begun:
                    quoted_word = False
                    if not cmd.words:
                        cmd.line = self.line(i)
                word.append(m.group())
                begun, i = True, m.end()
            elif c == "\n":
                end_cmd()
                i += 1
                i = self.bodies(i, depth)
            elif c.isspace():
                end_word()
                i += 1
            elif c == "\\":
                if t[i + 1:i + 2] == "\n":
                    i += 2
                elif t.startswith("\\\r\n", i):
                    self.out.gap(self.path, self.line(i), "it has a line ending in \\ with Windows line endings",
                                 "The next line can be part of this one, or a command of its own.")
                    i += 3
                else:
                    word.append(t[i + 1:i + 2])
                    begun, i = True, i + 2
            elif c == "'":
                j = self.find("'", i + 1)
                if j < 0:
                    self.unclosed(i, "quote")
                    i += 1          # the rest is still read, as if the quote weren't there
                    continue
                word.append(t[i + 1:j].replace(UNKNOWN, OPEN))
                begun, quoted_word, i = True, True, j + 1
            elif c == '"':
                value, i = self.quoted(i + 1, depth)
                word.append(value)
                begun = quoted_word = True
            elif t.startswith("$'", i) and self.ansi(i):
                j = ANSI_QUOTE.match(t, i).end()
                raw = t[i + 2:j - 1]        # bash decodes it, plain sh reads a $ and then the text as it stands
                self.values["$'" + raw] = [ansi_text(raw).replace(UNKNOWN, OPEN), "$" + raw.replace(UNKNOWN, OPEN)]
                word.append("\x01$'%s\x02" % raw)
                begun, quoted_word, i = True, True, j
            elif t.startswith('$"', i):     # bash reads the string, plain sh a $ and then the string
                value, i = self.quoted(i + 2, depth)
                key = '$"' + value.replace("\x01", ".").replace("\x02", ".")
                self.values.setdefault(key, []).extend([value, "$" + value])     # "$x" and ".x." share a key
                word.append("\x01%s\x02" % key)
                begun = quoted_word = True
            elif c in "$`":
                value, i = self.dollar(i, depth)
                word.append(value)
                begun = True
            elif c == "#":
                if begun:
                    word.append(c)
                    i += 1
                else:
                    j = self.find("\n", i)
                    i = n if j < 0 else j
            elif items is not None and (c in "|&;(" or c in "<>" and t[i + 1:i + 2] != "("):
                self.out.gap(self.path, self.line(i), "it has a list this tool can't read",
                             "Shells skip a list with a mistake in it, and go on after it.")
                end_cmd()
                i += 1
            elif c in "|&;":
                if c == "&" and (t.startswith("&>", i) or redirect.endswith(("<", ">"))):
                    i += 1
                    continue
                two = t[i:i + 2]
                end_cmd(fed=c == "|" and two != "||")
                i += 2 if two in ("||", "&&", ";;", "|&") else 1
            elif c in "<>":
                if t.startswith(("<(", ">("), i):
                    if over(self.out, NESTING, depth, self.path, self.line(i)):
                        i += 2
                        continue
                    i = self.parse(i + 2, ")", depth + 1)
                    word.append(OPEN)
                    begun = True
                    continue
                if begun and "".join(word).isdigit():
                    word, begun = [], False
                end_word()
                redirect = REDIRECT.match(t, i).group()
                i += len(redirect)
            elif c == "(":
                named = cmd.words + ["".join(word)] * begun
                if t.startswith("()", i) and (len(named) == 1 or named[:1] == ["function"]):
                    self.functions.add(named[-1])
                    cmd.words, word, begun, i = [], [], False, i + 2
                elif over(self.out, NESTING, depth, self.path, self.line(i)):
                    i += 1
                elif begun and word[-1].endswith("="):      # an array
                    listed: List[Cmd] = []
                    i = self.parse(i + 1, ")", depth + 1, listed)
                    word.append(" ".join(w for x in listed for w in x.words))
                else:
                    end_cmd()
                    double, known = t.startswith("((", i), len(self.cmds)
                    i = self.parse(i + 1, ")", depth + 1)
                    for c in self.cmds[known:] if double else ():     # (( ... )): it can be a sum
                        self.sums.append((c.line, " ".join([*c.words, c.stdin or "", *c.writes])))
            else:                                           # ")"
                i += 1
                if "".join(word) == "esac" or cmd.words[:1] == ["esac"]:
                    end_cmd()
                if items is None and cases + (cmd.words[:1] == ["case"]) > 0:       # "pattern)" in a case
                    cases += cmd.words[:1] == ["case"]
                    cmd.words, word, begun = [], [], False
                    continue
                end_cmd()
                if close:
                    return i
        end_cmd()
        self.bodies(n, depth)
        if close:
            self.unclosed(n, "bracket")
        return n + 1

    def bodies(self, i: int, depth: int) -> int:
        """Read the here-documents that start at line start ``i``."""
        waiting, self.heredocs = self.heredocs, []
        for cmd, end, tabs, literal in waiting:
            start = i
            while True:
                j = self.t.find("\n", i)
                line = self.t[i:] if j < 0 else self.t[i:j]
                stop = (line.lstrip("\t") if tabs else line).rstrip("\r") == end
                if stop or j < 0:
                    cmd.text = self.t[start:i if stop else len(self.t)]
                    i = len(self.t) if j < 0 else j + 1
                    break
                i = j + 1
            if not literal and ("$(" in cmd.text or "`" in cmd.text):
                sub = Shell("", self.out, self.path, self.line(start), depth)
                sub.t = cmd.text.replace('"', " ")
                sub.starts = [0] + [m.end() for m in NEWLINE.finditer(sub.t)]
                sub.quoted_all(depth)
                self.cmds.extend(sub.cmds)
        return i

    def quoted_all(self, depth: int) -> None:
        for m in SUBSTITUTION.finditer(self.t):
            if m.start() >= getattr(self, "done", 0):
                self.done = self.dollar(m.start(), depth)[1]


# --------------------------------------------------------------------------
# JavaScript and Python
# --------------------------------------------------------------------------
_IDENT = re.compile(r"(?<![\w$])[A-Za-z_$][\w$]*")
_GAP_SPACE = re.compile(r"\s*")
_STRING = re.compile(r"\"((?:[^\"\\\n]|\\.)*)\"|'((?:[^'\\\n]|\\.)*)'", re.S)
_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]+)\}|(.))", re.S)
_TRIPLE = re.compile(r"\"\"\"(.*?)\"\"\"|'''(.*?)'''", re.S)
_CODE_ASSIGN = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::\s*[\w.\[\] |]+)?([-+*/|&?]*)=(?![=>])")
_PARAMS = re.compile(r"(?:\b(if|while|switch|for|elif)\s*)?\(([^()]*)\)\s*(?:=>|\{|->|:)|\{([^{}]*)\}\s*(?:=(?!=)|from\b)|"
                     r"(?<![\w$])([\w$]+)\s*=>|\bfor\s*\(?\s*(?:(?:const|let|var)\s+)?([\w$, ]+?)\s+(?:of|in)\b|"
                     r"\bas\s+([\w$]+)|\bimport\s+([\w$]+)")
_JS_MODS = {
    "child_process": {"exec": "sh", "execSync": "sh", "spawn": "words", "spawnSync": "words", "execFile": "words",
                      "execFileSync": "words", "fork": "node"},
    "execa": {"": "words", "execa": "words", "execaSync": "words", "sync": "words", "command": "sh",
              "commandSync": "sh", "execaCommand": "sh", "execaCommandSync": "sh", "execaNode": "node", "node": "node",
              "$": "sh"},
    "cross-spawn": {"": "words", "sync": "words", "spawn": "words"}, "shelljs": {"exec": "sh"},
    "zx": {"$": "sh"}, "tinyexec": {"x": "words", "exec": "words"},
    "vm": dict.fromkeys(("runInNewContext", "runInThisContext", "runInContext", "Script", "compileFunction"), "code"),
    "worker_threads": {"Worker": "node"}, "piscina": {"Piscina": "node", "": "node"},
    "module": {"createRequire": "require", "_load": "import", "register": "import", "runMain": "import"}}
_PY_MODS = {
    "subprocess": dict.fromkeys(("run", "call", "check_call", "check_output", "Popen", "getoutput",
                                 "getstatusoutput"), "words"),
    "os": {**dict.fromkeys(("system", "popen", "startfile"), "sh"), **dict.fromkeys(
        [a + b for a in ("exec", "spawn", "posix_spawn") for b in ("", "p", "v", "ve", "vp", "vpe", "l", "le", "lp",
                                                                  "lpe")], "os")},
    "pty": {"spawn": "words"}, "asyncio": {"create_subprocess_exec": "all", "create_subprocess_shell": "sh"},
    "runpy": {"run_path": "python", "run_module": "module"},
    "pkgutil": {"resolve_name": "module"}, "builtins": {"__import__": "module", "exec": "code", "eval": "code"},
    "importlib": {"import_module": "module", "spec_from_file_location": "second"},
    "ctypes": {"CDLL": "file", "cdll": "file", "PyDLL": "file"}}
_QUIET_MODS = {"os", "asyncio", "module", "importlib", "ctypes", "pkgutil", "builtins", "zx", "worker_threads"}   # often only passed around
_JS_BIND = re.compile(
    r"(?<![\w$])((?:\{[^{}]*\}|\*\s*as\s+[\w$]+|[\w$]+)(?:\s*,\s*(?:\{[^{}]*\}|\*\s*as\s+[\w$]+))?)\s*"
    r"(?:from\s*|=\s*(?:await\s+)?(?:require|import)\s*\(\s*)([\"'`])(?:node:)?(%s)\2\s*\)?(\s*\.\s*[\w$]+(?!\s*[(\w$]))?"
    % "|".join(_JS_MODS))
_JS_THEN = re.compile(r"(?<![\w$.])import\s*\(\s*([\"'`])(?:node:)?(%s)\1\s*\)\s*\.\s*(?:then|finally|catch)\b" % "|".join(_JS_MODS))
_JS_BIND_BRACE = re.compile(r"\{([^{}]*)\}")
_PY_IMPORT = re.compile(r"^[ \t]*(?:from[ \t]+([\w.]+)[ \t]+)?import[ \t]+(\([^()]*\)|(?:\\\r?\n|[^\n#;])+)", re.M)
_PY_INLINE_IMPORT = re.compile(r"[;:][ \t]*(?:from[ \t]+([\w.]+)[ \t]+)?import[ \t]+(\([^()]*\)|(?:\\\r?\n|[^\n#;])+)")
_PY_REMARK = re.compile(r"""\"{3}(?:[^\\"]|\\[\s\S]|"(?!""))*(?:\"{3}|\\?\Z)|'{3}(?:[^\\']|\\[\s\S]|'(?!''))*(?:'{3}|\\?\Z)|"""
                        r""""(?:[^"\\\n]|\\[\s\S])*"?|'(?:[^'\\\n]|\\[\s\S])*'?|(#[^\n]*)""")      # strings, to pass over them
_PY_COMMENT = re.compile(r"#[^\n]*|\\")
_JS_FROM = re.compile(r"(?<![\w$.])(?:from|import)\s*([\"'])([^\"'\n]+)\1")
_CREATED = re.compile(r"(?<![\w$])([\w$]+)\s*=\s*(?:[\w$]+\.)?createRequire\s*\(")
_PROMISIFY = re.compile(r"(?<![\w$])([\w$]+)\s*=\s*(?:[\w$]+\.)*promisify\s*\(\s*([\w$]+)(?:\.([\w$]+))?\s*\)")
_RENAME = re.compile(r"(?<![\w$])([\w$]+)\s*=\s*([\w$]+)(?:\.([\w$]+))?[ \t]*(?=[;,\n]|$)")
_AS = re.compile(r"\s*([\w$.]+)\s*(?:(?::|\bas\b)\s*([\w$]+))?")
_END = re.compile(r"\s*(?:[,;)\]}\n]|$)")
_WHOLE_COMMENT = {"js": re.compile(r"^[ \t]*//", re.M), "py": re.compile(r"^[ \t]*#", re.M)}
_FOLDER = {
    "js": re.compile(r"(?<![\w$.])(cwd)\s*(?::|(?=[,}]))\s*|\bprocess\s*\.\s*chdir\s*\(\s*|\b(?:shell|sh|shelljs)\s*\.\s*cd\s*\(\s*"),
    "py": re.compile(r"(?<![\w.])(cwd)\s*=(?!=)\s*|\bos\s*\.\s*chdir\s*\(\s*|"
                     r"\bsys\s*\.\s*(path)\s*(?:\.\s*(?:insert\s*\([^,()]*,|append\s*\(|extend\s*\()|\+=|\[[^\]]*\]\s*=)\s*")}
_NO_FOLDER = {"\x01%s\x02" % w for w in ("None", "undefined", "null", "string", "str", "Path", "Optional")}


class Code:
    """Finds the places in JavaScript or Python that load a file or start a command."""

    def __init__(self, text: str, lang: str, path: str, out: Reading) -> None:
        self.t, self.lang, self.path, self.out = text, lang, path, out
        self.starts = [0] + [m.end() for m in NEWLINE.finditer(text)]
        self.assigned: Dict[str, List[Tuple[int, str]]] = {}
        for m in _CODE_ASSIGN.finditer(text):
            self.assigned.setdefault(m.group(1), []).append((m.end(), m.group(2)))
        self.bound = {w for m in _PARAMS.finditer(text) if not (m.group(1) and m.group(1) != "for")
                      for g in m.groups()[1:] if g for w in _IDENT.findall(g)}
        self.members = set()                # bound names that are reached through an object: this.cp
        self.calls: List[tuple] = []        # (kind, args, line)
        self.mods: Dict[str, str] = {}      # a name that stands for a module
        self.fns: Dict[str, str] = {}       # a name that stands for a starter, and its kind
        self.imports: List[Tuple[str, int]] = []
        self.table = _JS_MODS if lang == "js" else _PY_MODS

    def line(self, i: int) -> int:
        return bisect.bisect_right(self.starts, i)

    def gap(self, i: int, what: str, why: str = "") -> None:
        line = self.line(i)
        end = self.starts[line] if line < len(self.starts) else len(self.t)
        if not over(self.out, CODE_LINE, end - self.starts[line - 1], self.path, line):
            self.out.gap(self.path, line, what, why or "What it does is only known while it runs.")

    # -- values ------------------------------------------------------------
    def skip(self, i: int) -> int:
        return _GAP_SPACE.match(self.t, i).end()

    def string(self, i: int, depth: int = 0) -> Optional[Tuple[str, int]]:
        t = self.t
        prefix = PY_PREFIX.match(t, i) if self.lang == "py" else None
        if prefix:
            i = prefix.end()
        raw = bool(prefix and "r" in prefix.group().lower())
        if self.lang == "py" and t.startswith(('"""', "'''"), i):
            m = _TRIPLE.match(t, i)
        elif t.startswith("`", i):
            parts, j = [], i + 1
            while j < len(t) and t[j] != "`":
                m = TEMPLATE_PART.match(t, j)
                if m:
                    parts.append(m.group())
                    j = m.end()
                    continue
                value, k = self.value(j + 2, depth + 1) if j + 2 < len(t) else (OPEN, len(t))
                if t.startswith("}", self.skip(k)) and isinstance(value, str) and value != OPEN:
                    parts.append(value)
                    j = self.skip(k) + 1
                else:
                    parts.append(OPEN)
                    j = t.find("}", j)
                    if j < 0:
                        break
                    j += 1
            return _ESCAPE.sub(_unescape, "".join(parts)), j + 1 if j >= 0 else len(t)
        else:
            m = _STRING.match(t, i)
        if not m:
            return None
        s = m.group(1) if m.group(1) is not None else m.group(2)
        if prefix and "f" in prefix.group().lower():
            s = PY_FIELD.sub(OPEN, s)
        return (s if raw else _ESCAPE.sub(_unescape, s)), m.end()

    def value(self, i: int, depth: int = 0):
        """The literal value at ``i`` (a string with marks, or a list), and where it ends. Anything else is
        OPEN, and the text after it isn't searched for its end."""
        if over(self.out, NESTING, depth, self.path, self.line(i)):
            return OPEN, i
        value, i = self.atom(self.skip(i), depth)
        while value != OPEN:
            j = self.skip(i)
            if self.t.startswith("+", j) or (self.lang == "py" and self.t.startswith("/", j)):
                more, i = self.atom(self.skip(j + 1), depth)
                if not (isinstance(value, str) and isinstance(more, str)):
                    return OPEN, i
                value += more if self.t[j] == "+" else "/" + more
            elif self.t.startswith((".parent", ".resolve()", ".absolute()", ".as_posix()", ".toString()"), j):
                m = MEMBER.match(self.t, j)
                value, i = (value + "/.." if m.group(1) == "parent" else value), m.end()
            else:
                break
        return value, i

    def atom(self, i: int, depth: int):
        t = self.t
        got = self.string(i, depth)
        if got:
            return got
        if t.startswith(("[", "("), i):
            items, close = [], "]" if t[i] == "[" else ")"
            i = self.skip(i + 1)
            while i < len(t) and t[i] != close:
                value, i = self.value(i, depth + 1)
                items.append(value if isinstance(value, str) else OPEN)
                i = self.skip(i)
                if not t.startswith(",", i):
                    if not t.startswith(close, i):
                        return items + [OPEN], i
                    break
                i = self.skip(i + 1)
            return (items[0] if close == ")" and len(items) == 1 else items), i + 1
        m = DOTTED.match(t, i)
        if not m:
            return OPEN, i
        name, end = BLANK.sub("", m.group(1)), m.end()
        here = ROOT + posixpath.dirname(self.path)
        if name in ("__dirname", "import.meta.dirname"):
            return here, end
        if name in ("__filename", "__file__", "import.meta.filename", "import.meta.url"):
            return ROOT + self.path, end
        if name in ("process.execPath", "process.argv0"):
            return "node", end
        if name == "sys.executable":
            return "python", end
        if name in ("process.env.npm_execpath", "process.env.npm_node_execpath"):
            return "npm" if "node" not in name else "node", end
        if name in ("process.cwd", "os.getcwd", "Path.cwd") and t.startswith("()", end):
            return ROOT, end + 2
        last = name.rsplit(".", 1)[-1]
        if not t.startswith("(", self.skip(end)):
            if "." not in name:
                return "\x01%s\x02" % name, end
            return OPEN, end
        if last in ("join", "resolve", "dirname", "abspath", "realpath", "normalize", "Path", "PurePath", "str",
                    "fspath", "fileURLToPath", "URL", "String", "normpath", "split", "quote", "escape"):
            args, close = self.atom_args(self.skip(end), depth)
            if args and all(isinstance(a, str) for a in args):
                if last == "dirname":
                    return args[0] + "/..", close
                if last == "URL":
                    return (args[1] + "/../" + args[0] if len(args) > 1 else OPEN), close
                if last == "split":
                    return OPEN, close
                return "/".join(a for a in args if a), close
        return OPEN, end

    def atom_args(self, i: int, depth: int = 0) -> Tuple[list, int]:
        """The arguments of the call whose bracket is at ``i``, up to the first that isn't literal."""
        t, args = self.t, []
        i = self.skip(i + 1)
        while i < len(t) and t[i] != ")":
            value, i = self.value(i, depth + 1)
            if not _END.match(t, i):
                value = OPEN
            args.append(value)
            i = self.skip(i)
            if value == OPEN or not t.startswith(",", i):
                break
            i = self.skip(i + 1)
        return args, i + 1

    def lookup(self, name: str) -> List[str]:
        """Every value a variable is given in this file; OPEN among them if it can hold something else."""
        values = [OPEN] if name in self.bound or name not in self.assigned else []
        for at, op in self.assigned.get(name, ()):
            value, end = self.value(at)
            if op or not _END.match(self.t, end):
                value = OPEN
            values.append(" ".join(value) if isinstance(value, list) else value)
        return list(dict.fromkeys(values))

    def folders(self) -> List[tuple]:
        """(value, place, "cwd" or "path") wherever the code sets the folder that programs or modules are found in."""
        out = []
        for m in _FOLDER[self.lang].finditer(self.t):
            if self.line(m.start()) in self.comments:
                continue
            short = m.group(1) and self.t.startswith((",", "}"), m.end())       # {cwd}
            value, end = ("\x01cwd\x02", m.end()) if short else self.value(m.end())
            if isinstance(value, str) and value in _NO_FOLDER:
                continue
            out.append((value if _END.match(self.t, end) else OPEN, m.start(), "path" if self.lang == "py" and m.group(2) else "cwd"))
        return out

    # -- places ------------------------------------------------------------
    def scan(self) -> "Code":
        t = self.t
        self.bind()
        comments = self.comments = {self.line(m.start()) for m in _WHOLE_COMMENT[self.lang].finditer(t)}
        declared = self.declared
        for m in _IDENT.finditer(t):
            name, i = m.group(), m.start()
            if name not in self.fns and name not in self.mods and name not in _WATCH[self.lang]:
                continue
            before = t[i - 1:i]
            if self.line(i) in comments or i in declared or (before and before in "\"'" and t[m.end():m.end() + 1] == before):
                continue
            j = self.skip(m.end())
            own = before != "." or name in self.members or t.endswith(("this.", "self.", "exports."), 0, i)
            if name in self.mods and own:
                self.module_use(self.mods[name], i, j)
            elif name in self.fns and own:
                self.starter_use(self.fns[name], i, j, name)
            elif name in _WATCH[self.lang]:
                self.watched(name, i, j, before)
        if self.lang == "js":
            for m in _JS_FROM.finditer(t):
                if self.line(m.start()) not in comments:
                    self.imports.append((m.group(2), self.line(m.start())))
        return self

    def bind(self) -> None:
        t, self.declared = self.t, set()
        found = []
        if self.lang == "js":
            for m in _JS_THEN.finditer(t):
                if m.group(2) not in _QUIET_MODS:
                    self.gap(m.start(), "it loads %s, which starts programs, and hands it to other code" % m.group(2))
            for m in _JS_BIND.finditer(t):
                if not m.group(4) and t.startswith((".", "?.", "["), self.skip(m.end())) and "(" in m.group():
                    continue                # x = require("child_process").exec(...): a start, found by scan()
                if t[m.start() - 1:m.start()] == ".":
                    self.members.add(m.group(1))
                self.declared.update(x.start() for x in _IDENT.finditer(t, m.start(), m.end()))
                left, mod, prop = m.group(1), m.group(3), (m.group(4) or "").strip(" \t\n.")
                braces = _JS_BIND_BRACE.search(left)
                plain = _JS_BIND_BRACE.sub("", left).replace("*", " ").strip(" ,\n\t")
                plain = plain.split()[-1] if plain else ""
                if plain:
                    found.append((plain, mod, prop or None))
                if braces:
                    for part in braces.group(1).split(","):
                        a = _AS.match(part)
                        if a:
                            found.append((a.group(2) or a.group(1), mod, a.group(1)))
        else:
            bare = _PY_REMARK.sub(lambda x: " " * len(x.group()) if x.group(1) else x.group(), t)      # a remark can hold brackets; a string can hold a "#"
            both = {(m.start(), m.group()): m for s in dict.fromkeys((t, bare)) for rx in (_PY_IMPORT, _PY_INLINE_IMPORT) for m in rx.finditer(s)}
            whole = {m.start() for m in both.values() if m.group(2)[0] != "(" or ")" in m.group(2)}
            for m in both.values():
                if m.start() not in whole:
                    self.gap(m.start(), "it imports something in a way this tool doesn't follow")
                self.declared.update(x.start() for x in _IDENT.finditer(t, m.start(), m.end()))
                mod = m.group(1)
                for part in _PY_COMMENT.sub(" ", m.group(2)).strip("() \t\r\n").split(","):
                    a = _AS.match(part)
                    if part.strip() == "*" and mod:
                        self.imports.append((mod, self.line(m.start())))
                        found += [(k, mod.split(".")[0], k) for k in self.table.get(mod.split(".")[0], ())]
                        continue
                    if not a:
                        if part.strip():
                            self.gap(m.start(), "it imports something in a way this tool doesn't follow")
                        continue
                    full = "%s%s%s" % (mod, "" if mod.endswith(".") else ".", a.group(1)) if mod else a.group(1)
                    self.imports.append((full, self.line(m.start())))
                    top = (mod or a.group(1)).split(".")[0]
                    if top in self.table:
                        found.append((a.group(2) or a.group(1).split(".")[0], top, a.group(1) if mod else None))
        for name, mod, prop in found:
            kinds = self.table[mod]
            if prop in (None, "default"):
                self.mods[name] = mod
            elif prop in kinds:
                self.fns[name] = kinds[prop]
            elif prop == "promises":
                self.mods[name] = mod
        for m in itertools.chain(_PROMISIFY.finditer(t), _RENAME.finditer(t)):
            new, old, prop = m.groups()
            kind = self.fns.get(old) if not prop else self.table.get(self.mods.get(old, ""), {}).get(prop)
            if kind:
                self.fns[new] = kind
            elif not prop and old in self.mods:
                self.mods[new] = self.mods[old]
            else:
                continue
            if t[m.start() - 1:m.start()] == ".":
                self.members.add(new)
            self.declared.update(x.start() for x in _IDENT.finditer(t, m.start(), m.end()))
        for m in _CREATED.finditer(t):
            self.fns[m.group(1)] = "import"
            self.declared.update(x.start() for x in _IDENT.finditer(t, m.start(), m.end()))

    def module_use(self, mod: str, i: int, j: int) -> None:
        t, kinds = self.t, self.table[mod]
        m = ATTRIBUTE.match(t, j)
        while m and m.group(1) in ("util", "default", "promises"):
            m = ATTRIBUTE.match(t, m.end())
        if m:
            if m.group(1) in kinds:
                self.starter_use(kinds[m.group(1)], i, m.end(), m.group(1))
        elif t.startswith("[", j):
            value, end = self.value(j + 1)
            if isinstance(value, str) and value in kinds and t.startswith("]", self.skip(end)):
                self.starter_use(kinds[value], i, self.skip(self.skip(end) + 1), value)
            else:
                self.gap(i, "it picks a function of %s by a name put together while it runs" % mod)
        elif "" in kinds:
            self.starter_use(kinds[""], i, j, mod)
        elif mod not in _QUIET_MODS:
            self.gap(i, "it hands %s, which starts programs, to other code" % mod)

    def starter_use(self, kind: str, i: int, j: int, name: str) -> None:
        if self.t.startswith("`", j):
            self.calls.append((kind, [self.string(j)[0]], self.line(i), i))
        elif self.t.startswith("(", j):
            args, end = self.atom_args(j)
            if kind == "require":           # createRequire(...)("./x")
                end = self.closing(j, end)
                if self.t.startswith("(", end):
                    self.calls.append(("import", self.atom_args(end)[0][:1], self.line(i), i))
                else:
                    self.gap(i, "it makes a loader of its own and hands it to other code")
            else:
                self.calls.append((kind, args, self.line(i), i))
        elif self.t[max(0, i - 40):i].rstrip().endswith("typeof"):
            return
        elif not self.t.startswith(":" if self.lang == "js" else "=", j) or kind == "code" or self.t[
                max(0, i - 40):i].rstrip().endswith("?"):
            self.gap(i, "it hands %s, which starts programs or loads code, to other code" % name)

    def closing(self, i: int, end: int) -> int:
        """Where the bracket at ``i`` closes, if ``end`` isn't that place already."""
        if self.t[end - 1:end] == ")":
            return self.skip(end)
        depth = 0
        for k in range(i, len(self.t)):
            if over(self.out, CODE_LINE, k - i, self.path, self.line(i)):
                break
            depth += (self.t[k] == "(") - (self.t[k] == ")")
            if not depth:
                return self.skip(k + 1)
        return len(self.t)

    def watched(self, name: str, i: int, j: int, before: str) -> None:
        t = self.t
        call = t.startswith("(", j)
        if self.lang == "js":
            if name == "require":
                if t.startswith((".resolve", "?.("), j):
                    j = t.find("(", j)
                    call = j > 0
                if call:
                    args, end = self.atom_args(j)
                    self.load(args[:1] or [OPEN], i, end)
                elif t.startswith(("[", ".call", ".apply", ".extensions", ".cache"), j) or (
                        not t.startswith((".", ":", "=", "?", "]"), j) and before != "."
                        and not t.startswith("typeof", max(0, i - 7))):
                    self.gap(i, "it hands require, which loads code, to other code")
            elif name == "import" and call:
                args, end = self.atom_args(j)
                self.load(args[:1] or [OPEN], i, end)
            elif name == "eval" and call and before != "." or name == "Function" and call and before != ".":
                self.gap(i, "it runs text as code (%s)" % name)
            elif name in ("binding", "dlopen", "_compile") and call and before == ".":
                self.gap(i, "it loads code through one of Node's inner doors (%s)" % name)
        elif before != "." and call:
            args = self.atom_args(j)[0]
            if name == "__import__":
                self.load(args[:1] or [OPEN], i, j)
            elif name in ("exec", "eval", "execfile"):
                m = READ_CALL.match(t, j)
                got = self.atom_args(m.end() - 1)[0][:1] if m and not m.group(1) else []
                if got and got[0] != OPEN:
                    self.calls.append(("python", got, self.line(i), i))
                else:
                    self.gap(i, "it runs text as code (%s)" % name)
            elif name == "getattr" and (FIRST_ARG.match(t, j) or [""])[1] in self.mods:
                self.gap(i, "it picks a function by a name put together while it runs")
        elif name == "__builtins__" and before != ".":
            self.gap(i, "it reaches Python's own functions in a roundabout way")

    def load(self, args: list, i: int, end: int) -> None:
        """``require(x)``, ``import(x)`` or ``__import__(x)``."""
        value = args[0]
        mod = value[5:] if isinstance(value, str) and value.startswith("node:") else value
        if isinstance(mod, str) and mod in self.table and i not in self.declared:
            self.module_use(mod, i, self.skip(end)) if self.t[self.skip(end):self.skip(end) + 1] in (".", "[") else \
                (mod in _QUIET_MODS or self.gap(i, "it loads %s, which starts programs, in a way that isn't followed" % mod))
        else:
            self.calls.append(("import", [value], self.line(i), i))


_WATCH = {"js": {"require", "import", "eval", "Function", "binding", "dlopen", "_compile"},
          "py": {"__import__", "exec", "eval", "execfile", "getattr", "__builtins__"}}


def _unescape(m: "re.Match[str]") -> str:
    code = m.group(1) or m.group(2) or m.group(3)
    if code:
        return chr(int(code, 16)) if int(code, 16) < 0x110000 else "?"
    return {"n": "\n", "t": "\t", "\n": ""}.get(m.group(4), m.group(4))


# --------------------------------------------------------------------------
# Following
# --------------------------------------------------------------------------
def language(path: str, text: str, default: str = "sh") -> str:
    """How a started file is read: by its first line, then its name."""
    m = _SHEBANG.match(text)
    if m:
        words = set(SLASHES.split(m.group()))
        for lang, names in (("sh", SH - {"fish"}), ("js", JS)):
            if words & names:
                return lang
        return "py" if any(w.startswith("python") for w in words) else "other"
    name = path.rsplit("/", 1)[-1].lower()
    if name in _OTHER_NAMES:
        return "other"
    if name.startswith(("dockerfile", "containerfile")) or name.endswith(".dockerfile"):
        return "docker"
    return LANG.get("." + name.rsplit(".", 1)[1] if "." in name.lstrip(".") or name == ".envrc" else "", default)


# The line that husky up to version 8 put in every hook, as a whole. "husky install" writes the file it loads.
HUSKY_LINE = re.compile(r'''\. "\$\(dirname (?:-- )?"\$0"\)/_/husky\.sh"\s*''')


def _only_opened(text: str) -> set:
    """The well-known text files that code uses for nothing but opening them."""
    if not PLAIN_NAME.search(text) or _RUNS_TEXT.search(text):
        return set()
    opened = Counter(posixpath.basename(m.group(1) or m.group(2)) for m in _OPENED.finditer(text))
    named = Counter(m.group() for m in PLAIN_NAME.finditer(text))
    return {n for n in named if opened[n] == named[n]}


class Reach:
    """Follows starts through one repo. ``repo`` offers ``files`` (path -> anything), ``folders``,
    ``unopened`` (folders that were not walked), ``text(path)`` (None if it can't be read as text) and
    ``package(path)`` (a package.json as a dict, with its key lines).

    Every file that something names goes through ``read_file``, and ``follow`` checks at the end that it did.
    A name that can mean several files means all of them, so a file that is added can't hide another."""

    def __init__(self, repo) -> None:
        self.repo = repo
        self.lower: Dict[str, List[str]] = {}
        self.base: Dict[str, List[str]] = {}        # the last part of a path, in lower case -> the paths
        for f in repo.files:
            self.lower.setdefault(f.lower(), []).append(f)
            self.base.setdefault(posixpath.basename(f).lower(), []).append(f)
        self.cache: Dict[tuple, Reading] = {}
        self.husky: Dict[str, set] = {}
        self.broken: List[str] = []                 # tsconfig files that don't parse
        self.packages = {posixpath.dirname(p): repo.package(p) for p in repo.files
                         if p.rsplit("/", 1)[-1] == "package.json"}
        self.bins: Dict[str, List[str]] = {}
        self.named: Dict[str, List[str]] = {}
        self.short: List[Tuple[str, str, str, List[str]]] = []     # short import names: before *, after *, folder, targets
        for folder, (data, _) in self.packages.items():
            name, bins = data.get("name"), data.get("bin")
            if isinstance(name, str):
                self.named.setdefault(name, []).append(folder)
                bins = {name.rsplit("/", 1)[-1]: bins} if isinstance(bins, str) else bins
            for key, value in (bins.items() if isinstance(bins, dict) else ()):
                if isinstance(value, str):
                    self.bins.setdefault(key, []).append(posixpath.normpath(posixpath.join(folder, value)))
            self.shorten(data.get("imports"), folder)
        for p in repo.files:
            if TSCONFIG.fullmatch(posixpath.basename(p)):
                options = repo.package(p)[0].get("compilerOptions")
                self.broken += [p] if p in repo.broken else []
                options = options if isinstance(options, dict) else {}
                root = posixpath.join(posixpath.dirname(p), str(options.get("baseUrl") or "."))
                self.shorten(options.get("paths"), root)
                if options.get("baseUrl"):
                    self.shorten({"*": ["*"]}, root)

    def shorten(self, table, folder: str) -> None:
        for name, targets in table.items() if isinstance(table, dict) else ():
            before, star, after = name.partition("*")
            self.short.append((before, after if star else OPEN, folder, _leaves(targets)))

    # -- names to files ------------------------------------------------------
    def lookup(self, path: str, tries=("",)) -> List[str]:
        """Every file ``path`` can mean, with each of the endings that a program tries."""
        path = posixpath.normpath(path).lower() if path else "."
        return [f for end in tries for f in self.lower.get((path + end if path != "." else end).lstrip("/"), ())]

    def resolve(self, word: str, bases, tries=("",)) -> List[str]:
        """The repo files ``word`` can mean, seen from each of ``bases``."""
        if not word or OPEN in word or "\n" in word:
            return []
        word = word.replace("\\", "/")
        if ROOT in word:
            return self.lookup(word.rsplit(ROOT, 1)[1].lstrip("/") or ".", tries)
        if word.startswith(("/", "~")) or SCHEME.match(word):
            return []
        return list(dict.fromkeys(f for base in _real(bases) for f in self.lookup(posixpath.join(base, word), tries)))

    def javascript(self, word: str, bases) -> List[str]:
        """What Node, a bundler or a TypeScript runner can load under this name."""
        found = self.resolve(word, bases, _JS_TRY)
        stem, end = posixpath.splitext(word)
        if end in (".js", ".mjs", ".cjs", ".jsx"):
            found += self.resolve(stem, bases, (".ts", ".tsx", ".mts", ".cts"))
        for folder in self.folders_of(word, bases):
            found += self.entries(folder)
        return list(dict.fromkeys(found))

    def entries(self, folder: str, sub: str = "") -> List[str]:
        """The files that a package's package.json gives out, by its main file or under the name ``sub``."""
        data = self.packages.get("" if folder == "." else folder, ({}, {}))[0]
        exports = data.get("exports")
        if sub:
            names = [k for k in exports if k.startswith(".") and fnmatch.fnmatchcase("./" + sub, k)] if isinstance(
                exports, dict) else []
            targets = [t.replace("*", sub[len(k.partition("*")[0]) - 2:]) if "*" in k else t for k in names
                       for t in _leaves(exports[k])] + [sub]
        else:
            main = {k: v for k, v in exports.items() if not k.startswith("./")} if isinstance(exports, dict) else exports
            targets = _leaves([data.get("main"), data.get("module"), main]) + (["index"] if folder != "." else [])
        return [f for t in targets for f in self.resolve(t, [folder], _JS_TRY)]

    def folders_of(self, word: str, bases) -> List[str]:
        """The repo folders ``word`` can mean."""
        if not word or OPEN in word or word.startswith(("/", "~")):
            return []
        inside = word.rsplit(ROOT, 1)[1].lstrip("/") if ROOT in word else None
        paths = [posixpath.normpath(inside or ".")] if inside is not None else [
            posixpath.normpath(posixpath.join(b, word)) for b in _real(bases)]
        return [p for p in dict.fromkeys(paths) if p in self.repo.folders or p == "."]

    def names(self, text: str, bases, lang: str = "") -> List[Tuple[str, int]]:
        """Repo files whose name stands in ``text`` as a word or a quoted string, in any language."""
        found: Dict[str, int] = {}
        bases = _real(bases)
        for rx in (_PATHLIKE, _QUOTED):
            for m in rx.finditer(text):
                word = m.group() if rx is _PATHLIKE else m.group(1) or m.group(2) or ""
                if rx is _PATHLIKE and lang != "sh" and "." not in word and "/" not in word or not word.strip("./"):
                    continue
                for w in dict.fromkeys((word, word.rstrip("."), word.strip("\\"), word.replace("\\", ""))):
                    if posixpath.basename(w.replace("\\", "/")).lower() in self.base:
                        for path in self.resolve(w, bases):
                            found.setdefault(path, m.start())
                if lang == "js" and rx is _QUOTED and word.startswith(("./", "../")):     # some other loader's argument
                    for path in self.javascript(word, bases):
                        found.setdefault(path, m.start())
        starts = [0] + [m.end() for m in NEWLINE.finditer(text)]
        return [(p, bisect.bisect_right(starts, i)) for p, i in found.items()]

    # -- one start -------------------------------------------------------------
    def follow(self, start, report) -> None:
        """Fill in ``start.files``, ``start.programs`` and ``start.steps``."""
        queue = deque()
        seen, listed, read, started, unread, js = set(), set(), set(), set(), set(), False

        def take(reading: Reading) -> None:
            for (path, line, what), why in reading.gaps.items():
                report.gap(path, line, what, why)
            for p in reading.programs:
                if p not in start.programs:
                    start.programs.append(p)
            for step in reading.steps:
                if step not in seen:
                    seen.add(step)
                    start.steps.append(step)
                    queue.append(("text",) + step[:5])
            for f in reading.files:
                if f.path not in self.repo.files:
                    self.missing(f.path, f.source, f.line, report)
                    continue
                if f.path not in listed:
                    listed.add(f.path)
                    start.files.append(f)
                key = ("file", f.path, f.lang, f.cwd or reading.cwd)
                if f.lang and key not in seen:
                    seen.add(key)
                    queue.append(key)

        first = Reading((start.cwd,))
        first.files.extend(start.given)
        take(first)
        if start.command and start.lang:
            queue.append(("text", start.command, start.lang, start.path, start.line, first.cwd))
        while queue:
            report.step(start.path)
            kind, *rest = queue.popleft()
            key = tuple(rest)
            if key not in self.cache:
                self.cache[key] = self.read_file(*rest) if kind == "file" else self.read_text(*rest)
            js = js or self.cache[key].js
            if kind == "file":              # one file can be read as text here and started there
                (read if self.cache[key].read else unread).add(rest[0])
                if self.cache[key].read and rest[1] not in ("named", "data"):
                    started.add(rest[0])
            take(self.cache[key])
        # The one place that decides whether following is complete: what is listed was read, or is listed again.
        for f in start.files:
            if (f.path not in read or f.path in unread - started) and f.how != MENTIONED:
                report.gap(f.path, 0, "it is started or named by what starts, and this tool did not read it",
                           "What it starts in turn isn't listed.")
        if self.broken and js:
            for p in self.broken:
                report.gap(p, 0, "it can give imports another meaning, and this tool couldn't read it",
                           "An import that looks like a package can be a file of this repo.")

    def read_file(self, path: str, lang: str, cwd: Tuple[str, ...]) -> Reading:
        """``lang`` is "auto" for a file that is started, whatever its name, and "named" for one that is only named
        in what starts: that is followed if it is a program at all."""
        out = Reading(cwd)
        text = self.repo.text(path)
        if text is None:
            out.read = True
            if lang != "named" or posixpath.splitext(path)[1].lower() in PROGRAM_EXT:
                out.gap(path, 0, "it is started, and it isn't text this tool can read",
                        "Compiled or binary files can do anything. Find out where it comes from.")
            return out
        if lang in ("auto", "named"):
            kind = language(path, text, "")
            if not kind and lang == "named" and not TOOL_CONFIG.search(path):
                return out                 # of no kind known here: the check in follow() lists it
            lang = kind if kind not in ("", "data") else "sh" if lang == "auto" else "data" if TOOL_CONFIG.search(path) else ""
        elif lang in ("sh", "js") and (_SHEBANG.match(text) or LANG.get(posixpath.splitext(path)[1]) == "other"):
            lang = language(path, text, lang) if language(path, text, lang) != "data" else lang
        return self.read_text(text, lang, path, 1, cwd, out)

    def read_text(self, text: str, lang: str, path: str, line: int, cwd: Tuple[str, ...],
                  out: Optional[Reading] = None) -> Reading:
        whole, out = out is not None, out or Reading(cwd)
        text = text.translate(_NOT_MARKS) if any(c in text for c in "\x00\x01\x02\x03\x04") else text
        out.here = posixpath.dirname(path)
        bases = list(dict.fromkeys([*cwd, "", out.here]))
        if "$PROJECT_DIR$" in text:            # the IDE's name for the repo
            text = text.replace("$PROJECT_DIR$/", "./").replace("$PROJECT_DIR$", ".")
        if lang == "sh":
            self.shell(text, path, line, bases, out)
        elif lang == "docker":
            self.docker(text, path, bases, out)
        elif lang in ("js", "py"):
            out.js = lang == "js"
            self.code(text, lang, path, line, bases, out)
        elif lang == "other":
            out.gap(path, 0 if whole else line, "it is started, and this tool doesn't follow its language",
                    "Only shell, JavaScript, TypeScript and Python are followed. Files it names are listed.")
        elif lang not in ("data", "names", ""):
            return out
        out.read = True
        opened = _only_opened(text) if lang in ("js", "py") else ()
        for name, at in self.names(text, bases, lang) if lang else ():
            if name != path:
                as_text = posixpath.basename(name) in opened
                out.files.append(File(name, path, at + line - 1, *((MENTIONED, "") if lang == "names" else ("names", "data" if as_text else "named")),
                                      out.at(bases)))
        return out

    # -- shell ----------------------------------------------------------------
    def shell(self, text: str, path: str, line: int, bases: List[str], out: Reading) -> None:
        sh = Shell(text, out, path, line)
        for cmd in sh.cmds:
            for w in cmd.words:
                m = _ASSIGN.match(w)
                if m:
                    sh.values.setdefault(m.group(1), []).append(OPEN if "+=" in m.group() else w[m.end():])
                elif cmd.words[0] not in EXPORTS:
                    break
            if cmd.words[:1] == ["for"] and cmd.words[2:3] == ["in"]:
                sh.values.setdefault(cmd.words[1], []).extend(cmd.words[3:])
        names = {"HERE": [ROOT + posixpath.dirname(path)], "PWD": [ROOT + b for b in _real(bases)], "0": [ROOT + path],
                 "BASH_SOURCE": [ROOT + path], "HOME": ["~"], **{v: [ROOT] for v in PROJECT_VARS}}
        for k, v in names.items():
            sh.values.setdefault(k, []).extend(v)
        lookup = self.values(lambda n: sh.values.get(n, [OPEN]), out, path, line)
        for at, total in sh.sums:
            self.held([total], lookup, path, at, out)
        self.commands(sh.cmds, lookup, path, bases, out, sh.functions)

    def held(self, texts: List[str], lookup, path: str, line: int, out: Reading) -> None:
        """Commands that stand in text, where bash runs them once the text is used as a number or a name."""
        if any(index_command(v) for t in texts for v in (self.expand(t, lookup, out, path, line) if lookup else [t])):
            out.gap(path, line, "it has a command inside an array index", "Bash can run it when the text is used.")

    def traced(self, cmd: Cmd, words: List[str], lookup, path: str, out: Reading) -> None:
        """PS4: bash runs the commands in it before every command it traces."""
        if words[:1] and words[0] in SETS_NAME and any(w in ("PS4", "-vPS4") for w in words[1:]):
            out.gap(path, cmd.line, "it sets PS4 here", "Bash runs the commands in it before every command it traces.")
        for w in cmd.words:
            m = _ASSIGN.match(w)
            if m and m.group(1) == "PS4" and any("$(" in v or "`" in v or OPEN in v for v in (
                    self.expand(w[m.end():], lookup, out, path, cmd.line) if lookup else [w[m.end():]])):
                out.gap(path, cmd.line, "it puts a command in PS4, or text this tool can't tell",
                        "Bash runs the commands in it before every command it traces.")

    def values(self, get, out: Reading, path: str, line: int):
        """A function for every text a variable can stand for, however many steps away it is set."""
        memo: Dict[str, List[str]] = {}

        def lookup(name: str) -> List[str]:
            if name not in memo:
                memo[name] = [OPEN]
                memo[name] = list(dict.fromkeys(x for v in dict.fromkeys(get(name)) if v != "\x01%s\x02" % name
                                                for x in self.expand(v, lookup, out, path, line))) or [OPEN]
            return memo[name]
        return lookup

    def expand(self, word: str, lookup, out: Reading, path: str, line: int) -> List[str]:
        """Every text ``word`` can stand for, with OPEN for what isn't known."""
        parts = VAR.split(word)
        if len(parts) == 1:
            return [word]
        results = [parts[0]]
        for k in range(1, len(parts), 2):
            values = lookup(parts[k])
            if over(out, CHOICES, len(results) * len(values), path, line) or over(
                    out, CODE_LINE, max(map(len, results)) + max(map(len, values)), path, line):
                return [OPEN]
            results = [r + v + parts[k + 1] for r in results for v in values]
        return list(dict.fromkeys(results))

    def lines(self, words: List[str], lookup, out: Reading, path: str, line: int) -> List[List[str]]:
        """Every command line that ``words`` can stand for. A variable on its own can also be no word, or several."""
        out_lines: List[List[str]] = [[]]
        for word in words:
            choices = []
            for v in self.expand(word, lookup, out, path, line) if lookup else [word]:
                alone = lookup and VAR.fullmatch(word)
                choices += [[v]] if v or not alone else [[]]
                if alone and len(v.split()) > 1:
                    choices.append(v.split())
            if over(out, CHOICES, len(out_lines) * len(choices), path, line):
                out_lines = out_lines[:1]
            out_lines = [a + b for a in out_lines for b in choices]
        return out_lines

    def commands(self, cmds: List[Cmd], lookup, path: str, bases: List[str], out: Reading, functions=()) -> None:
        """Two rounds: first every folder change and environment setting, because a function or a loop can start
        something after a line that stands below it; then what each command starts."""
        functions = set(functions) | {c.words[1] for c in cmds if c.words[:1] == ["function"] and len(c.words) > 1}
        todo = []
        for cmd in cmds:
            words = list(cmd.words)
            while words and (words[0] in KEYWORDS or words[0] == "function" or _ASSIGN.match(words[0])):
                if _ASSIGN.match(words[0]):
                    self.environment(words[0], lookup, cmd, path, bases, out)
                del words[:2 if words[0] == "function" else 1]
            if words and words[0] in EXPORTS:
                for w in words[1:]:
                    self.environment(w, lookup, cmd, path, bases, out)
            self.traced(cmd, words, lookup, path, out)
            number = [w for w in words[:2] if w not in ("builtin", "command")][:1]
            given = bool(number) and (number[0] in NUMBERS or number[0] in functions)
            # Elsewhere only an index that a variable fills in: '{a[$(NF)]++}' is an awk program.
            self.held([w[m.end():] if m and not given else w for w in cmd.words for m in [_ASSIGN.match(w)]
                       if m or given or "$[" in w or "[" in w and VAR.search(w)]
                      + [cmd.text or ""] * given, lookup, path, cmd.line, out)
            if words and words[0] not in ("for", "case", "select"):
                todo += [(cmd, w) for w in self.lines(words, lookup, out, path, cmd.line) if w]
            for w in cmd.writes:
                for target in self.expand(w, lookup, out, path, cmd.line) if lookup else [w]:
                    self.written(target, path, cmd.line, bases, out)
        for cmd, words in todo:
            if words[0] in ("cd", "pushd"):
                target = next((w for w in words[1:] if not w.startswith("-")), "~")
                self.move(target, path, cmd.line, bases, out)
            elif words[0].lower() == "path_add":
                self.environment("PATH=" + ":".join(words[1:]), None, cmd, path, bases, out)
        for cmd, words in todo:
            first, rest = words[0], words[1:]
            if first in ("cd", "pushd"):
                continue
            if first in ("eval", "trap", "alias"):
                code = [" ".join(rest)] if first == "eval" else rest[:1] if first == "trap" else [
                    w.partition("=")[2] for w in rest]
                self.handed([c for c in code if c not in functions], "sh", path, cmd.line, bases, out)
            elif first in functions:       # a wrapper of the script's own: run "$@"
                for w in rest:
                    if " " in w.strip() and self.starts_something(w.split()[0], bases):
                        self.handed([w], "sh", path, cmd.line, bases, out)
                if rest and self.starts_something(rest[0], bases):
                    self.command(rest, cmd, path, bases, out, lookup)
            elif first.strip() != first or " " in first:    # "$cmd" that holds a whole command
                self.handed([" ".join(words)], "sh", path, cmd.line, bases, out)
            else:
                self.command(words, cmd, path, bases, out, lookup)

    def move(self, target: str, path: str, line: int, bases: List[str], out: Reading) -> None:
        """A change of folder: from here on, a name can also be seen from there."""
        if OPEN in target:
            out.gap(path, line, "the folder it works in is only known while it runs",
                    "Files named after that can be others than the ones listed here.")
        elif not target.startswith(("/", "~")):
            inside = ROOT in target
            for base in _real(bases)[:1 if inside else None]:
                there = target.rsplit(ROOT, 1)[1].lstrip("/") if inside else posixpath.join(base, target)
                there = posixpath.normpath(there or ".")
                self.add_base("" if there == "." else there, path, line, bases, out)
        else:                       # /workspaces/app/client can be client/ in this repo
            parts = [p for p in target.split("/")[1:] if p]
            known = len(out.keep)
            for folder in ("/".join(parts[n:]) for n in range(max(0, len(parts) - 20), len(parts))):
                if folder in self.repo.folders:
                    self.add_base(folder, path, line, bases, out)
                    out.gap(path, line, "it works in a folder given by its full path, which may be %s/ here or another one" % folder,
                            "If it isn't that folder, other files run than the ones listed.")
            if len(out.keep) == known:
                out.gap(path, line, "it works in a folder outside this repo",
                        "Files it starts there can be others than the ones listed.")

    @staticmethod
    def add_base(folder: str, path: str, line: int, bases: List[str], out: Reading) -> None:
        out.keep.add(folder)
        if folder not in bases and not over(out, CHOICES, len(bases), path, line):
            bases.append(folder)

    def environment(self, word: str, lookup, cmd: Cmd, path: str, bases: List[str], out: Reading) -> None:
        """An environment setting that makes programs start or load something."""
        m = _ASSIGN.match(word)
        name = m.group(1) if m else ""
        if name not in FOLDER_ENV and name not in COMMAND_ENV and name not in FILE_ENV and name not in OPTION_ENV:
            return
        for value in self.expand(word[m.end():], lookup, out, path, cmd.line) if lookup else [word[m.end():]]:
            if name in FOLDER_ENV:
                for part in value.split(":"):
                    for folder in ["?"] if part.startswith(OPEN) else self.folders_of(part, bases) if part else []:
                        self.add_base(BIN + folder, path, cmd.line, bases, out)
            elif name in COMMAND_ENV:
                self.handed([value], "sh", path, cmd.line, bases, out)
            elif name in OPTION_ENV:
                self.interpreter(OPTION_ENV[name], option_words(value, OPTION_ENV[name]), Cmd(cmd.line), path, bases, out, lookup)
            else:
                self.started(value, path, cmd.line, bases, out, "auto", loads=True)

    def written(self, target: str, path: str, line: int, bases: List[str], out: Reading) -> None:
        for f in self.resolve(target, bases):
            if language(f, "", "data") != "data":
                out.gap(path, line, "it writes to %s, so what runs later can differ from the file here" % f,
                        "The file was read as it is in the repo.")

    def handed(self, texts: List[str], lang: str, path: str, line: int, bases: List[str], out: Reading) -> None:
        """Text that a command runs as code."""
        for text in texts:
            if OPEN in text and (lang != "sh" or text.lstrip().startswith(OPEN)):
                out.gap(path, line, "it runs text that is put together while it runs",
                        "What that text says can't be known from the files.")
            if text.strip(OPEN + " "):
                out.steps.append((text.replace(OPEN, UNKNOWN), lang, path, line, out.at(bases), ""))

    def command(self, words: List[str], cmd: Cmd, path: str, bases: List[str], out: Reading, lookup) -> None:
        line, args = cmd.line, words[1:]
        name = _bare(words[0])
        self.program(words[0], name, path, line, bases, out, args)
        if name == "husky" or any(GIT_HOOKS.search(w) for w in args):
            for word in args:
                self.hooks(word.rpartition("=")[2], path, line, bases, out)
        if name in ("cp", "mv", "ln", "install", "curl", "wget", "tee"):
            for w in args[-1:] + [b for a, b in zip(args, args[1:]) if a in ("-o", "-O", "--output")]:
                self.written(w, path, line, bases, out)
        if name in SPEAKS:
            return
        if name.startswith("source_env"):               # direnv: a file, or a folder with an .envrc
            for w in args:
                self.started(w if self.resolve(w, bases) else w + "/.envrc", path, line, bases, out, "sh")
        if name in SH | JS | OTHER or PY_NAME.fullmatch(name):
            self.interpreter(name, args, cmd, path, bases, out, lookup)
        chain, npm_args = [name] if name in NPM else [], args
        known = name in NEXT_IS_PROGRAM or name in NPM
        takes, skip = NEXT_IS_PROGRAM.get(name, ()), False
        for n, word in enumerate(args):
            bare = _bare(word)
            if " " in word.strip() and self.starts_something(word.split()[0], bases):
                self.handed([word], "sh", path, line, bases, out)
            elif bare in SH - {".", "source"} | JS | OTHER or PY_NAME.fullmatch(bare):
                if not (name in NPM and args[0] in ("install", "add", "i")):
                    self.program(word, bare, path, line, bases, out)
                    self.interpreter(bare, args[n + 1:], cmd, path, bases, out, lookup)
            elif bare in NPM and bare != name:
                npm_args = npm_args if chain else args[n + 1:]
                chain.append(bare)
            if n and args[n - 1] in FIND_RUNS:
                known = True
            if skip:
                skip = False
            elif known and word.startswith("-"):
                skip = word in takes
            elif known and not _ASSIGN.match(word):
                if name in NPM and word not in STEPS and n == 0:
                    known = False
                elif word not in STEPS and not DURATION_WORD.fullmatch(word):
                    if not (name in NPM and args[0] == "run"):
                        self.program(word, bare, path, line, bases, out, args[n + 1:])
                    known = bare in NEXT_IS_PROGRAM
                    takes = NEXT_IS_PROGRAM.get(bare, ())
        if chain:
            self.scripts(chain, npm_args, path, line, bases, out)

    def hooks(self, word: str, path: str, line: int, bases: List[str], out: Reading) -> None:
        """A file or folder that a command hands to git as hooks: git starts what is in it later."""
        word = LINK_ENDS.sub("", word)      # a link's own "../..", and "every file in it"
        for base in _real(bases) if word.strip("./") and not word.startswith("/") else ():
            folder = posixpath.normpath(posixpath.join(base, word))
            for f in [folder] + ["%s/%s" % (folder, n) for n in self.repo.folders.get(folder, ())]:
                if f in self.repo.files:
                    out.files.append(File(f, path, line, "git hook", "sh"))

    def starts_something(self, word: str, bases: List[str]) -> bool:
        name = posixpath.basename(word)
        return name in SH | JS | OTHER | NPM or name in NEXT_IS_PROGRAM or name.startswith("python") or bool(
            "/" in word and self.resolve(word, bases))

    def program(self, word: str, name: str, path: str, line: int, bases: List[str], out: Reading,
                args: List[str] = ()) -> None:
        """One program: a file of this repo, or one that has to be on the machine already."""
        if OPEN in word:
            out.gap(path, line, "the program it starts is only known while it runs",
                    "The name is put together from a variable or another command's output.")
            return
        found = self.resolve(word, bases) if "/" in word.replace("\\", "/") or "." in word else []
        for f in self.bins.get(name, ()):
            found = found + self.lookup(f, _JS_TRY)
        found = found + self.on_path(name, bases, ("",))
        for f in dict.fromkeys(found):
            out.files.append(File(f, path, line, "starts", "auto", out.at(bases)))
        if found:
            return
        if "/" in word and not word.startswith(("/", "~", "@")) and not SCHEME.match(word) and "node_modules/" not in word:
            self.missing(word, path, line, out)
            return
        if name in KEYWORDS or not name.strip("."):
            return
        shown = word if word.startswith("@") else name
        if shown not in out.programs:
            out.programs.append(shown)
        if name in SPEAKS and name not in SCRIPTED:
            return
        # The settings files it reads by itself: in the folder it works in, or in one that it is told to work in.
        parts = [p for a in args for p in (a, a.partition("=")[2], a[2:] if a.startswith("-C") else "") if p]
        where = _real(bases) + [f for p in parts for f in self.folders_of(p, bases)] + [
            posixpath.dirname(f) for p in parts for f in self.resolve(p, bases)]
        wanted = TOOL_FILES.get(name, ()) + ("%sfile" % name, ".%src" % name)
        hits = {f: "%s reads it" % name for w in wanted for f in self.resolve(w, where)}
        if name in TOOL_FILES:
            hits.update((f, "%s reads it" % name) for p in parts for f in self.resolve(p, bases))
        if name in FROM_FILE:
            for a, after in zip(args, list(args[1:]) + [""]):
                m = _FILE_FLAG.fullmatch(a) or name.endswith("awk") and _AWK_FLAG.fullmatch(a)
                for f in self.resolve(m.group(m.lastindex or 1) or after, where) if m else ():
                    hits.pop(f, None)
                    out.files.append(File(f, path, line, "%s runs it" % name, "other", out.at(bases)))
        for base in dict.fromkeys(where):
            for f in self.repo.folders.get(base or ".", ()):
                full = posixpath.join(base, f) if base not in ("", ".") else f
                if full in self.repo.files and (fnmatch.fnmatchcase(f, name + ".config.*") or fnmatch.fnmatchcase(
                        f, ".%src.*" % name) or name in RUNS_FOLDER and base not in ("", ".") and base not in bases):
                    hits[full] = "%s reads it" % name
        for f, how in hits.items():
            as_docker = name in ("docker", "podman") and not COMPOSE.fullmatch(posixpath.basename(f)) and any(
                a in ("-f", "--file") or a.startswith(("-f", "--file=")) for a in args) and language(f, "", "") == ""
            out.files.append(File(f, path, line, how, "docker" if as_docker else "named", out.at(bases)))
            if COMPOSE.fullmatch(posixpath.basename(f)) or f.endswith((".yml", ".yaml")) and (
                    name in ("docker-compose", "podman-compose") or name in ("docker", "podman") and {"compose", "stack"} & set(args)):
                out.gap(f, 0, "a Compose file starts containers", "This tool doesn't follow Compose files.")

    def on_path(self, name: str, bases: List[str], tries) -> List[str]:
        """Files under a bare name in the folders put on PATH, NODE_PATH or Python's path. If one of those folders
        isn't known, any file of that name can be meant."""
        folders = [b[1:] for b in bases if b[:1] == BIN]
        found = [f for d in folders if d != "?" for f in self.lookup(posixpath.join(d, name), tries)]
        if "?" in folders:
            found += [f for end in tries if "/" not in end for f in self.base.get((name + end).lower(), ())]
        return found

    def routine(self, path: str) -> set:
        """The lines of a file that are husky's own, word for word."""
        if path not in self.husky:
            self.husky[path] = {n for n, t in enumerate((self.repo.text(path) or "").split("\n"), 1)
                                if HUSKY_LINE.fullmatch(t)}
        return self.husky[path]

    def missing(self, word: str, path: str, line: int, out) -> None:
        name = word.replace(ROOT, "").lstrip("/")
        if path in self.repo.files and line in self.routine(path):
            return
        unopened = next((u for u in self.repo.unopened if (name.lstrip("./") + "/").startswith(u) or "/" + u in name), None)
        if unopened:
            out.gap(path, line, "it uses %s, in a folder this tool did not open" % name,
                    "Open that file yourself, or scan again with --include-node-modules.")
        else:
            out.gap(path, line, "it starts or loads %s, which isn't in this repo" % (name or "a folder"),
                    "It may be made or downloaded first, or the name may be wrong.")

    def interpreter(self, name: str, args: List[str], cmd: Cmd, path: str, bases: List[str], out: Reading,
                    lookup) -> None:
        """What a shell, Node, Python or another interpreter is told to run. Its options are read the way it
        reads them itself; after an option that isn't known here, the next word may be its value."""
        line = cmd.line
        lang = "sh" if name in SH - {"fish"} else "js" if name in JS else "py" if name.startswith("py") else "other"
        i, asked, code, unsure = 0, False, False, False
        while i < len(args):
            word = args[i]
            i += 1
            after = args[i] if i < len(args) else ""
            if word in STDIN or lang == "sh" and code is False and word == "-s":
                break
            if word == "--" or word in SUBCOMMANDS.get(name, ()):
                continue
            key, eq, joined = word.partition("=")
            if word[:1] in ("-", "+") and len(word) > 1 or lang == "other" and key.lower() in ("/c", "/k"):
                value = joined if eq else after
                if not word.startswith("--") and lang == "py":
                    letters = re_letters(word)
                    at = next((k for k, c in enumerate(letters) if c in "cmWX"), None)
                    asked = asked or bool(set(letters[:at]) & set("hV"))
                    if at is None:
                        continue
                    rest = word[at + 2:] or after
                    if letters[at] == "c":
                        self.handed([rest], "py", path, line, bases, out)
                        return
                    if letters[at] == "m":
                        before = len(out.files)
                        self.module([rest], path, line, bases, out)
                        if len(out.files) == before and OPEN not in rest:     # an installed one, or nothing at all
                            out.programs.append("%s -m %s" % (name, rest))
                        return
                    i += not word[at + 2:]
                elif not word.startswith("--") and lang == "sh":
                    i += word.count("o") + word.count("O")
                    code = code or word[0] == "-" and "c" in word
                elif key in SHELL_FLAGS.get(name, ()) or lang == "other" and key.lower() in ("/c", "/k"):
                    self.handed([value], "sh", path, line, bases, out)
                    if key[:1] == "/":
                        return
                    i += not eq
                elif key == "--test" and name == "node" and not [a for a in args if not a.startswith("-")]:
                    out.gap(path, line, "it runs every test file it finds (node --test)", "Which files those are is up to Node.")
                    return
                elif key == "--run" and name == "node":
                    self.scripts(["npm"], ["run", value], path, line, bases, out)
                    return
                elif key in CODE_FLAGS and (key != "-c" or name in ("pwsh", "powershell")) and key not in VALUE_FLAGS.get(name, ()):
                    self.handed([value], lang, path, line, bases, out)
                    return
                elif key == "-r" and name == "php":
                    self.handed([value], lang, path, line, bases, out)
                    return
                elif key[:2] == "-r" and len(key) > 2 and name in ("node", "ruby"):       # -r./x.js
                    self.started(word[2:], path, line, bases, out, lang, loads=True)
                elif key.lower() in LOAD_FLAGS:
                    self.started(value, path, line, bases, out, lang, loads=True)
                    i += not eq
                elif key.lower() in VALUE_FLAGS.get(name, VALUE_FLAGS[""]):
                    i += not eq
                elif lang in ("js", "other"):
                    unsure = not eq
                asked = asked or key in ("--version", "--help", "-v", "-V", "-h")
                continue
            if code:
                self.handed([word], "sh", path, line, bases, out)
                return
            if name in NPM and (word in BUILT_IN or any(self.script(word, folder) for folder in self.packages)):
                return                      # bun run <script>
            if unsure and not self.resolve(word, bases, _JS_TRY) and any(a[:1] != "-" for a in args[i:]):
                unsure = False
                continue
            self.started(word, path, line, bases, out, lang)
            return
        if cmd.text is not None:
            self.handed(self.expand(cmd.text, lookup, out, path, line) if lookup else [cmd.text], lang, path, line, bases, out)
        elif cmd.stdin:
            for v in self.expand(cmd.stdin, lookup, out, path, line) if lookup else [cmd.stdin]:
                self.started(v, path, line, bases, out, lang)
        elif cmd.fed and not asked:
            out.gap(path, line, "%s runs whatever text another command hands it" % name,
                    "That text isn't in the files.")

    def started(self, word: str, path: str, line: int, bases: List[str], out: Reading, lang: str,
                loads: bool = False) -> None:
        """A file that an interpreter runs or loads."""
        if OPEN in word:
            out.gap(path, line, "the file it starts is only known while it runs",
                    "The name is put together from a variable or another command's output.")
            return
        found = self.javascript(word, bases) if lang == "js" else self.resolve(
            word, bases, ("", "/__main__.py") if lang == "py" else ("",))
        if any(c in word for c in "*?["):
            found += [f for f in self.repo.files for b in _real(bases)
                      if fnmatch.fnmatchcase(f, posixpath.normpath(posixpath.join(b, word)))]
        for f in found:
            out.files.append(File(f, path, line, "starts", "named" if lang == "js" and LANG.get(
                posixpath.splitext(f)[1].lower()) == "data" and f.endswith(".json") else lang, out.at(bases)))
        if not found and word and not (loads and not word.startswith((".", "/", ROOT))) and not word.startswith("/dev/"):
            self.missing(word, path, line, out)

    def module(self, words: List[str], path: str, line: int, bases: List[str], out: Reading) -> None:
        """A Python module by its dotted name. One that isn't in the repo is an installed package."""
        for word in words:
            if OPEN in word:
                self.started(word, path, line, bases, out, "py")
                continue
            word = word.partition(":")[0]           # module:function
            up = len(word) - len(word.lstrip("."))
            parts = [p for p in word.lstrip(".").split(".") if p]
            real = _real(bases)
            where = [posixpath.join(posixpath.dirname(path), *[".."] * (up - 1))] if up else real + [
                b + "/src" if b else "src" for b in real]
            hit = False
            for k in range(1, len(parts) + 1) if parts else [0]:
                found = self.resolve("/".join(parts[:k]) or ".", where, _PY_TRY)
                for f in found + ([] if up else self.on_path("/".join(parts[:k]), bases, _PY_TRY)):
                    if f != path:
                        out.files.append(File(f, path, line, "loads", "py" if f.endswith((".py", ".pyw")) else "auto",
                                              out.at(bases)))
                    hit = True
            inside = [f for w in where for f in self.folders_of("/".join(parts) or ".", [w])]
            if not hit and not inside and (up or len(parts) > 1 and self.folders_of(parts[0], where)):
                if not self.resolve(".", where, _PY_TRY) or not up:
                    self.missing(word, path, line, out)

    # -- npm scripts ------------------------------------------------------------
    def script(self, pattern: str, folder: str) -> List[Tuple[str, str]]:
        scripts = self.packages[folder][0].get("scripts")
        if not isinstance(scripts, dict) or not pattern:
            return []
        if pattern.startswith("npm:"):
            pattern = pattern[4:]
        return [(k, v) for k, v in scripts.items() if isinstance(v, str)
                and (k == pattern or "*" in pattern and fnmatch.fnmatchcase(k, pattern))]

    def scripts(self, chain: List[str], args: List[str], path: str, line: int, bases: List[str],
                out: Reading) -> None:
        """npm, yarn, turbo and the like: every word that is a script's name in a package.json they can mean."""
        flat = [NPM_ALIASES.get(w, w) for w in args]
        near = [b for base in _real(bases) for b in _up(base) if b in self.packages]
        if set(chain) & {"turbo", "nx", "lerna"} or any(OPEN in w for w in flat) or any(w in SPREAD or w.startswith(SPREAD_FLAGS) for w in flat):
            near = list(self.packages)
        for w in flat:
            near += [f if f != "." else "" for p in (w, w.partition("=")[2]) for f in self.folders_of(p, bases)]
        asked = flat.index("run") + 1 if "run" in flat else 0
        words = [w for n, w in enumerate(flat) if w not in ("install", "ci", "add", "exec") and n != asked - 1]
        hit = False
        for folder in dict.fromkeys(f for f in near if f in self.packages):
            data, lines = self.packages[folder]
            for word in words:
                for name, _ in self.script(word, folder):
                    for full in ("pre" + name, name, "post" + name):
                        for key, text in self.script(full, folder):
                            hit = True
                            file = posixpath.join(folder, "package.json") if folder else "package.json"
                            cwd = tuple(b for b in out.at(bases) if b[:1] == BIN)
                            out.steps.append((text, "sh", file, lines.get(key, 0), (folder,) + cwd, key))
        wanted = next((w for w in flat[asked:] if not w.startswith("-")), "")
        if hit or not wanted:
            return
        if OPEN in wanted:
            out.gap(path, line, "the npm script it runs is only known while it runs",
                    "The name is put together from a variable or another command's output.")
        elif asked:
            out.gap(path, line, "it runs the npm script %s, which isn't in a package.json here" % wanted,
                    "The name may be wrong, or the script comes from somewhere else.")
        elif chain[-1] in ("yarn", "pnpm") and wanted not in BUILT_IN and wanted not in STEPS:
            self.program(wanted, _bare(wanted), path, line, bases, out)

    # -- code ---------------------------------------------------------------------
    def code(self, text: str, lang: str, path: str, line: int, bases: List[str], out: Reading) -> None:
        code = Code(text, lang, path, out).scan()
        shift = line - 1
        here = out.here
        lookup = self.values(code.lookup, out, path, line)

        def every(value, at: int) -> List[str]:
            return [x for v in (value if isinstance(value, list) else [value]) for x in self.expand(v, lookup, out, path, at)]
        starts = [c for c in code.calls if c[0] not in ("import", "module", "code")]
        for value, i, what in code.folders():
            for v in every(value, code.line(i) + shift):
                if what == "path":
                    self.environment("PYTHONPATH=" + v, None, Cmd(code.line(i) + shift), path, bases, out)
                elif starts:
                    self.move(v or ".", path, code.line(i) + shift, bases, out)
        for name, at in code.imports:
            if lang == "py":
                self.module([name], path, at + shift, [here] + bases, out)
            else:
                self.load(name, path, at + shift, here, out, bases)
        for kind, args, at, i in code.calls:
            at += shift
            args = args or [OPEN]
            first = every(args[1] if kind == "second" and len(args) > 1 else args[0], at)
            if kind == "code":
                code.gap(i, "it runs text as code (vm)")
            elif kind == "import":
                for v in first:
                    if OPEN in v:
                        code.gap(i, "it loads a file whose name is put together while it runs")
                    elif lang == "py":
                        self.module([v], path, at, [here] + bases, out)
                    else:
                        self.load(v, path, at, here, out, bases)
            elif kind == "module":
                self.module(first, path, at, [here] + bases, out)
            elif kind in ("node", "python", "file", "second"):
                for v in first:
                    if v.startswith(OPEN):
                        code.gap(i, "the command it starts is put together while it runs")
                    else:
                        self.started(v, path, at, bases + [here], out, {"node": "js", "python": "py"}.get(kind, "auto"))
            else:
                self.launch(kind, args, i, at, code, lookup, path, bases, out)

    def launch(self, kind: str, args: list, i: int, at: int, code: Code, lookup, path: str, bases: List[str],
               out: Reading) -> None:
        """A program that code starts, given as one text, as a list of words, or as a program and a list."""
        if kind == "os":            # execv(file, [name, ...]), spawnl(mode, file, name, ...)
            args = args[1:] if args[0] == OPEN and len(args) > 1 else args
        words = list(args[0]) if isinstance(args[0], list) else [args[0]]
        is_list = isinstance(args[0], list) or kind in ("all", "os") or len(args) > 1 and isinstance(args[1], list)
        for more in args[1:] if kind in ("all", "os") or is_list and not isinstance(args[0], list) else ():
            words += more if isinstance(more, list) else [more] if kind in ("all", "os") else []
        if kind == "words" and not is_list and len(args) > 1 and args[1] == OPEN:
            words.append(OPEN)
        for line in self.lines(words, lookup, out, path, at):
            first = line[0] if line else OPEN
            if first.startswith(OPEN) or OPEN in first.split(" ")[0]:
                code.gap(i, "the command it starts is put together while it runs")
            elif is_list or line[1:] == [OPEN] and " " not in first and self.takes_list(first):
                cmd = Cmd(at, fed=True)
                cmd.words = line
                self.commands([cmd], None, path, list(bases), out)
            else:
                out.steps.append((first.replace(OPEN, UNKNOWN), "sh", path, at, out.at(bases), ""))

    @staticmethod
    def takes_list(word: str) -> bool:
        """An interpreter whose arguments aren't known may run anything; for git or tsc they don't matter."""
        name = posixpath.basename(word)
        return name in SH | JS | OTHER | NPM or name in NEXT_IS_PROGRAM or name.startswith("python")

    def load(self, name: str, path: str, line: int, here: str, out: Reading, bases: List[str] = ()) -> None:
        """A JavaScript import by name."""
        if name.startswith((".", "/", ROOT)):
            name = name.partition("?")[0]
            found, ours = self.javascript(name, [here]), True
        else:
            found, ours = self.on_path(name, list(bases), _JS_TRY), False
            for before, after, folder, targets in self.short:
                star = name[len(before):len(name) - len(after)] if after != OPEN else ""
                if name.startswith(before) and name.endswith(after) and (len(name) >= len(before) + len(after)) or (
                        after == OPEN and name == before):
                    found += [f for t in targets for f in self.javascript(t.replace("*", star), [folder])]
                    ours = ours or bool(before)
            parts = name.split("/")
            size = 2 if name.startswith("@") else 1
            for folder in self.named.get("/".join(parts[:size]), ()):
                found, ours = found + self.entries(folder or ".", "/".join(parts[size:])), True
        for f in dict.fromkeys(found):
            ext = posixpath.splitext(f)[1].lower()
            out.files.append(File(f, path, line, "loads", "auto" if ext == ".node" else "named" if ext in (
                ".json", ".css", ".scss") else "js"))
        if found:
            return
        if name.startswith(("@/", "~", "#")):
            out.gap(path, line, "it loads %s, a short name set up somewhere else" % name,
                    "Such names are defined in a config file, and this tool didn't find it there.")
        elif ours:
            self.missing(name, path, line, out)

    # -- Dockerfile -----------------------------------------------------------------
    def docker(self, text: str, path: str, bases: List[str], out: Reading) -> None:
        text = DOCKER_CONTINUES.sub(lambda m: "\\\n", text)
        starts = [0] + [m.end() for m in NEWLINE.finditer(text)]
        lines, todo = text.split("\n"), []
        for m in DOCKER_LINE.finditer(text):
            line = bisect.bisect_right(starts, m.start())
            word, rest = m.group(1).upper(), DOCKER_OPTIONS.sub("", m.group(2))
            if word in ("COPY", "ADD"):
                for w in rest.split()[:-1]:
                    w = w.strip("[\",]")
                    near = bases + [posixpath.dirname(out.here)]
                    for f in self.resolve(w, near):
                        out.files.append(File(f, path, line, "copies into the image", "named"))
                    for folder in self.folders_of(w, near):       # its files can be meant by their bare names now
                        self.add_base("" if folder == "." else folder, path, line, bases, out)
            else:
                end = HEREDOC.search(rest)
                if end and end.group(1) in lines[line:]:
                    body = "\n".join(lines[line:lines.index(end.group(1), line)])
                    rest = body if end.start() == 0 else "%s\n%s\n%s" % (rest, body, end.group(1))
                todo.append((rest, line))
        for rest, line in todo:
            if rest.startswith("["):
                cmd = Cmd(line)
                cmd.words = [a or b for a, b in _QUOTED.findall(rest)]
                self.commands([cmd], None, path, list(bases), out)
            elif rest:
                lang = language("", rest, "sh")
                out.steps.append((rest, lang, path, line, out.at(bases), ""))


def _bare(word: str) -> str:
    """The name of a program, without its folder and .exe."""
    name = posixpath.basename(word.replace("\\", "/")).lower()
    return name[:-4] if name.endswith(".exe") else name


def re_letters(word: str) -> str:
    """The letters of a bundle of short options, up to the first that isn't one."""
    return LETTERS.match(word, 1).group()


def _real(bases) -> List[str]:
    """The folders among ``bases``, without those that only programs or modules are looked up in."""
    return [b for b in dict.fromkeys(bases) if b[:1] != BIN]


def _leaves(value) -> List[str]:
    """Every text in a value of a package.json, at any depth."""
    out, stack = [], [value]
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            out.append(value)
        elif isinstance(value, (list, dict)):
            stack += value.values() if isinstance(value, dict) else value
    return out


def _up(folder: str) -> List[str]:
    """A folder and those above it, up to the repo's top."""
    folder = "" if folder == "." else folder
    parts = folder.split("/") if folder else []
    return ["/".join(parts[:k]) for k in range(len(parts), -1, -1)]

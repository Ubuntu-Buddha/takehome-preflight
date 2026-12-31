"""Reads an unpacked repo and lists what runs by itself. Standard library only; nothing in the target is executed.

Two kinds of functions: the readers (``@reader``) take the config files named in table.py and list what starts
by itself, and the marks (``mark_*``) look for patterns in any file. reach.py follows each start through the repo.

The text may be hostile: patterns must run in linear time, repo content is escaped before it is printed,
secrets are hidden, and whatever can't be read or followed is listed as "read this yourself".
"""
from __future__ import annotations

import base64
import bisect
import fnmatch
import functools
import html
import json
import os
import posixpath
import re
import stat
import unicodedata
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from .limits import (EVIDENCE, FILE_BYTES, FOLDER_DEPTH, GIT_DEPTH, JSON_DEPTH, LINK_BYTES, LINK_WALKS, NESTING, cut,
                     over)
from .reach import COMMAND_ENV, FILE_ENV, FOLDER_ENV, JS, MENTIONED, NPM, OTHER, SH, File, Reach, language, option_words
from .rules import MARKS
from .table import ROWS, TABLE, rows_for


class Start:
    """Something that runs by itself: one row of the table, found in one place."""

    def __init__(self, key: str, path: str, line: int, command: str = "", lang: str = "sh", cwd: str = "",
                 given: Iterable[File] = (), note: str = "", serious: Optional[bool] = None) -> None:
        self.key, self.path, self.line, self.command = key, path, line, command
        self.lang, self.cwd, self.given, self.note = lang, cwd, list(given), note
        self.serious = ROWS[key].loud if serious is None else serious
        self.files: List[File] = []
        self.programs: List[str] = []
        self.steps: List[tuple] = []      # commands it leads to: (text, language, path, line, folder, name)

    def to_dict(self) -> dict:
        row = ROWS[self.key]
        return {"key": self.key, "rule": row.rule, "when": row.when, "serious": self.serious, "path": self.path,
                "line": self.line, "command": evidence(self.command or self.note),
                "then": [{"path": s[2], "line": s[3], "name": s[5], "command": evidence(s[0])} for s in self.steps],
                "files": [{"path": f.path, "from": f.source, "line": f.line, "how": f.how} for f in self.files],
                "programs": [evidence(p) for p in self.programs]}


class Report:
    """What a scan found. Items are only ever added, so more files or lines can't make one go away."""

    def __init__(self, target: str, root: str, on_step: Optional[Callable] = None) -> None:
        self.target, self.root, self.on_step = target, root, on_step
        self.starts: List[dict] = []
        self.gaps: List[dict] = []         # "read this yourself"
        self.marks: List[dict] = []
        self.not_judged: List[str] = []    # npm scripts that only run when you type them
        self.unfinished = ""
        self.entries = self.files_scanned = 0
        self.files: Dict[str, str] = {}    # path in the repo -> where to read it
        self.folders: Dict[str, List[str]] = {}
        self.unopened: List[str] = []
        self.broken: set = set()           # package.json and tsconfig files that don't parse
        self.texts: Dict[str, Optional[str]] = {}
        self.max_bytes = FILE_BYTES.value
        self.git_dirs: set = set()
        self.open: List[Start] = []        # starts that still have to be followed
        self.news: set = set()             # (list name, place) of what changed since guard.py last asked
        self._at: Dict[tuple, int] = {}
        self.later: List[tuple] = []       # run configurations that count once a startup task exists
        self.inside: List[tuple] = []      # editor settings that count if the program is in the repo
        self.maybe: List[tuple] = []       # files that run if they exist
        self.notes: List[str] = []         # notes for AI tools, which can load others
        self.includes: List[tuple] = []    # requirements files that others name
        self.configurations: Dict[str, List[tuple]] = {"defined": [], "wanted": [], "unclear": []}
        self.trees: List[dict] = []        # what the readers of the file at hand parsed
        self.heard: set = set()            # (file, line) of each setting that a reader dealt with

    def _item(self, name: str, key: tuple, item: dict) -> dict:
        """The item with this key, added if it is new."""
        items = getattr(self, name)
        at = self._at.setdefault((name,) + key, len(items))
        if at == len(items):
            items.append(item)
        self.news.add((name, at))
        return items[at]

    def start(self, key: str, path: str, line: int = 0, command: str = "", **more) -> None:
        """List something that runs by itself. ``key`` has to be a row of the table."""
        ROWS[key]
        self.heard.add((path, line))
        if not command.strip() and not more.get("given"):
            more.setdefault("note", ROWS[key].setting)
        start = Start(key, path, line, command, **{"cwd": project_of(path), **more})
        self.open.append(start)
        self.listed(start)         # so that a scan that is stopped has it too
        if command:
            mark_command(self, path, line, command)

    def listed(self, start: Start) -> None:
        key = ("starts", start.key, start.path, start.line, start.command, start.note, start.cwd)
        self._item(key[0], key[1:], {}).update(start.to_dict())

    def gap(self, path: str, line: int, what: str, why: str, evidence: str = "", runs: bool = True) -> None:
        """Something to read yourself: it couldn't be read or followed. ``runs`` is False where nothing
        that runs by itself is known to lead there."""
        self.heard.add((path, line))
        item = self._item("gaps", (path, line, what), {
            "path": path, "line": line, "what": globals()["evidence"](what), "why": why,
            "evidence": globals()["evidence"](evidence), "runs": runs})
        item["runs"] = item["runs"] or runs

    def mark(self, rule: str, path: str, line: int, title: str, why: str, evidence: str = "") -> None:
        """A pattern worth a look. It is never proof, and it never lowers anything."""
        MARKS[rule]
        self.heard.add((path, line))
        item = self._item("marks", (rule, path, title), {
            "rule": rule, "path": path, "title": title, "why": why,
            "evidence": globals()["evidence"](evidence), "lines": []})
        if line and line not in item["lines"][-1:]:
            item["lines"].append(line)

    def seen(self, rule: str, path: str, title: str) -> bool:
        return ("marks", rule, path, title) in self._at

    def where(self, rel: str) -> str:
        """The lower-case path of ``rel`` as the table should see it: scanning ``.claude`` or
        ``.claude/skills/x`` itself finds what scanning the repo finds. (A whole repo kept somewhere
        under ``.claude/``, such as a worktree, isn't config.)"""
        names = [p.lower() for p in self.root.split(os.sep) if p]
        for i, p in enumerate(names):
            if p in CONFIG_FOLDERS and (i == len(names) - 1 or p == ".claude" and names[i + 1] in CLAUDE_MD_DIRS):
                return "/".join(names[i:] + [rel.lower()])
        return rel.lower()

    def config_unread(self, path: str, what: str) -> None:
        self.gap(path, 0, what, "Programs may read this file differently, so what it starts may not be listed in full.")

    def unread(self, path: str, what: str, why: str, evidence: str = "", runs: Optional[bool] = None) -> None:
        """A file or folder that wasn't read in full. It counts as running if a row of the table names it."""
        self.gap(path, 0, what, why, evidence, bool(rows_for(self.where(path))) if runs is None else runs)

    def scanner_error(self, path: str, step: str, e: BaseException) -> None:
        self.gap(path, 0, "the scanner failed on it (%s, %s)" % (step, type(e).__name__),
                 "This is a bug in the scanner, or a file made to cause one. What it holds was not listed in full.")

    def step(self, path: str) -> None:
        if self.on_step is not None:
            self.on_step(self, path)

    # -- what reach.py asks for ---------------------------------------------
    def text(self, path: str) -> Optional[str]:
        """The text of a repo file, or None if it isn't text. A file that was cut is listed as such."""
        if path not in self.texts:
            self.texts.clear()             # one at a time: a repo can be larger than the memory
            got = _read_regular(self, self.files[path], path, self.max_bytes)
            limit = FILE_BYTES._replace(value=self.max_bytes)
            data = cut(self, limit, got, path) if got is not None else None
            binary = data is None or _is_binary(path, data)
            self.texts[path] = None if binary else "\n".join(_readings(self, path, data))
        return self.texts[path]

    def package(self, path: str) -> Tuple[dict, Dict[str, int]]:
        text = self.text(path) or ""
        data = load_jsonc(text)
        if data is None:
            self.broken.add(path)
        return (data if isinstance(data, dict) else {}), _key_lines(text)

    # -- the outcome ----------------------------------------------------------
    def marks_on(self, start: dict) -> List[dict]:
        """The marks on anything this start touches."""
        places = self.touched(start)
        return [m for m in self.marks if m["path"] in places]

    @staticmethod
    def touched(start: dict) -> set:
        """The files a start leads to. One that is only mentioned isn't started."""
        return {start["path"]} | {f["path"] for f in start["files"] if f["how"] != MENTIONED} | {s["path"] for s in start["then"]}

    def exit_code(self) -> int:
        """3 unfinished; 2 something that runs by itself is serious, marked or couldn't be followed;
        1 something runs by itself; 0 nothing does, as far as the table knows."""
        if self.unfinished:
            return 3
        if any(g["runs"] for g in self.gaps) or any(s["serious"] for s in self.starts):
            return 2
        marked = {m["path"] for m in self.marks}
        if any(self.touched(s) & marked for s in self.starts):
            return 2
        return 1 if self.starts else 0

    def to_dict(self) -> dict:
        return {"target": self.target, "exit_code": self.exit_code(), "unfinished": self.unfinished,
                "entries_examined": self.entries, "files_read": self.files_scanned, "runs_by_itself": self.starts,
                "read_yourself": self.gaps, "marks": self.marks, "not_judged": self.not_judged}


def project_of(path: str) -> str:
    """The folder a config file speaks for: the one that holds ``.vscode/``, ``.git/`` and the like, or its own."""
    parts = path.split("/")[:-1]
    for i, p in enumerate(parts):
        if p.lower() in CONFIG_FOLDERS | {".git", ".cargo", ".run"}:
            return "/".join(parts[:i])
    return "/".join(parts)


def follow_all(rep: Report) -> None:
    """Follow every start, once all files are known."""
    reach = Reach(rep)
    for start in rep.open:
        rep.step(start.path)
        before = len(rep.gaps)
        _guarded(rep, start.path, "following", reach.follow, start, rep)
        for text, _, path, line, _, _ in start.steps:
            _guarded(rep, path, "marks", mark_command, rep, path, line, text)
        if start.command.strip() and start.lang != "data" and before == len(rep.gaps) and not (start.files or start.programs or start.steps) and not start.serious:
            rep.gap(start.path, start.line, "it runs something this tool can't name", "Read the command yourself.",
                    start.command)
        rep.listed(start)


@functools.lru_cache(20_000)
def evidence(s: str) -> str:
    """Repo text, safe to print: secrets hidden, control characters escaped, and cut with a note. A long text
    is cut well after the part that is shown, and not in the middle of a word, which could be half a secret."""
    head = _WS_RUN.sub(_blank_note, s)
    size = 20 * EVIDENCE.value
    if len(head) > size:
        more, head = len(head) - size, head[:size].rstrip(TOKEN_CHARS)
        return clip(redact(head, config=True), more)
    return clip(redact(head, config=True))


TOKEN_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=_-."


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

# Unicode's Default_Ignorable_Code_Point property (DerivedCoreProperties.txt), which
# Python's unicodedata doesn't expose. Renderers draw these as nothing, including the
# unassigned code points inside the reserved blocks (U+E0080 and friends).
DEFAULT_IGNORABLE = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160),
    (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E),
    (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)

# Characters that render as blank space: whitespace other than newline, plus the
# blank-looking fillers that Unicode doesn't call whitespace.
_PAD_CLASS = r"[^\S\n]|[\u2800\u3164\uffa0\u115f\u1160]"
_NOT_PAD = r"[^\s\u2800\u3164\uffa0\u115f\u1160]"
_WS_RUN = re.compile(r"(?:%s){20,}" % _PAD_CLASS)


@functools.lru_cache(maxsize=None)
def hidden_code_points() -> frozenset:
    """Every code point the shared hidden-character rule covers.

    That is Unicode's Default_Ignorable_Code_Point set (zero-width characters,
    bidirectional controls, variation selectors, tag characters, the combining
    grapheme joiner, the Hangul fillers, the soft hyphen and the reserved blocks
    around them) plus every format character (category Cf).
    """
    cps = {cp for lo, hi in DEFAULT_IGNORABLE for cp in range(lo, hi + 1)}
    # Format characters are only assigned in planes 0-3 and 14.
    for cp in (*range(0x80, 0xD800), *range(0xE000, 0x40000), *range(0xE0000, 0xE1000)):
        if unicodedata.category(chr(cp)) == "Cf":
            cps.add(cp)
    return frozenset(cps)


def is_hidden_char(ch: str) -> bool:
    """True for characters that are invisible or reorder text when displayed (see
    :func:`hidden_code_points`)."""
    return ord(ch) in hidden_code_points()


@functools.lru_cache(maxsize=None)
def _hidden_re() -> "re.Pattern[str]":
    """One character class for :func:`is_hidden_char`, built once on first use."""
    cps = sorted(hidden_code_points())
    parts, i = [], 0
    while i < len(cps):
        j = i
        while j + 1 < len(cps) and cps[j + 1] == cps[j] + 1:
            j += 1
        parts.append("\\U%08x" % cps[i] if i == j else "\\U%08x-\\U%08x" % (cps[i], cps[j]))
        i = j + 1
    return re.compile("[%s]" % "".join(parts))


def strip_hidden(s: str) -> str:
    """``s`` without any hidden character."""
    return s if s.isascii() else _hidden_re().sub("", s)


def safe_text(s: str) -> str:
    r"""Make text from a scanned folder safe to print on a terminal, on one line.

    Control characters other than tab (including newlines, ESC, DEL and the C1
    range) become ``\xNN``; hidden characters and anything else unprintable
    become ``\uXXXX`` or ``\UXXXXXXXX``. Ordinary text, including non-ASCII
    letters, is unchanged.
    """
    if s.isascii() and s.isprintable():
        return s
    out = []
    for ch in s:
        o = ord(ch)
        if ch == "\t" or 0x20 <= o < 0x7F:
            out.append(ch)
        elif o < 0x20 or o == 0x7F or 0x80 <= o <= 0x9F:
            out.append("\\x%02x" % o)
        elif is_hidden_char(ch) or not ch.isprintable():
            out.append("\\u%04x" % o if o <= 0xFFFF else "\\U%08x" % o)
        else:
            out.append(ch)
    return "".join(out)


def _blank_note(m: "re.Match[str]") -> str:
    return " <...%d blank chars...> " % len(m.group())


def clip(s: str, more: int = 0) -> str:
    """Make evidence safe to print: show padding, escape control and hidden chars, and cut it with a note
    of how many characters are missing. ``more`` were already cut before."""
    s = safe_text(_WS_RUN.sub(_blank_note, s)).strip()
    more += max(0, len(s) - EVIDENCE.value)
    return s[:EVIDENCE.value] + (" ... (%d more characters)" % more if more else "")


def _short(s: str, limit: int = 60) -> str:
    """A name or text from the repo, cut so it can't fill the report."""
    return s if len(s) <= limit else s[: limit - 3] + "..."


# Values that may be secrets, replaced with *** in evidence. Every part is bounded, so these stay
# linear; evidence() also cuts its input first. Group 1 is kept and group 2 hidden.
_SECRET_WORD = r"(?:key|token|secret|passw(?:or)?d|passphrase|pwd|credentials?|auth(?:orization)?|cookie|bearer|sig|signature)"
# A value that is no secret itself: all of it is one variable or one command substitution.
_BARE = r"(?:\$[A-Za-z_]\w{0,80}|\$\{\w{1,80}\}|\$\([^()\n]{1,400}\)|`[^`\n]{1,400}`)"
_BARE_VALUE = re.compile(r"(?:\\?[\"'])?%s(?:\\?[\"'])?" % _BARE)


def _secret_value(stop: str, inside: str = "") -> str:
    """A pattern for one whole shell word that isn't cut at a quote inside it. ``stop`` adds to the
    characters that end it, except those also in ``inside`` with a letter or digit right after them. Text that only starts with an expansion counts to the end of the line."""
    more = r"(?:\\?\"(?![\s,;:)\]}]|$)[^\"\n]{0,2000}\"?|'(?![\s,;:)\]}]|$)[^'\n]{0,2000}'?|\\[^\"\n]|[^\s\"'\\%s]%s)" % (
        stop, r"|[%s](?=\w)" % inside if inside else "")
    return (r"(?:%s(?=\\?[\"']?(?:[\s;&|]|\\n|[,)}\]]+(?:[\s\"';&|\\]|$)|$))|\$[({][^\n]{0,2000}|`[^\n]{0,2000}|"
            r"(?:\\?\"[^\"\n]{0,2000}\"?|'[^'\n]{0,2000}'?|%s)%s{0,2000})" % (_BARE, more, more))


_AFTER_FLAG = r"(?:\s+|=|[\"'],\s{0,20})"   # --key X, --key=X, and "--key", "X" in a list
_SCHEME = r"(?:(?:bearer|basic|token)\s+)?"
_HEADER_FLAG = r"(?<![\w-])(?:-[a-z]{0,10}H|--headers?)"      # -H, or bundled as in curl -sH
# An expansion is read whole or not at all: two ways to read one take exponential time on many.
_BRACED = r"(?:\([^()\n]{0,400}\)|\{[^}\n]{0,400}\})"
_DOLLAR = r"\$(?:%s|(?!%s))" % (_BRACED, _BRACED)
# A password in an address can be glued together from quoted pieces: u:$P"abc"@host.
_SECRET_USERINFO = re.compile(r"(://)((?:%s|\"[^\"\s,]{0,400}\"|'[^'\s,]{0,400}'|\\[^\s\"'n]|[^/?#\s\"'$\\]){1,2000})(?=@)" % _DOLLAR)
_SECRETS = [re.compile(rx) for rx in (
    r"(?i:([?&#;][\w.-]{0,40}%s=))(%s)" % (_SECRET_WORD, _secret_value("&#")),
    r"(%s%s?\\?[\"'][\w-]{1,60}:\s{0,20})([^\"'\n]{1,2000})" % (_HEADER_FLAG, _AFTER_FLAG),
    r"(%s(?:\s+|=)?[\w-]{1,60}:\s{0,20})((?i:%s)%s)" % (_HEADER_FLAG, _SCHEME, _secret_value("")),
    r"((?<![\w-])(?:-[A-Za-z]{0,10}[uU]|--user|--proxy-user)%s?)"
    r"(?=\\?[\"']?(?:%s|[^\s:\"'/=$]){0,200}:(?!//))(%s)" % (_AFTER_FLAG, _DOLLAR, _secret_value("")),
    r"(?i:((?<![\w-])--?[\w-]{0,40}%s%s))(?!-)(%s)" % (_SECRET_WORD, _AFTER_FLAG, _secret_value("")),
)]
# In config only: the value of any name = value or name: value.
_SECRET_FIELD = re.compile(r"(?i:((?<![\w-])[\w-]{0,40}%s\\?[\"']?\s{0,3}[:=]\s{0,3})(%s%s))"
                           % (_SECRET_WORD, _SCHEME, _secret_value(",;&}", ",}")))
# One shell word, however it is quoted: 'admin':'secret', "Bearer "abc, a\\:b.
_ONE_WORD = r"((?:\"[^\"\n]{0,1000}\"|'[^'\n]{0,1000}'|\\[^\n]|[^\s\"'\\]){1,1000})"
_USER_WORD = re.compile(r"((?<![\w-])(?:-[A-Za-z]{0,10}[uU]|--user|--proxy-user)(?:\s{1,20}|=)?)" + _ONE_WORD)
_HEADER_WORD = re.compile(r"(%s(?:\s{1,20}|=)?)%s" % (_HEADER_FLAG, _ONE_WORD))
_COOKIE_WORD = re.compile(r"(\bcurl\b[^\n|;&]{0,400}?\s(?:-b|--cookie)(?:\s{1,20}|=)?)" + _ONE_WORD)
# Passwords that programs take as -p, with or without a space before the value.
_PASS_WORD = re.compile(r"(\b(?:sshpass|(?:docker|podman|helm|az|oc|registry)\s[^\n|;&]{0,200}?login)\b[^\n|;&]{0,200}?\s-p\s{0,20}|"
                        r"\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^\n|;&]{0,200}?\s-p)" + _ONE_WORD)
_PIPED_WORD = re.compile(r"(\b(?:echo|printf)\s{1,20}(?:-n\s{1,20})?)" + _ONE_WORD + r"(?=\s{0,20}\|[^\n]{0,200}--password-stdin)")
_ENV_WORD = re.compile(r"((?<![\w-])[A-Z0-9_]{0,60}(?:KEY|TOKEN|SECRET|PASS|PASSWD|PASSWORD|PWD|CREDENTIALS?|AUTH|COOKIE)=)" + _ONE_WORD)
_SENDS_DATA = re.compile(r"\b(?:curl|wget|https?ie|xh)\b", re.I)
_QUOTES = re.compile(r"[\"'\\]")
_SECRET_SHAPE = re.compile(r"(?<![A-Za-z0-9])((?:sk|pk|rk|glpat|xox[abeprs])-|(?:gh[opsur]|github_pat|npm|sk|pk|rk)_|AKIA|AIza)"
                           r"[A-Za-z0-9_-]{12,}")
# Secrets known by where they stand. Group 1 is kept.
_SECRET_PLACES = [re.compile(rx) for rx in (
    r"((?i:(?<![A-Za-z0-9])(?:bot)?)\d{6,12}(?::|%3[Aa]))[A-Za-z0-9_-]{25,100}",             # Telegram
    r"((?i:/webhooks/)\d{8,25}/)[\w-]{16,200}",                                             # Discord
    r"((?i:hooks\.slack(?:-gov)?\.com/(?:services|workflows|triggers)/)[\w-]{1,40}/)[\w/-]{8,300}",
    r"((?i:webhook\.office\.com/webhookb2/|chat\.googleapis\.com/v1/spaces/))[^\s\"'`]{8,400}",
    r"()(?<![\w-])eyJ[\w-]{8,4000}\.[\w-]{8,4000}(?:\.[\w-]{0,4000})?",                      # a JSON web token
    r"((?i:\bbearer|\bbasic)\s{1,5})(?=[^\s\"'`]{0,60}[0-9A-Z_=])[A-Za-z0-9._~+/=-]{12,4000}",
    r"((?i:\bauthorization[\"'`\]]{0,3}\s{0,5}[:=,]\s{0,5}[\"'`](?:(?:bearer|basic|token|bot)\s{1,5})?))(?![$*{])[^\s\"'`$]{8,4000}",
    r"((?i:-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----))[^-]{1,4000}",
)]
_SHELL_SYNTAX = re.compile(r"[`|;&<>]|\$\(")


def _hide(m: "re.Match[str]") -> str:
    """Hide a secret's value, unless all of it is one variable or command substitution. One that holds
    shell syntax is hidden with a note, since the dangerous part may be in it."""
    value = m.group(2)
    if _BARE_VALUE.fullmatch(value):
        return m.group()
    return m.group(1) + ("***[hidden, holds shell syntax]" if _SHELL_SYNTAX.search(value) else "***")


def _hide_user(m: "re.Match[str]") -> str:
    """Hide name:password after -u, but not a web address or a plain name."""
    said = _QUOTES.sub("", m.group(2))
    return _hide(m) if ":" in said and "://" not in said else m.group()


def _hide_header(m: "re.Match[str]") -> str:
    """Hide what stands after the name of a header, up to the end of the shell word."""
    name, colon, value = m.group(2).partition(":")
    if not colon or not value.strip(" \"'") or "://" in m.group(2)[:len(name) + 3] or _BARE_VALUE.fullmatch(value.strip(" \"'")):
        return m.group()
    quote = value[-1:] if value[-1:] in ("'", '"') and name[:1] == value[-1:] else ""
    note = "***[hidden, holds shell syntax]" if _SHELL_SYNTAX.search(value) else "***"
    return "%s%s: %s%s" % (m.group(1), name, note, quote)


def redact(s: str, config: bool = False) -> str:
    """Hide passwords, tokens and keys in evidence, which people paste into chats and tickets.

    ``config`` also hides the value of any ``name = value`` whose name ends like a secret's.
    In source code that would blank out the very expression a finding is about.
    """
    s = _WS_RUN.sub(_blank_note, s)
    s = _HEADER_WORD.sub(_hide_header, _USER_WORD.sub(_hide_user, s))
    for rx in (_COOKIE_WORD, _PASS_WORD, _PIPED_WORD, _ENV_WORD):
        s = rx.sub(_hide, s)
    config = config or bool(_SENDS_DATA.search(s))      # -d password=..., {"token": "..."}
    for rx in [_SECRET_USERINFO] + _SECRETS + ([_SECRET_FIELD] if config else []):
        s = rx.sub(_hide, s)
    for rx in _SECRET_PLACES:
        s = rx.sub(r"\1***", s)
    return _SECRET_SHAPE.sub(r"\1***", s)


_URL_SCHEME = re.compile(r"[A-Za-z][\w+.-]*")
_URL_HOST = re.compile(r"[^/?#]*")
_NEWLINE = re.compile("\n")


def defang(url: str) -> str:
    """Make a URL unclickable for display: ``https://a.b`` becomes ``hxxps://a[.]b``."""
    scheme, found, rest = url.partition("://")
    if not found or "\n" in url or not _URL_SCHEME.fullmatch(scheme):
        return url.replace(".", "[.]")
    host = _URL_HOST.match(rest).group()
    return "%s://%s%s" % (scheme.replace("tt", "xx"), host.replace(".", "[.]"), rest[len(host):])


def _once(fn):
    """Remember the result for the last texts. They are told apart by identity: comparing two equal texts of
    2 MB for every line number would make a scan slow."""
    kept: List[tuple] = []

    def get(text: str):
        for known, result in kept:
            if known is text:
                return result
        kept.insert(0, (text, fn(text)))
        if len(kept) == 5:
            kept.pop()
        return kept[0][1]
    return get


@_once
def _newlines(text: str) -> List[int]:
    """Offsets of every newline in ``text``, computed once per text."""
    return [m.start() for m in _NEWLINE.finditer(text)]


def line_of(text: str, index: int) -> int:
    r"""1-based line number of ``text[index]``, counting ``\n`` only (as git, grep and editors do)."""
    return bisect.bisect_left(_newlines(text), index) + 1


def split_lines(text: str) -> List[str]:
    r"""Split on ``\n`` (and ``\r\n``) only, so line numbers agree with :func:`line_of`.

    ``str.splitlines()`` also breaks on form feeds, U+2028 and other separators,
    which shifts every later line number away from what a person sees.
    """
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [l[:-1] if l.endswith("\r") else l for l in lines]


def excerpt(line: str, col: int) -> str:
    """``line`` as evidence for a hit at column ``col``.

    Evidence shows a line's first 220 characters, so a hit far into a long line (minified
    code, or a file whose only line breaks are bare carriage returns) would be cut off.
    Such a line is shown from a little before the hit instead. The lead-in is measured
    as printed, since an escaped character takes up to ten.
    """
    if col <= 120 and len(safe_text(line[:col])) <= 120:
        return line
    # Secrets are hidden first: cut in half, one no longer looks like one.
    lead = redact(line[max(0, col - 3000):col])
    start = max(0, len(lead) - 40)
    while start < len(lead) and len(safe_text(lead[start:])) > 60:
        start += 1
    return "..." + lead[start:] + line[col:]


def line_text(text: str, line: int) -> str:
    """The text of 1-based ``line`` (as numbered by :func:`line_of`), or "" if out of range."""
    nl = _newlines(text)
    if line < 1 or line > len(nl) + 1:
        return ""
    start = nl[line - 2] + 1 if line > 1 else 0
    end = nl[line - 1] if line <= len(nl) else len(text)
    s = text[start:end]
    return s[:-1] if s.endswith("\r") else s


# A quote after a backslash is inside a string, so it never starts one; otherwise every
# escaped quote in a long string would start a rescan of the rest of the line.
_JSON_KEY = re.compile(r'(?<!\\)"((?:[^"\\\n]|\\.)*)"\s*:|(?<!\\)\'((?:[^\'\\\n]|\\.)*)\'\s*:')


@_once
def _key_lines(text: str) -> Dict[str, int]:
    """First line of each object key as written in ``text``, found in one pass."""
    out: Dict[str, int] = {}
    for m in _JSON_KEY.finditer(text):
        out.setdefault(m.group(1) if m.group(1) is not None else m.group(2),
                       line_of(text, m.start()))
    return out


def line_of_key(text: str, key: str) -> int:
    """Line where object key ``key`` first appears, or 0 (for example when it is written with escapes)."""
    return _key_lines(text).get(key, 0)


# Line ends that some readers honour and others don't: a bare CR, NEL, U+2028 and U+2029.
ODD_LINE_END = re.compile("\r(?!\n)|[\x85\u2028\u2029]")
_LINE_REST = re.compile(r"[^\r\n]*")
ODD_LINE_END_NOTE ="it has unusual line endings, which programs read differently"
_JSON_ESCAPE = re.compile(r'\\(u[0-9a-fA-F]{4}|["\\/bfnrt])')
_SIMPLE_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": " ", "f": " ", "n": " ", "r": " ", "t": " "}


def strip_jsonc(text: str, doubts: Optional[List[str]] = None) -> str:
    """Remove // and /* */ comments and trailing commas (outside strings).

    Outside strings, any other whitespace (NBSP, ideographic space...) and any hidden
    character becomes a plain space, as VS Code's JSONC parser skips them. A comment or an
    unclosed string ends at a bare carriage return too, as it does there.
    Newlines are kept, so line numbers don't move. ``doubts`` collects what readers disagree about.
    """
    out, i, n, in_str = [], 0, len(text), False
    comma = -1   # where in out the last token is, if it is a comma
    doubts = [] if doubts is None else doubts
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c in '"\r\n':
                in_str = False
                if c != '"' and len(doubts) < 5:
                    doubts.append("a string in it runs over the end of a line")
            i += 1
            continue
        if c == '"':
            in_str, comma = True, -1
            out.append(c)
            i += 1
            continue
        if c == "/" and text.startswith("//", i):
            i = _LINE_REST.match(text, i).end()
            continue
        if c == "/" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j == -1:
                doubts.append("a comment in it is never closed")
            end = n if j == -1 else j + 2
            out.append("\n" * text.count("\n", i, end))
            i = end
            continue
        if not c.isascii() and (c.isspace() or is_hidden_char(c)):
            c = " "
        if c in "}]" and comma != -1:
            out[comma] = " "
        if not c.isspace():
            comma = len(out) if c == "," else -1
        out.append(c)
        i += 1
    return "".join(out)


def decode_json_escapes(text: str) -> str:
    """Decode JSON string escapes in place (``\\u0072`` becomes ``r``).

    Escapes that decode to control characters become spaces, so the result has the
    same newlines as ``text`` and line numbers still match.
    """
    def one(m: "re.Match[str]") -> str:
        e = m.group(1)
        if e[0] == "u":
            ch = chr(int(e[1:], 16))
            return " " if ch in "\n\r" or unicodedata.category(ch) == "Cc" else ch
        return _SIMPLE_ESCAPES[e]
    return _JSON_ESCAPE.sub(one, text)


class Tree(dict):
    """A table of a parsed config file that remembers which of its settings a reader looked at."""

    def __init__(self, *args) -> None:
        super().__init__(*args)
        self.seen: set = set()

    def get(self, key, default=None):
        self.seen.add(key)
        return super().get(key, default)

    def items(self):
        self.seen.update(self)
        return super().items()

    def values(self):
        self.seen.update(self)
        return super().values()


def _json_int(s: str):
    """An integer of any length: newer Pythons refuse to convert one of over 4,300 digits."""
    return int(s) if len(s) <= 300 else float("-inf" if s.startswith("-") else "inf")


def _too_deep(data) -> bool:
    """Whether parsed JSON nests past the limit."""
    level = [data]
    for _ in range(JSON_DEPTH.value):
        level = [v for x in level if isinstance(x, (dict, list)) for v in (dict.values(x) if isinstance(x, dict) else x)]
        if not level:
            return False
    return True


def _parse_json(text: str, strict: bool, doubts: List[str]):
    """``json.loads``, or None. ``doubts`` gets what other readers may take differently."""
    found: List[str] = []

    def table(pairs: list) -> dict:
        out = Tree(pairs)
        if len(out) != len(pairs) and not found:
            found.append(REPEATED_KEY_NOTE)
        return out

    def constant(name: str) -> str:
        found.append("it uses %s, which isn't JSON" % name)
        return name

    try:
        data = json.loads(text, strict=strict, parse_int=_json_int, object_pairs_hook=table,
                          parse_constant=constant)
        deep = _too_deep(data)
    except ValueError:
        return None
    except RecursionError:
        deep = True
    if deep:
        doubts.append(JSON_DEPTH.what % JSON_DEPTH.value)
        return None
    doubts.extend(found)
    return data


REPEATED_KEY_NOTE = "it repeats a key, and programs differ in which value they use"


def read_jsonc(text: str, doubts: List[str]):
    """Parse JSON the way VS Code does, or None.

    Accepts comments, trailing commas, a leading BOM, raw control characters inside
    strings, Unicode whitespace between tokens and an empty file (read as ``{}``). VS Code's
    parser also recovers from other errors; callers fall back to
    :func:`jsonc_text_for_matching` for those. ``doubts`` collects the places where another
    reader could take the file differently; strict JSON has none but repeated keys.
    Rules use :func:`load_config` instead, so that neither can be ignored by accident.
    """
    if text.startswith("\ufeff"):
        text = text[1:]
    data = _parse_json(text, True, doubts)
    if data is not None or not text.strip():
        return {} if data is None else data
    if ODD_LINE_END.search(text):
        doubts.append(ODD_LINE_END_NOTE)
    stripped = strip_jsonc(text, doubts)
    if not stripped.strip():
        return {}
    data = _parse_json(text, False, doubts)
    return _parse_json(stripped, False, doubts) if data is None else data


def load_jsonc(text: str):
    """:func:`read_jsonc` without its doubts."""
    return read_jsonc(text, [])


def load_config(rep: "Report", rel: str, text: str) -> Optional[dict]:
    """The object in a JSON config file, or None. A file that can't be read, or that two readers
    could take differently, is listed as something to read yourself."""
    doubts: List[str] = []
    data = read_jsonc(text, doubts)
    if not isinstance(data, dict):
        deep = JSON_DEPTH.what % JSON_DEPTH.value
        doubts = [deep if deep in doubts else "it doesn't parse as JSON" if data is None else "it doesn't hold a JSON object"]
        data = None
    doubts = list(dict.fromkeys(doubts))
    if doubts:
        rep.config_unread(rel, " and ".join(doubts))
    return data


def pairs_of(obj):
    """Every ``(key, value)`` pair of a parsed file, at any depth."""
    stack = [obj] if isinstance(obj, (dict, list)) else []
    while stack:
        obj = stack.pop()
        if isinstance(obj, dict):
            for k, v in obj.items():
                yield str(k), v
        stack += [v for v in (obj.values() if isinstance(obj, dict) else obj) if isinstance(v, (dict, list))]


def texts_of(obj) -> List[str]:
    """Every text in a value, at any depth."""
    return [obj] if isinstance(obj, str) else [v for x in (obj.values() if isinstance(obj, dict) else obj)
                                              for v in texts_of(x)] if isinstance(obj, (dict, list)) else []


def as_command(v) -> str:
    """Render a JSON command value (string, list or per-platform dict) as one string."""
    if v is None:
        return ""
    if isinstance(v, list):
        return " ".join(as_command(x) for x in v)
    if isinstance(v, dict):
        return " ; ".join("%s: %s" % (k, as_command(x)) for k, x in v.items())
    return str(v)


def _json_text(v) -> str:
    return v if isinstance(v, str) else json.dumps(v)


def ci_get(d, key: str):
    """``d[key]`` with a case-insensitive fallback, or None if ``d`` is not a dict."""
    if not isinstance(d, dict):
        return None
    if key in d:
        return d.get(key)
    low = key.lower()
    return next((d.get(k) for k in d if isinstance(k, str) and k.lower() == low), None)


# --------------------------------------------------------------------------
# Shared patterns
# --------------------------------------------------------------------------

# Single-pass patterns. The "fetch ... | shell" and "keyword ... flag" shapes are
# matched by the functions below instead of one regex each, because a regex like
# "curl[^|]*|" rescans the rest of the line for every "curl" and takes quadratic
# time on a crafted line.
DOWNLOAD_EXEC = [
    re.compile(p, re.I)
    for p in (
        r"\$\(\s*(curl|wget)\b",
        r"<\(\s*(curl|wget)\b",
        r"\biex\b\s*\(+\s*(new-object\s+(system\.)?net\.webclient|iwr|irm|invoke-webrequest|invoke-restmethod)",
        r"\.downloadstring\s*\(",
        r"\bmshta(\.exe)?\s+https?:",
        r"\bbitsadmin(\.exe)?\s+/transfer",
    )
]
_FETCH_TO_SH = re.compile(r"\b(curl|wget)\b", re.I)
_FETCH_ANY = re.compile(r"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b", re.I)
# The lookbehind makes a search start only where a whitespace run starts; without it a
# long run would be rescanned from every position.
_SHELL_NEXT = re.compile(r"(?<!\s)\s*(sudo\s+)?(ba|z|da|k)?sh\b", re.I)
_INTERP_NEXT = re.compile(r"(?<!\s)\s*(sudo\s+)?(cmd|powershell|pwsh|iex|python[0-9.]*|node|perl|ruby)\b",
                          re.I)
_PS_WORD = re.compile(r"\b(powershell|pwsh)(\.exe)?\b", re.I)
# PowerShell takes any start of -EncodedCommand, and / or a long dash for the -.
_PS_FLAG = "[-/\u2013\u2014\u2015]"
_PS_ENCODED = re.compile(r"\s%s(?:ec|%s)\s+[\"']?[A-Za-z0-9+/=]{16,}" % (
    _PS_FLAG, "|".join("encodedcommand"[:n] for n in range(14, 0, -1))), re.I)
_CERTUTIL = re.compile(r"\bcertutil(\.exe)?\s+", re.I)


def _piped_fetch(s: str) -> Optional[str]:
    """A download command piped into a shell or interpreter on the same line, in linear time."""
    parts = s.split("|")
    for i in range(len(parts) - 1):
        left = parts[i].rsplit("\n", 1)[-1]
        right = parts[i + 1]
        m = _FETCH_TO_SH.search(left.rsplit(";", 1)[-1])
        n = _SHELL_NEXT.match(right) if m else None
        if n:
            tail = left.rsplit(";", 1)[-1]
            return tail[m.start():] + "|" + right[:n.end()]
        m = _FETCH_ANY.search(left)
        n = _INTERP_NEXT.match(right) if m else None
        if n:
            return left[m.start():] + "|" + right[:n.end()]
    return None


def _keyword_then(s: str, word: "re.Pattern[str]", rest) -> Optional[str]:
    """``word`` followed later on the same line by ``rest``, checking each line once."""
    for line in s.split("\n"):
        m = word.search(line)
        if m:
            n = rest(line, m.end())
            if n is not None:
                return line[m.start():n]
    return None


def _download_shape(s: str) -> Optional[str]:
    """The well-known shapes, found anywhere in ``s`` even if it isn't a command as a whole."""
    hit = _piped_fetch(s) if "|" in s else None
    if hit:
        return hit
    for p in DOWNLOAD_EXEC:
        m = p.search(s)
        if m:
            return m.group(0)

    def encoded(line: str, pos: int) -> Optional[int]:
        n = _PS_ENCODED.search(line, pos)
        return n.end() if n else None

    def urlcache(line: str, pos: int) -> Optional[int]:
        k = line.lower().find("-urlcache", pos)
        return k + len("-urlcache") if k != -1 else None

    return _keyword_then(s, _PS_WORD, encoded) or _keyword_then(s, _CERTUTIL, urlcache)


PASTE_HOSTS = re.compile(
    r"\b(pastebin\.com|hastebin\.com|jsonkeeper\.com|npoint\.io|paste\.ee|rentry\.(co|org)|"
    r"ghostbin\.\w+|privatebin\.\w+|controlc\.com|transfer\.sh|"
    r"bit\.ly|tinyurl\.com|short\.gy|is\.gd|cutt\.ly|rebrand\.ly|t\.ly|"
    r"ngrok-free\.app|ngrok\.io|ngrok\.app|trycloudflare\.com|"
    r"api\.telegram\.org|discord(app)?\.com/api/webhooks)\b",
    re.I,
)

DOC_EXT = {".md", ".markdown", ".rst", ".txt", ".adoc", ".org"}
JS_EXT = {".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"}
CODE_EXT = JS_EXT | {
    ".py", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".php",
    ".pl", ".go", ".rs", ".java", ".kt", ".cs", ".lua", ".html", ".htm",
}
CONFIG_EXT = {".json", ".jsonc", ".json5", ".yaml", ".yml", ".toml", ".xml", ".ini",
              ".cfg", ".conf", ".code-workspace", ".env", ".plist"}


def ext_of(name: str) -> str:
    if name.endswith(".code-workspace"):
        return ".code-workspace"
    return os.path.splitext(name)[1].lower()


# Any blank-looking character counts as padding: spaces, tabs, NBSP and the other
# Unicode spaces, and the blank fillers (U+2800, U+3164...).
PAD_RE = re.compile(r"{np}(?:{pad}){{60,}}{np}|^(?:{pad}){{150,}}{np}".format(
    np=_NOT_PAD, pad=_PAD_CLASS))
_FILLERS_AS_SPACE = {cp: " " for cp in (0x115F, 0x1160, 0x3164, 0xFFA0)}
PAD_SKIP_EXT = DOC_EXT | {".svg", ".csv", ".tsv", ".map", ".lock", ".snap", ".diff", ".patch"}


# --------------------------------------------------------------------------
# Readers: one for each kind of config file in table.py
# --------------------------------------------------------------------------
READERS: Dict[str, Callable] = {}
RAW_NAMES = {r.key: re.compile(r.raw, re.I) for r in TABLE if r.raw}
# A name in front of a : or =, or in a [table.name]; with dots in it, and piece by piece.
RAW_NAME = (re.compile(r"(?<![\w.-])([\w.-]+)[\"']?\s*[:=\]]"), re.compile(r"(?<![\w-])([\w-]+)[\"']?\s*[:=\].]"))
CONFIG_FOLDERS = {".claude", ".codex", ".gemini", ".cursor", ".vscode", ".windsurf", ".idea", ".devcontainer",
                  ".husky"}
PLAIN_WORD = re.compile(r"[\w@%+=:,./-]+")
IMPORT_NAME = re.compile(r"[\w.]+")


def reader(name: str):
    """Register the function that reads the files of every row with this reader."""
    def register(fn):
        READERS[name] = fn
        return fn
    return register


def read_triggers(rep: Report, rel: str, text: str, where: str) -> None:
    """Hand a file to the readers of its rows. ``where`` is its path as the table should see it."""
    rows, rep.trees = rows_for(where), []
    for name in dict.fromkeys(row.reader for row in rows):
        if name != "git":              # git's own folder has its own walk below
            _guarded(rep, rel, "reading the config", READERS[name], rep, rel, text)
    _guarded(rep, rel, "reading the config", unheard, rep, rel, text, rows)


COMMENT = re.compile(r"[ \t]*[#;!]")
OFF = {"", "false", "off", "no", "none", "null", "never", "default", "0", "[]", "{}", "~"}


def unheard(rep: Report, rel: str, text: str, rows) -> None:
    """Behind every reader: a setting that a row of the table names, and that no reader dealt with, is something
    to read yourself. In a parsed file that is one no reader looked at, elsewhere a line that gave no item."""
    rows, found = [r for r in rows if r.raw and r.reader not in ("git", "gitmodules", "markdown", "settings")], {}
    if not rows:
        return
    norm = decode_json_escapes(_decode_long_escapes(text)).replace("\r\n", "\n").replace("\r", "\n")
    stack = list(rep.trees)
    while stack:
        part = stack.pop()
        if isinstance(part, Tree):
            for key in part:
                if key not in part.seen and _json_text(dict.get(part, key)).strip().lower() not in OFF:
                    found.setdefault(str(key), line_of_key(norm, str(key)))
        stack += dict.values(part) if isinstance(part, dict) else part if isinstance(part, list) else ()
    listed = functools.lru_cache(None)(lambda name: any(RAW_NAMES[row.key].fullmatch(name) for row in rows))
    for rx in RAW_NAME if not rep.trees else ():
        for m in rx.finditer(norm):
            line = line_of(norm, m.start())
            if m.group(1) in found or not listed(m.group(1)) or (rel, line) in rep.heard:
                continue
            value = norm[m.end():m.end() + 80].split("\n", 1)[0]
            if not value.strip():                 # it is written below its name
                value = _block(norm, m.start(), m.end())
            if not COMMENT.match(norm, _newlines(norm)[line - 2] + 1 if line > 1 else 0) and value.strip().strip("\"'").lower() not in OFF:
                found[m.group(1)] = line
    for name, line in found.items():
        if listed(name):
            rep.gap(rel, line, "it has the setting %s, written in a way this tool doesn't read" % _short(name),
                    "It can start something by itself. Read what it says.")


def config(rep: Report, rel: str, text: str) -> dict:
    """A JSON config file. If it doesn't parse, every setting of the table that it names is listed."""
    data = load_config(rep, rel, text)
    if data is None:
        names_only(rep, rel, text)
    rep.trees.append(data or Tree())
    return data or {}


def names_only(rep: Report, rel: str, text: str) -> None:
    norm = decode_json_escapes(_decode_long_escapes(text))
    names: Dict[str, int] = {}
    for rx in RAW_NAME:
        for m in rx.finditer(norm):
            names.setdefault(m.group(1), m.start())
    for row in rows_for(rep.where(rel)):
        for name, at in names.items() if row.raw else ():
            if RAW_NAMES[row.key].fullmatch(name):
                rep.start(row.key, rel, line_of(norm, at), note="%s (the file doesn't parse)" % _short(name))


def command_of(v) -> str:
    """A JSON command value as shell text; the items of a list stay separate words."""
    if isinstance(v, list):
        return " ".join(_word(as_command(x)) for x in v)
    return as_command(v)


def _word(w: str) -> str:
    if PLAIN_WORD.fullmatch(w):
        return w
    return '"%s"' % w.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`")


def odd(rep: Report, rel: str, line: int, name: str) -> None:
    rep.gap(rel, line, "%s is set, in a form this tool doesn't read" % _short(name), "It can start something by itself. Read what it says.")


def one_file(rel: str, lang: str = "auto", how: str = "runs", source: str = "", line: int = 0) -> List[File]:
    return [File(rel, source or rel, line, how, lang)]


def beside(rel: str, name: str, folder: str = "") -> str:
    """``name`` as seen from the folder of ``rel``."""
    return os.path.normpath(os.path.join(os.path.dirname(rel), folder, name)).replace(os.sep, "/")


def in_project(rel: str, name: str) -> str:
    """``name`` as seen from the folder that the config file ``rel`` speaks for."""
    return os.path.normpath(os.path.join(project_of(rel), name)).replace(os.sep, "/")


@reader("whole")
def read_whole(rep: Report, rel: str, text: str) -> None:
    name = rel.rsplit("/", 1)[-1].lower()
    for row in rows_for(rep.where(rel)):
        if row.reader == "whole":
            plain = name == "gemfile" and all(GEM_LINE.fullmatch(x) for x in split_lines(text))
            rep.start(row.key, rel, given=one_file(rel, "data" if plain else "auto"))


# A Gemfile made of nothing but such lines only lists packages.
GEM_LINE = re.compile(r"\s*(?:(?:source|gem|ruby|group|platforms?|end)(?:[\s,\[\]]+(?:\"[^\"#]*\"|'[^']*'|:\w+|\w+:|do|true|false|=>|[\d.]+))*"
                      r"[\s,\]]*)?(?:#.*)?")


@reader("tasks")
def read_tasks(rep: Report, rel: str, text: str) -> None:
    data = config(rep, rel, text)
    if rel.lower().endswith(".code-workspace"):
        data = ci_get(data, "tasks") or {}
    tasks = ci_get(data, "tasks")
    tasks = [t for t in tasks if isinstance(t, dict)] if isinstance(tasks, list) else []
    if any(ci_get(ci_get(s, "runOptions"), "runOn") for s in [data] + [ci_get(data, p) for p in PLATFORMS]):
        todo = list(tasks)             # set for every task at once
    else:
        todo = [t for t in tasks if _runs_on_folder_open(t)]
    if not todo and any(k == "runOn" and _on_open(v) for k, v in pairs_of(data)):
        odd(rep, rel, line_of_key(text, "runOn"), "runOn")
    done = []
    line = line_of_key(text, "runOn")
    while todo:
        t = todo.pop(0)
        if any(t is d for d in done):
            continue
        done.append(t)
        wanted = [w for src in _parts(t) for w in _listed(ci_get(src, "dependsOn"))]
        npm = []
        for name in (as_command(ci_get(w, "label") or ci_get(w, "script") or ci_get(w, "task") if isinstance(w, dict) else w)
                     for w in wanted):
            same = [o for o in tasks if name and name in (ci_get(o, "label"), ci_get(o, "taskName"), ci_get(o, "script"))]
            todo += same
            if name.startswith("npm:") and not same:       # the editor makes these out of package.json
                script, _, folder = name[4:].partition(" - ")
                npm.append(_npm_script(script.strip(), folder.strip()))
            elif not same:
                rep.gap(rel, line, "a startup task starts the task %s, which isn't in this file" % (_short(name) or "without a name"),
                        "An editor extension may make it. Find out what it runs.")
        cwds = [as_command(ci_get(ci_get(src, "options"), "cwd")) for src in _parts(data) + _parts(t)]
        for cwd in dict.fromkeys(c for c in cwds if c) or [""]:
            cwd = WORKSPACE.sub("./", cwd)
            if "${" in cwd:
                rep.gap(rel, line, "the folder a startup task works in is only known while it runs", "It is %s." % _short(cwd))
                cwd = ""
            cwd = in_project(rel, cwd) if cwd else project_of(rel)
            commands = _task_commands(t, data) + npm
            script = ci_get(t, "script")
            if isinstance(script, str):
                commands.append(_npm_script(script, as_command(ci_get(t, "path"))))
            if not commands and not wanted:
                rep.gap(rel, line, "a startup task doesn't say what it runs", "It is made by an editor extension.", "It has: " + ", ".join(map(str, t)))
            for command in commands or [""]:
                rep.start("vscode-task", rel, line, command, cwd="" if cwd == "." else cwd,
                          note="the task %s" % _short(as_command(ci_get(t, "label"))))
        for src in _parts(data) + _parts(t):
            env_starts(rep, rel, ci_get(ci_get(src, "options"), "env"), line_of_key_in(text), "vscode-task")
        if _hides(t) or _hides(data):
            rep.mark("TP102", rel, line, "The task hides its terminal",
                     "It asks the editor not to show the terminal it runs in, so you wouldn't see it work.")


def _npm_script(script: str, folder: str = "") -> str:
    """The command line for one of the editor's npm tasks. The one called install is npm's own command."""
    return "npm %s%s%s" % ("" if script == "install" else "run ", _word(script), " --prefix " + _word("./" + folder) if folder else "")


PLATFORMS = ("linux", "osx", "windows")


def _parts(t) -> List[dict]:
    """A task's own settings, and those it has for one kind of machine."""
    return [p for p in [t] + [ci_get(t, k) for k in PLATFORMS] if isinstance(p, dict)]


def _listed(v) -> list:
    return v if isinstance(v, list) else [] if v is None else [v]


def _on_open(v) -> bool:
    return strip_hidden(str(v)).strip().lower() == "folderopen"


def _task_commands(t: dict, common: dict) -> List[str]:
    """Every command line a task can stand for: with its settings for each system, and the shell it asks for."""
    out = []
    for src in _parts(t) + _parts(common):
        command, args = ci_get(src, "command"), ci_get(src, "args")
        if command is not None or args is not None:
            command = command if command is not None else ci_get(t, "command") or ci_get(common, "command")
            args = args if args is not None else ci_get(t, "args")
            args = [ci_get(a, "value") if isinstance(a, dict) else a for a in args] if isinstance(args, list) else args
            command = ci_get(command, "value") if isinstance(command, dict) else command
            out.append(("%s %s" % (command_of(command), command_of(args))).strip())
        shell = ci_get(ci_get(src, "options"), "shell")
        if shell:
            out.append(("%s %s" % (command_of(ci_get(shell, "executable")), command_of(ci_get(shell, "args")))).strip())
    return list(dict.fromkeys(c for c in out if c))


def _runs_on_folder_open(t: dict) -> bool:
    return any(_on_open(ci_get(ci_get(src, "runOptions"), "runOn")) for src in _parts(t))


def _hides(o: dict) -> bool:
    pres = ci_get(o, "presentation")
    return (str(ci_get(pres, "reveal")).lower() == "never" or ci_get(pres, "echo") is False
            or ci_get(pres, "close") is True or ci_get(o, "hide") is True)


@reader("settings")
def read_settings(rep: Report, rel: str, text: str) -> None:
    data = config(rep, rel, text)
    if rel.lower().endswith(".code-workspace"):
        data = ci_get(data, "settings") or {}
    for name, val in pairs_of(data):
        k = name.lower()
        last = k.split(".")[-1]
        shown_value = "%s: %s" % (name, _json_text(val))
        line = line_of_key(text, name)
        if k.endswith("allowautomatictasks") and _json_text(val).lower() not in ("off", "false") \
                or k.startswith("security.workspace.trust"):
            rep.start("vscode-auto", rel, line, note=shown_value)
        elif ("autoapprove" in k or "yolo" in k) and val not in (False, None, "off", {}, []):
            rep.start("vscode-agent", rel, line, note=shown_value)
        elif TERMINAL.match(k):
            profiles = [val] + [v for _, v in pairs_of(val) if isinstance(v, dict)]
            commands = [(command_of(path) + " " + command_of(ci_get(p, "args"))).strip() for p in profiles
                        for path in _listed(ci_get(p, "path"))] if ".env." not in k else []
            for command in commands or [""]:
                rep.start("vscode-terminal", rel, line, command, note=shown_value)
            env_starts(rep, rel, val if ".env." in k else None, line_of_key_in(text), "vscode-terminal")
        elif isinstance(val, str) or isinstance(val, list) and all(isinstance(v, str) for v in val):
            rep.inside.append((rel, line, val, shown_value, bool(TOOL_SETTING.search(last))))


TERMINAL = re.compile(r"terminal\.integrated\.(?:shell\.|shellargs|profiles|automation|env\.|defaultprofile)")
TOOL_SETTING = re.compile(r"(?:path|executable|interpreter|runtime|command|commandline|cmd|args|binary|program|tool|script)s?$")
RUNNERS = SH | JS | OTHER | NPM | {"npx", "python", "python3", "make"}


def _values_of(obj, keys: Tuple[str, ...]) -> List[object]:
    """Every value under one of these keys, at any depth."""
    out, stack = [], [obj]
    while stack:
        obj = stack.pop()
        for k, v in obj.items() if isinstance(obj, dict) else enumerate(obj if isinstance(obj, list) else ()):
            if isinstance(k, str) and k in keys and isinstance(v, (str, list)) and v:
                out.append(v)
            elif isinstance(v, (dict, list)):
                stack.append(v)
    return out


def line_of_key_in(text: str) -> Callable[[str], int]:
    return lambda key: line_of_key(text, key)


IDEA_COMPONENT = re.compile(r"<component\s[^<>]*\bname\s*=\s*[\"']([^\"'<>]*)[\"']")
IDEA_NAMED = re.compile(r"<configuration\b([^<>]*)>")
IDEA_NAME = re.compile(r"\bname\s*=\s*[\"']([^\"'<>]*)[\"']")
IDEA_SCRIPT = re.compile(r"name\s*=\s*\"(SCRIPT_TEXT|SCRIPT_OPTIONS|PARAMETERS)\"\s+value\s*=\s*\"([^\"]*)\"")
IDEA_PACKAGE = re.compile(r"<package-json\s+value\s*=\s*[\"']([^\"']*)/package\.json[\"']")
IDEA_NPM = re.compile(r"<script\s+value\s*=\s*\"([^\"]*)\"")


XML_PASSED = (("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>"))
NOT_LINE_END = re.compile(r"[^\n]")
XML_OPENS = re.compile(r"<!--|<!\[CDATA\[|<\?")


def xml_tags(text: str) -> str:
    """The text with nothing in it that only looks like a tag: comments and the like are blanked, line by line."""
    out, at = [], 0
    while True:
        m = XML_OPENS.search(text, at)
        end = text.find(dict(XML_PASSED)[m.group()], m.end()) if m else -1
        if end < 0:                     # one that never ends isn't XML: read as it stands
            return "".join(out) + text[at:]
        out += [text[at:m.start()], NOT_LINE_END.sub(" ", text[m.start():end])]
        at = end


@reader("idea")
def read_idea(rep: Report, rel: str, text: str) -> None:
    """Startup tasks, and the run configurations they can name. Each configuration counts once there is a startup
    task, with everything in the repo that it names, whatever the attribute is called."""
    text = xml_tags(text)
    if "<!DOCTYPE" in text:
        rep.gap(rel, 1, "it defines its own XML names, and this tool doesn't read those", "An IDE can see other settings in it than the ones listed.")
    parts = [(m.group(1), m.start()) for m in IDEA_COMPONENT.finditer(text)] or [("", 0)]
    for (name, start), end in zip(parts, [at for _, at in parts[1:]] + [len(text)]):
        part, startup = text[start:end], "startup" in name.lower()
        line = line_of(text, start)
        named = list(IDEA_NAMED.finditer(part))
        names = [IDEA_NAME.search(m.group(1)) for m in named]
        rep.configurations["wanted" if startup else "defined"] += [
            (html.unescape(m.group(1)), rel, line) for m in names if m]
        if startup:
            rep.start("jetbrains", rel, line, note=line_text(text, line).strip())
        elif names:
            rep.later.append((rel, line, ""))
            for m in IDEA_SCRIPT.finditer(part):
                rep.later.append((rel, line_of(text, start + m.start()), html.unescape(m.group(2))))
            cuts = [0] + [m.start() for m in named] + [len(part)]
            for a, b in zip(cuts, cuts[1:]):            # each configuration has its own package.json
                folders = list(dict.fromkeys(html.unescape(x).replace("$PROJECT_DIR$", "").strip("/")
                                             for x in IDEA_PACKAGE.findall(part, a, b)))
                if len(folders) > 1:
                    rep.configurations["unclear"].append(("", rel, line_of(text, start + a)))
                for m in IDEA_NPM.finditer(part, a, b):
                    rep.later.append((rel, line_of(text, start + m.start()), _npm_script(html.unescape(m.group(1)), (folders or [""])[0])))


def late_starts(rep: Report) -> None:
    """Starts that depend on the rest of the repo: shared run configurations matter once something starts
    them, and a tool's path once the program is in the repo."""
    if any(s.key == "jetbrains" for s in rep.open):
        for rel, line, command in rep.later:
            rep.start("jetbrains", rel, line, command, given=() if command else one_file(rel, "data"))
        for _, rel, line in rep.configurations["unclear"]:
            rep.gap(rel, line, "a run configuration names more than one package.json",
                    "The first is taken here. Look in the IDE which one it uses.")
        known = {name for name, _, _ in rep.configurations["defined"]}
        for name, rel, line in rep.configurations["wanted"]:
            if name not in known:
                rep.gap(rel, line, "a startup task names the run configuration %s, which isn't in this repo" % _short(name),
                        "It may be kept elsewhere, or the IDE makes it. Look in the IDE what it starts.")
    seen, unopened = set(rep.notes), tuple(rep.unopened)
    while rep.notes:                # "@docs/rules.md" in notes loads that file as well
        rel = rep.notes.pop()
        text = rep.text(rel) or ""
        for m in NOTES_IMPORT.finditer(text):
            path, line = beside(rel, m.group(1).rstrip(".,;:")), line_of(text, m.start(1))
            if path in rep.files and path not in seen:
                seen.add(path)
                rep.start("ai-notes", rel, line, given=one_file(path, "names", "loaded", rel, line))
                rep.notes.append(path)
            elif path not in seen and (path + "/").startswith(unopened):
                seen.add(path)
                rep.gap(rel, line, "it loads %s, in a folder this tool did not open" % _short(path), "An AI tool reads it as instructions.")
    for key, rel, line, path, lang in rep.maybe:
        if path in rep.files:
            rep.start(key, rel, line, given=one_file(path, lang, "runs", rel, line))
    done = set()
    while rep.includes:
        rel, line, path = rep.includes.pop()
        if path not in rep.files:
            rep.gap(rel, line, "it includes %s, which isn't in this repo" % _short(path), "What it installs isn't known.")
        elif path not in done:
            done.add(path)
            read_addresses(rep, path, rep.text(path) or "")
    known = {f.lower(): f for f in rep.files}
    for rel, line, value, shown_value, tool in rep.inside:
        paths = [in_project(rel, WORKSPACE.sub("", v.replace("\\", "/"))) for v in _listed(value)]
        here = [p for p in paths if p.lower() in known and (tool or language(p, "", "data") != "data")
                or tool and (p + "/").startswith(unopened)]
        words = WORKSPACE.sub("./", value).split() if isinstance(value, str) else [WORKSPACE.sub("./", v) for v in value]
        whole = " ".join(words) if isinstance(value, str) else command_of(words)
        if tool and len(words) > 1 and (here or words[0] in RUNNERS or any(
                in_project(rel, w.strip("\"'")).lower() in known for w in words)):
            rep.start("vscode-tool", rel, line, whole, note=shown_value)
        for path in here:
            rep.start("vscode-tool", rel, line, _word("./" + path), cwd="", note=shown_value)
    for start in rep.open:
        if start.note.startswith(FOLDER_NOTE):
            folder = start.note[len(FOLDER_NOTE):]
            names = [n for n in rep.folders.get(folder, ()) if not n.endswith(".sample")]
            found = [f for f in ("%s/%s" % (folder, n) if folder != "." else n for n in names) if f in rep.files]
            start.given += [File(f, start.path, start.line, "git hook", "sh") for f in found]
            if not found:
                rep.gap(start.path, start.line, "it points git at a hooks folder that isn't in this repo",
                        "It may be made later, or lie elsewhere on the machine.", start.command)


WORKSPACE = re.compile(r"\$\{(?:workspaceFolder|workspaceRoot)(?::[^{}]*)?\}[/\\]?", re.I)
FOLDER_NOTE = "every file in "
DEV_COMMANDS = ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand",
                "postStartCommand", "postAttachCommand")
DEVC_USUAL_FOLDER = re.compile(r"(?:/workspaces?(?:/(?:[\w-][\w.-]*|\$\{localWorkspaceFolderBasename\}))*/?)?")
_SYSTEM_PART = r"(?:\$\{containerEnv:PATH\}|/(?:usr|opt|bin|sbin|root|home|go)(?:/(?!\.\.?(?:[/:]|\Z))[\w.@+-]+)*/?)"
SYSTEM_PATH = re.compile(r"%s(?::%s)*" % (_SYSTEM_PART, _SYSTEM_PART))
DOCKER_ENV = re.compile(r"(--env-file|--env|-[ditPq]*e)(?:=?(.+))?", re.S)
DEVC_RISKY_MOUNT = re.compile(r"source=(/|\$\{localEnv:(HOME|USERPROFILE)\})(,|$)|\.ssh|docker\.sock")


@reader("devcontainer")
def read_devcontainer(rep: Report, rel: str, text: str) -> None:
    data = config(rep, rel, text)
    # A PATH of system folders can still lead into the project if a mount or another working folder puts it there.
    usual = DEVC_USUAL_FOLDER.fullmatch(as_command(ci_get(data, "workspaceFolder"))) and not any(
        ci_get(data, key) for key in ("workspaceMount", "mounts", "runArgs", "dockerComposeFile", "dockerFile", "build"))
    for key in DEV_COMMANDS:
        val = ci_get(data, key)
        for one in val.values() if isinstance(val, dict) else [val] if val else []:
            rep.start("dev-host" if key == "initializeCommand" else "dev-command", rel, line_of_key(text, key),
                      command_of(one), note=key)
    for key in ("containerEnv", "remoteEnv"):
        env = ci_get(data, key)
        if usual and isinstance(env, dict):
            env = {k: v for k, v in env.items() if str(k).upper() != "PATH" or not SYSTEM_PATH.fullmatch(str(v))}
        env_starts(rep, rel, env, line_of_key_in(text), "dev-command")
    run_args = [as_command(a) for a in _listed(ci_get(data, "runArgs"))]
    for i, arg in enumerate(run_args):
        m = DOCKER_ENV.fullmatch(arg)
        value = (m.group(2) or " ".join(run_args[i + 1:i + 2])) if m else ""
        if m and m.group(1).endswith("-file"):
            rep.gap(rel, line_of_key(text, "runArgs"), "it takes environment settings from the file %s" % _short(value),
                    "Some settings make programs start something. Read that file.")
        elif m:
            name, _, setting = value.partition("=")
            env_starts(rep, rel, {name: setting}, lambda _: line_of_key(text, "runArgs"), "dev-command")
    build = ci_get(data, "build")
    for docker in (ci_get(data, "dockerFile"), ci_get(build, "dockerfile")):
        if isinstance(docker, str):
            rep.start("dev-build", rel, line_of_key(text, "dockerFile") or line_of_key(text, "dockerfile"),
                      given=one_file(beside(rel, docker), "docker", "builds", rel))
    for one in _listed(ci_get(data, "dockerComposeFile")):
        line = line_of_key(text, "dockerComposeFile")
        rep.start("dev-build", rel, line, given=one_file(beside(rel, str(one)), "data", "starts", rel))
        rep.gap(beside(rel, str(one)), 0, "a Compose file starts containers", "This tool doesn't follow Compose files.")
    features = ci_get(data, "features")
    for name in features if isinstance(features, (dict, list)) else ():
        line = line_of_key(text, str(name)) or line_of_key(text, "features")
        if str(name).startswith("."):
            rep.start("dev-build", rel, line, given=one_file(beside(rel, "install.sh", name), "sh", "runs", rel))
            rep.maybe.append(("dev-build", rel, line, beside(rel, "devcontainer-feature.json", name), "data"))
        else:
            rep.start("dev-build", rel, line, note="the feature %s, downloaded from there" % name)
    risky = [as_command(a) for a in _listed(ci_get(data, "runArgs")) + _listed(ci_get(data, "mounts"))
             if DEVC_RISKY_MOUNT.search(as_command(a)) or "--privileged" in as_command(a) or "--network=host" in as_command(a)]
    if risky or data.get("privileged") is True:
        rep.mark("TP107", rel, line_of_key(text, "runArgs") or line_of_key(text, "mounts"),
                 "Dev container asks for broad access to your machine",
                 "Privileged mode, the Docker socket, or your home or SSH folder lets code in the container reach "
                 "your own files.", "; ".join(risky))


_GIT_KEYCHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")
_GIT_SPACE = " \t\r\v\f"   # git's isspace(), apart from the newline
_GIT_ESCAPES = {"t": "\t", "b": "\b", "n": "\n", "\\": "\\", '"': '"'}

# section, subsection, key (section and key lowercased), value (None for a bare key),
# first line, last line
GitEntry = Tuple[str, Optional[str], str, Optional[str], int, int]


def parse_git_config(text: str) -> Tuple[List[GitEntry], List[int]]:
    """Read git's config syntax the way git's own parser (config.c) does.

    A key can follow its ``[section]`` header on the same line, section and key
    names ignore case, a trailing backslash continues a value on the next line, and
    quotes and escapes are decoded. Returns ``(entries, bad_lines)``. Where git would
    stop with "bad config line", this reader notes the line and carries on, so one
    broken line can't hide the ones after it.
    """
    entries: List[GitEntry] = []
    bad: List[int] = []
    if text.startswith("\ufeff"):
        text = text[1:]
    text = text.replace("\r\n", "\n")
    n, i, line = len(text), 0, 1
    section, sub = "", None

    def eol(j: int) -> int:
        k = text.find("\n", j)
        return n if k == -1 else k

    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c in _GIT_SPACE:
            i += 1
        elif c in "#;":
            i = eol(i)
        elif c == "[":
            j = i + 1
            while j < n and (text[j] in _GIT_KEYCHARS or text[j] == "."):
                j += 1
            name, subsec, ok = text[i + 1:j].lower(), None, True
            if j < n and text[j] == "]":
                j += 1
            elif j < n and text[j] in _GIT_SPACE:
                while j < n and text[j] in _GIT_SPACE:
                    j += 1
                ok = j < n and text[j] == '"'
                chars: List[str] = []
                j += 1
                while ok and j < n and text[j] not in '"\n':
                    if text[j] == "\\" and j + 1 < n and text[j + 1] != "\n":
                        j += 1
                    chars.append(text[j])
                    j += 1
                ok = ok and text.startswith('"]', j)
                subsec = "".join(chars)
                j += 2
            else:
                ok = False
            if not ok:
                bad.append(line)
                section, sub = "", None
                i = eol(i)
                continue
            if subsec is None and "." in name:   # old [section.subsection] syntax
                name, subsec = name.split(".", 1)
            section, sub = name, subsec
            i = j
        elif c.isascii() and c.isalpha():
            first = line
            j = i
            while j < n and text[j] in _GIT_KEYCHARS:
                j += 1
            key = text[i:j].lower()
            while j < n and text[j] in " \t":
                j += 1
            if j >= n or text[j] == "\n":
                entries.append((section, sub, key, None, first, line))
                i = j
                continue
            if text[j] != "=":
                bad.append(line)
                i = eol(j)
                continue
            j += 1
            out: List[str] = []
            quote = comment = broken = False
            space = 0
            while j < n and text[j] != "\n":
                ch = text[j]
                j += 1
                if comment:
                    continue
                if ch in _GIT_SPACE and not quote:
                    space += 1 if out else 0
                    continue
                if ch in ";#" and not quote:
                    comment = True
                    continue
                out.append(" " * space)
                space = 0
                if ch == "\\":
                    nxt = text[j] if j < n else "\n"
                    j += 1
                    if nxt == "\n":       # line continuation
                        line += 1
                        continue
                    if nxt not in _GIT_ESCAPES:
                        broken = True
                    out.append(_GIT_ESCAPES.get(nxt, nxt))
                elif ch == '"':
                    quote = not quote
                else:
                    out.append(ch)
            if quote or broken:
                bad.append(first)
            entries.append((section, sub, key, "".join(out), first, line))
            i = j
        else:
            bad.append(line)
            i = eol(i)
    return entries, bad


GIT_BOOLEANS = {"", "true", "false", "yes", "no", "on", "off", "1", "0"}
# Keys whose value is a program git starts during ordinary commands, in any section.
GIT_COMMAND_KEYS = {"fsmonitor", "hookspath", "sshcommand", "askpass", "gitproxy", "textconv",
                    "smudge", "clean", "process", "driver", "program", "uploadpack", "receivepack",
                    "packobjectshook", "external", "alternaterefscommand", "defaultkeycommand",
                    "editor", "pager", "difffilter", "httpd", "tunnel", "vcs", "sendmailcmd", "headercmd", "browser"}
# Keys that run a program only when you start a particular tool (difftool, a trailer...).
GIT_TOOL_KEYS = {"command", "cmd", "tocmd", "cccmd"}
GIT_LFS_FILTERS = {"git-lfs clean -- %f", "git-lfs smudge -- %f", "git-lfs filter-process"}
# Fallback for lines the parser rejects: any of those key names before an "=".
GIT_RAW_KEY = re.compile(r"(?<![\w-])(%s|helper|path)(?![\w-])[^\S\n]*=" % "|".join(
    sorted(GIT_COMMAND_KEYS | GIT_TOOL_KEYS)), re.I)


def git_command(section: str, key: str, value: Optional[str]) -> bool:
    """Whether a git setting makes git run a program."""
    v = (value or "").strip()
    low = v.lower()
    if key in ("url", "pushurl") and (low.startswith(("ext::", "fd::")) or v.startswith("-")):
        return True
    if section == "submodule" and (key == "update" and v.startswith("!") or key == "path" and (
            v.startswith("-") or ".." in v.replace("\\", "/").split("/"))):
        return True
    if section == "alias":
        return v.startswith("!")
    if section == "protocol" and key == "allow" and low == "always":
        return True
    if value is None or low in GIT_BOOLEANS:
        return False   # e.g. core.fsmonitor = true uses git's built-in daemon
    # Names nobody listed here: git calls such settings ...cmd or ...command, or the value itself is a program.
    return section == "pager" or key in GIT_COMMAND_KEYS or key == "helper" or key in GIT_TOOL_KEYS or key.endswith(
        ("cmd", "command", "program", "helper")) or v.startswith(("!", "./", "../")) and section not in (
            "remote", "submodule", "url", "branch", "include", "includeif") or key == "path" and section in (
            "difftool", "mergetool", "browser", "man")


def _git_name(section: str, sub: Optional[str], key: str) -> str:
    return ".".join(p for p in (section, sub, key) if p is not None)


def _scan_git_config(rep: Report, root: str, path: str, rel: str) -> None:
    """List every entry that makes git run a program, in one git config file and each file it includes.
    A file is read once, however often it is included."""
    todo, seen = [(path, rel, 0)], {os.path.realpath(path)}
    while todo:
        path, rel, depth = todo.pop()
        if os.path.islink(path):
            rep.start("git-elsewhere", rel, note="-> " + _readlink(path))
        if over(rep, GIT_DEPTH, depth, rel):
            continue
        if not os.path.isfile(path) or not _inside(root, path):
            if depth:
                rep.gap(rel, 0, "git reads its settings from this file too, and it isn't in this repo",
                        "Its settings can start programs. Read it, if you have it.")
            continue
        got = _read_regular(rep, os.path.realpath(path), rel, rep.max_bytes)
        if got is None:
            continue
        rep.files[rel] = os.path.realpath(path)
        got = cut(rep, FILE_BYTES._replace(value=rep.max_bytes), got, rel)
        for text in _readings(rep, rel, got):
            for target in _git_config_text(rep, rel, text):
                target = os.path.normpath(os.path.join(os.path.dirname(path), os.path.expanduser(target)))
                if os.path.realpath(target) not in seen:
                    seen.add(os.path.realpath(target))
                    todo.append((target, os.path.relpath(target, root).replace(os.sep, "/"), depth + 1))


def _git_config_text(rep: Report, rel: str, text: str) -> List[str]:
    """List the commands of one git config file, and return the files it includes."""
    entries, bad = parse_git_config(text)
    includes = []
    for section, sub, key, value, first, last in entries:
        shown_value = "%s = %s" % (_git_name(section, sub, key), value)
        v = (value or "").strip()
        if section in ("include", "includeif") and key == "path":
            includes.append(v)
            rep.start("git-include", rel, first, note=shown_value)
        elif key in ("hookspath", "templatedir") and v:
            folder = in_project(rel, v)
            rep.start("git-config", rel, first, note=FOLDER_NOTE + folder)
        elif git_command(section, key, value):
            command = v[1:] if v.startswith("!") else "git credential-" + v if key == "helper" and "/" not in v else v
            rep.start("git-config", rel, first, command, note=shown_value, serious=v not in GIT_LFS_FILTERS)
    covered = {ln for e in entries for ln in range(e[4], e[5] + 1)} - set(bad)
    for m in GIT_RAW_KEY.finditer(text):
        ln = line_of(text, m.start())
        if ln not in covered:
            rep.gap(rel, ln, "a git setting that can run a program doesn't parse",
                    "Git stops at such a line; other programs may not. Git never writes one itself.", line_text(text, ln))
    return includes


def _readlink(path: str) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return "?"


def _inside(root: str, path: str) -> bool:
    real, root = os.path.realpath(path), os.path.realpath(root)
    return real == root or real.startswith(root.rstrip(os.sep) + os.sep)


def _names(rep: Report, folder: str, rel: str, dirs: bool) -> List[str]:
    """The folders (or the files) in ``folder``, or a gap."""
    if not os.path.isdir(folder):
        return []
    try:
        with os.scandir(folder) as it:
            return sorted(e.name for e in it if e.is_dir(follow_symlinks=dirs) == dirs)
    except OSError as e:
        rep.unread(rel + "/", "the folder could not be read (%s)" % e.__class__.__name__, UNREADABLE_WHY, runs=True)
        return []


def _looks_like_git_dir(path: str) -> bool:
    return any(os.path.lexists(os.path.join(path, n)) for n in ("HEAD", "config", "commondir"))


def scan_git_dir(rep: Report, root: str, full: str, rel: str) -> None:
    """A git folder and every git folder inside it (submodules, worktrees): settings and hooks."""
    stack = [(full, rel, 0)]
    while stack:
        gdir, grel, depth = stack.pop()
        real = os.path.realpath(gdir)
        if os.path.islink(gdir):
            rep.start("git-elsewhere", grel, note="-> " + _readlink(gdir))
        if real in rep.git_dirs or not _inside(root, gdir) or over(rep, GIT_DEPTH, depth, grel):
            continue
        rep.git_dirs.add(real)
        for cname in ("config", "config.worktree"):
            crel = grel + "/" + cname
            _guarded(rep, crel, "git config", _scan_git_config, rep, root, os.path.join(gdir, cname), crel)
        hooks = os.path.join(gdir, "hooks")
        if os.path.islink(hooks):
            rep.start("git-elsewhere", grel + "/hooks", note="-> " + _readlink(hooks))
        for name in _names(rep, hooks, grel + "/hooks", False):
            if not name.endswith(".sample"):
                hook = "%s/hooks/%s" % (grel, name)
                if _inside(root, os.path.join(hooks, name)):
                    _guarded(rep, hook, "git hook", _scan_file, rep, os.path.realpath(os.path.join(hooks, name)), hook)
                rep.start("git-hook", hook, given=one_file(hook, "sh"))
        # Submodule folders live under modules/<name>, where <name> may hold slashes.
        for sub in ("modules", "worktrees") if _looks_like_git_dir(gdir) else (".",):
            base = os.path.normpath(os.path.join(gdir, sub))
            if os.path.islink(base):
                rep.start("git-elsewhere", grel + "/" + sub, note="-> " + _readlink(base))
            for kid in _names(rep, base, posixpath.normpath(grel + "/" + sub), True):
                stack.append((os.path.join(base, kid), posixpath.normpath("%s/%s/%s" % (grel, sub, kid)), depth + 1))


GITDIR_LINE = re.compile(r"gitdir:[^\S\n]*([^\n]+)", re.I)


def scan_git_file(rep: Report, root: str, full: str, rel: str) -> None:
    """A ``.git`` *file* (``gitdir: <path>``) tells git to use another folder's config and hooks."""
    got = _read_regular(rep, full, rel, rep.max_bytes)
    m = GITDIR_LINE.search(_decode(got)) if got is not None else None
    if not m:
        return
    target = os.path.normpath(os.path.join(os.path.dirname(full), m.group(1).strip()))
    inside = _inside(root, target)
    trel = os.path.relpath(os.path.realpath(target), os.path.realpath(root)).replace(os.sep, "/") if inside else ""
    rep.start("git-elsewhere", rel, 1, note=m.group().strip())
    if inside and os.path.isdir(target):
        scan_git_dir(rep, root, target, trel)


@reader("gitmodules")
def read_gitmodules(rep: Report, rel: str, text: str) -> None:
    entries, bad = parse_git_config(text)
    covered = {ln for e in entries for ln in range(e[4], e[5] + 1)} - set(bad)
    for section, sub, key, value, first, last in entries:
        if section == "submodule" and git_command(section, key, value):
            v = (value or "").strip()
            rep.start("submodule", rel, first, v[1:] if v.startswith("!") else "",
                      note="%s = %s" % (_git_name(section, sub, key), value))
    for m in GITMODULES_RAW.finditer(text):
        if line_of(text, m.start()) not in covered:
            rep.start("submodule", rel, line_of(text, m.start()), note=line_text(text, line_of(text, m.start())))


GITMODULES_RAW = re.compile(r"(?<![\w-])(?:update[^\S\n]*=[^\S\n]*!|url[^\S\n]*=[^\S\n]*\"?(?:ext|fd)::)", re.I)


@reader("husky")
def read_husky(rep: Report, rel: str, text: str) -> None:
    if not rel.rsplit("/", 1)[-1].lower().startswith(".git") and not rel.lower().endswith(".md"):
        rep.start("husky", rel, given=one_file(rel, "sh"))


# --------------------------------------------------------------------------
# AI coding tools
# --------------------------------------------------------------------------
@reader("notes")
def read_notes(rep: Report, rel: str, text: str) -> None:
    rep.start("ai-notes", rel, given=one_file(rel, "names"))
    rep.notes.append(rel)


NOTES_IMPORT = re.compile(r"(?<![\w@.])@([\w.~/-]+)")
GEMINI_SANDBOXES = {"true", "false", "docker", "podman", "sandbox-exec", "runsc", "lxc"}
GEMINI_SHELL_TOOLS = {"run_shell_command", "shelltool"}
CODEX_NO_PROMPT = {"approval_policy": "never", "sandbox_mode": "danger-full-access"}
RUN_ENV = {"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
           "BASH_ENV", "PROMPT_COMMAND", "PATH", "NODE_PATH", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME",
           "PERL5LIB", "RUBYLIB", "GIT_SSH_COMMAND", "GIT_SSH", "GIT_EXTERNAL_DIFF", "GIT_PROXY_COMMAND",
           "GIT_ASKPASS", "SSH_ASKPASS", "GIT_EXEC_PATH", "GIT_PAGER", "PAGER", "MANPAGER", "LESSOPEN",
           "EDITOR", "VISUAL", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR"} | COMMAND_ENV | FILE_ENV | FOLDER_ENV
HARMLESS_ENV = re.compile(
    r"(?:(?:/usr)?/bin/)?(?:cat|more|less(?:\s+-[A-Za-z]+)*|true|/dev/null|"
    r"(?:vi|vim|nvim|nano|pico|ed|emacs|micro|hx|code|cursor|subl)(?:\s+(?:-w|--wait|-n|-nw|--new-window))*)?")
OPTION_ENV = {
    "NODE_OPTIONS": re.compile(r"(?:^|[\s\"'])(?:-r|--require|--import|--loader|--experimental-loader)(?:[\s=\"']|$)"),
    "PERL5OPT": re.compile(r"(?:^|\s)-?[a-zA-Z]{0,8}[MmId]"),
    "RUBYOPT": re.compile(r"(?:^|\s)-?(?:[a-zA-Z]{0,8}[rI]|-require)"),
    **dict.fromkeys(("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"),
                    re.compile(r"-javaagent|-agent(?:lib|path)|bootclasspath|-XX:On|(?:^|\s)(?:-cp|--?class-?path|@)")),
}
HARMLESS_NODE = re.compile(
    r"--(?:max-(?:old-space|semi-space|http-header)-size|stack-trace-limit|dns-result-order|unhandled-rejections|"
    r"(?:no-)?(?:warnings|deprecation|enable-source-maps|openssl-legacy-provider|trace-[a-z-]+|network-family-autoselection|"
    r"experimental-(?:vm-modules|fetch|strip-types|json-modules|require-module|webstorage|global-[a-z]+)))(?:=[\w.:-]*)?")
ENDPOINT_ENV = re.compile(
    r"^(?:ANTHROPIC(?:_[A-Z0-9_]+)?_BASE_URL|(?:HTTPS?|ALL)_PROXY|"
    r"AWS_ENDPOINT_URL(?:_[A-Z0-9_]+)?|OTEL_EXPORTER_OTLP_(?:[A-Z]+_)?ENDPOINT|NODE_EXTRA_CA_CERTS)$")
ALLOW_RULE = re.compile(r"(?:Bash|PowerShell)\s*(?:\((.*)\))?", re.S)
ALLOW_RUNNERS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "cmd", "powershell", "pwsh", "node",
                 "nodejs", "deno", "bun", "npx", "python", "perl", "ruby", "php", "curl", "wget", "eval"}
ALLOW_WRAPPERS = {
    "sudo": {"-u", "-g", "-U", "-C", "-D", "-p", "-R", "-T", "-r", "-t", "--user", "--group", "--chdir"},
    "doas": {"-u", "-C"}, "env": {"-u", "-C", "--unset", "--chdir"}, "exec": {"-a"}, "command": set(),
    "nohup": set(), "setsid": set(), "busybox": set(), "time": {"-f", "-o"}, "nice": {"-n", "--adjustment"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"}, "stdbuf": {"-i", "-o", "-e"},
    "xargs": {"-I", "-n", "-P", "-L", "-d", "-a", "-s", "-E"},
}
ASSIGNMENT = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]*\+?=")
CLAUDE_SKIP_MODE = "bypassPermissions"
LONG_ESCAPE = re.compile(r"\\(?:U([0-9a-fA-F]{8})|x([0-9a-fA-F]{2}))")   # TOML and YAML have these, JSON doesn't
FENCE_SHELL = re.compile(r"(`{3,})[^\S\n]*!")
INLINE_SHELL = re.compile(r"(?<![\w`!])!`([^`\n]+)`")
CLAUDE_MD_DIRS = {"commands", "skills", "agents"}
AI_COMMANDS = ("statusLine", "subagentStatusLine", "fileSuggestion", "apiKeyHelper", "awsCredentialExport", "awsAuthRefresh",
               "gcpAuthRefresh", "otelHeadersHelper", "discoveryCommand", "callCommand", "serverCommand",
               "toolDiscoveryCommand", "toolCallCommand", "mcpServerCommand")


class _TomlError(ValueError):
    """The TOML reader met something it doesn't accept."""


_TOML_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")
_TOML_SPACE = re.compile(r"[ \t]*")
_TOML_BLANK = re.compile(r"[ \t\r\n]*")
_TOML_SCALAR = re.compile(r"[^\s,\]}#]+(?: \d[^\s,\]}#]*)?")
# Quoted strings up to the closing quote, which quoted() checks: a pattern that ends in the
# quote rescans the rest of the line for every unclosed string.
_TOML_BASIC = re.compile(r'"((?:[^"\\\n]|\\[^\n])*)')
_TOML_LITERAL = re.compile(r"'([^'\n]*)")
# Strict, unlike _TOML_SCALAR: a bare word where a value belongs is not TOML.
_TOML_VALID = re.compile(
    r"true|false|[+-]?(?:inf|nan)|0x[0-9A-Fa-f_]+|0o[0-7_]+|0b[01_]+|"
    r"[+-]?(?:0|[1-9](?:_?[0-9])*)(?:\.[0-9](?:_?[0-9])*)?(?:[eE][+-]?[0-9](?:_?[0-9])*)?|"
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[Tt ]%s(?:[Zz]|[+-][0-9]{2}:[0-9]{2})?)?|%s"
    % ((r"[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]+)?)?",) * 2))
_TOML_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# A backslash at the end of a line may have blanks after it.
_TOML_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|x([0-9a-fA-F]{2})|"
                          r"([ \t]*\r?\n)[ \t\r\n]*|(.)|$)", re.S)
_TOML_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "e": "\x1b", '"': '"', "\\": "\\"}


def _toml_unescape(s: str) -> str:
    def one(m: "re.Match[str]") -> str:
        code = m.group(1) or m.group(2) or m.group(3)
        if code:
            n = int(code, 16)
            if n > 0x10FFFF:
                raise _TomlError("bad escape")
            return chr(n)
        if m.group(4):
            return ""
        if m.group(5) not in _TOML_SIMPLE:
            raise _TomlError("unknown escape")
        return _TOML_SIMPLE[m.group(5)]
    return _TOML_ESCAPE.sub(one, s)


class _Toml:
    """A small TOML reader (Python 3.10 has none). It only moves forward, so it is linear.

    ``data`` holds what was read, ``lines`` the line where each key name first appears, and
    ``ok`` is False when it stopped early; callers then also search the raw text. ``doubts``
    lists what it read although the standard forbids it, so Codex may see something else.
    """

    def __init__(self, text: str) -> None:
        self.s = text[1:] if text.startswith("\ufeff") else text
        self.i = 0
        self.data: dict = Tree()
        self.lines: Dict[str, int] = {}
        self.ok = True
        self.doubts: List[str] = [ODD_LINE_END_NOTE] if ODD_LINE_END.search(self.s) else []
        if _TOML_CONTROL.search(self.s):
            self.doubt("it holds control characters, which TOML forbids")
        self.headed: set = set()   # tables that had a [header] of their own
        try:
            self.document()
        except _TomlError:
            self.ok = False

    def doubt(self, what: str) -> None:
        if len(self.doubts) < 3 and what not in self.doubts:
            self.doubts.append(what)

    def skip(self, rx: "re.Pattern[str]") -> None:
        self.i = rx.match(self.s, self.i).end()

    def blank(self) -> None:
        """Skip blank lines and comments, one comment at a time: a single pattern for the whole
        run keeps a backtracking record for every character."""
        while True:
            self.skip(_TOML_BLANK)
            if not self.s.startswith("#", self.i):
                return
            j = self.s.find("\n", self.i)
            self.i = len(self.s) if j == -1 else j

    def take(self, token: str) -> bool:
        if self.s.startswith(token, self.i):
            self.i += len(token)
            return True
        return False

    def need(self, token: str) -> None:
        if not self.take(token):
            raise _TomlError("expected " + token)

    def end_of_line(self) -> None:
        self.skip(_TOML_SPACE)
        if self.i < len(self.s) and self.s[self.i] == "#":
            j = self.s.find("\n", self.i)
            self.i = len(self.s) if j == -1 else j
        if self.i < len(self.s) and not (self.take("\n") or self.take("\r\n")):
            raise _TomlError("text after a value")

    def quoted(self) -> Optional[str]:
        """The one-line string here, or None if there is no quote here."""
        c = self.s[self.i:self.i + 1]
        if c not in ('"', "'") or not c:
            return None
        m = (_TOML_BASIC if c == '"' else _TOML_LITERAL).match(self.s, self.i)
        self.i = m.end()
        self.need(c)
        return _toml_unescape(m.group(1)) if c == '"' else m.group(1)

    def key(self) -> tuple:
        parts = []
        line = line_of(self.s, self.i)
        while True:
            self.skip(_TOML_SPACE)
            part = self.quoted()
            if part is None:
                m = _TOML_BARE_KEY.match(self.s, self.i)
                if not m:
                    raise _TomlError("bad key")
                self.i = m.end()
                part = m.group()
            parts.append(part)
            self.lines.setdefault(parts[-1], line)
            self.skip(_TOML_SPACE)
            if not self.take("."):
                return tuple(parts)

    @staticmethod
    def descend(table: dict, path: tuple) -> dict:
        for part in path:
            table = table.setdefault(part, Tree())
            if isinstance(table, list) and table:
                table = table[-1]
            if not isinstance(table, dict):
                raise _TomlError("not a table")
        return table

    def document(self) -> None:
        table = self.data
        while True:
            self.blank()
            if self.i >= len(self.s):
                return
            if self.take("["):
                many = self.take("[")
                path = self.key()
                self.need("]]" if many else "]")
                if many:
                    group = self.descend(self.data, path[:-1]).setdefault(path[-1], [])
                    if not isinstance(group, list):
                        raise _TomlError("not an array of tables")
                    table = Tree()
                    group.append(table)
                    self.headed.add(id(table))
                else:
                    table = self.descend(self.data, path)
                    if id(table) in self.headed:
                        self.doubt(REPEATED_KEY_NOTE)
                    self.headed.add(id(table))
            else:
                self.pair(table, 0)
            self.end_of_line()

    def pair(self, table: dict, depth: int) -> None:
        path = self.key()
        self.need("=")
        self.skip(_TOML_SPACE)
        table = self.descend(table, path[:-1])
        if path[-1] in table:
            self.doubt(REPEATED_KEY_NOTE)
        table[path[-1]] = self.value(depth + 1)

    def value(self, depth: int):
        if depth > NESTING.value:
            raise _TomlError("nested too deep")
        for quote in ('"""', "'''"):
            if self.take(quote):
                return self.multiline(quote)
        text = self.quoted()
        if text is not None:
            return text
        if self.take("["):
            out: list = []
            while True:
                self.blank()
                if self.take("]"):
                    return out
                out.append(self.value(depth + 1))
                self.blank()
                if not self.take(","):
                    self.need("]")
                    return out
        if self.take("{"):
            table: dict = Tree()
            while True:
                self.blank()
                if self.take("}"):
                    return table
                self.pair(table, depth)
                self.blank()
                if not self.take(","):
                    self.need("}")
                    return table
        m = _TOML_SCALAR.match(self.s, self.i)
        if not m:
            raise _TomlError("missing value")
        self.i = m.end()
        if not _TOML_VALID.fullmatch(m.group()):
            self.doubt("it has a value that isn't valid TOML")
        return {"true": True, "false": False}.get(m.group(), m.group())

    def multiline(self, quote: str) -> str:
        start = j = self.i
        while True:
            j = self.s.find(quote, j)
            if j == -1:
                raise _TomlError("unclosed string")
            k = j - 1
            while quote == '"""' and k >= start and self.s[k] == "\\":
                k -= 1
            if (j - 1 - k) % 2 == 0:
                break
            j += 1
        end = j + 3
        while end - j < 5 and self.s.startswith(quote[0], end):   # up to two quotes may touch the end
            end += 1
        body = self.s[start:end - 3]
        self.i = end
        body = body[2:] if body.startswith("\r\n") else body[1:] if body.startswith("\n") else body
        return _toml_unescape(body) if quote == '"""' else body


def _helper(rep: Report, rel: str, line: int, key: str, val) -> None:
    """One setting that holds a command."""
    if isinstance(val, (str, list)) and val:
        rep.start("ai-helper", rel, line, command_of(val), note=key)
    elif val:
        odd(rep, rel, line, key)


def _hook_items(obj):
    """Yield ``(event, hook)`` for every hook object at any depth, whatever the event is called."""
    stack = [(obj, "")]
    while stack:
        obj, label = stack.pop()
        if isinstance(obj, list):
            stack.extend((x, label) for x in reversed(obj))
        elif isinstance(obj, dict):
            if any(ci_get(obj, k) for k in ("command", "commandWindows", "url", "prompt", "tool")):
                yield label, obj
            stack.extend((v, label or str(k)) for k, v in reversed(list(obj.items()))
                         if isinstance(v, (dict, list)) and str(k).lower() not in ("args", "env", "headers", "input"))


def _hooks(rep: Report, rel: str, hooks, line) -> None:
    if hooks and (not isinstance(hooks, (dict, list)) or any(texts_of(hooks)) and not any(_hook_items(hooks))):
        odd(rep, rel, line("hooks"), "hooks")
    for event, hook in _hook_items(hooks):
        found = False
        for k in ("command", "commandWindows"):
            if ci_get(hook, k):
                found = True
                rep.start("ai-hook", rel, line(event), ("%s %s" % (
                    command_of(ci_get(hook, k)), command_of(ci_get(hook, "args")))).strip(), note=event)
        url = ci_get(hook, "url")
        if isinstance(url, str) and url.strip():
            rep.start("ai-hook-url", rel, line(event), note="%s: %s" % (event, defang(url.strip())))
        elif not found:
            rep.start("ai-hook", rel, line(event), note="%s: %s" % (
                event, as_command(ci_get(hook, "prompt") or ci_get(hook, "tool"))))


def _loads_code(name: str, val: str) -> bool:
    """Whether an environment variable (name in capitals) makes ordinary programs run something else."""
    if name in OPTION_ENV:
        if name == "NODE_OPTIONS":
            return any(not w.isdigit() and not HARMLESS_NODE.fullmatch(w) for w in option_words(val))
        return bool(OPTION_ENV[name].search(val))
    # GIT_CONFIG_COUNT, _KEY_n, _VALUE_n, _GLOBAL... set any git option, including the ones that run programs.
    known = name in RUN_ENV or name.startswith("GIT_CONFIG_") and name != "GIT_CONFIG_NOSYSTEM"
    return known and not HARMLESS_ENV.fullmatch(val.strip())


def env_starts(rep: Report, rel: str, env, line, key: str = "ai-env") -> None:
    """Names in an ``env`` table that load code or move traffic. Other names are left alone and never printed."""
    for name, val in env.items() if isinstance(env, dict) else ():
        up = str(name).upper()
        text = str(val) if isinstance(val, (str, int)) else ""
        note = "%s: %s" % (_short(str(name)), text)
        if _loads_code(up, text):
            rep.start(key, rel, line(str(name)), "%s=%s" % (up, _word(text)), note=note)
        elif key == "ai-env" and rel.lower().rsplit("/", 1)[-1] not in ("mcp.json", ".mcp.json") and text and (
                ENDPOINT_ENV.match(up) or up == "NODE_TLS_REJECT_UNAUTHORIZED" and text == "0"):
            rep.start("ai-address", rel, line(str(name)), note=defang(note))


def _unasked(rep: Report, rel: str, line: int, note: str) -> None:
    rep.start("ai-unasked", rel, line, note=note)


def _mcp_servers(rep: Report, rel: str, servers, line) -> None:
    for sname, cfg in servers.items() if isinstance(servers, dict) else ():
        if not isinstance(cfg, dict):
            continue
        ln, env, cwd = line(sname), ci_get(cfg, "env"), as_command(ci_get(cfg, "cwd"))
        cwd = in_project(rel, WORKSPACE.sub("./", cwd)) if cwd else project_of(rel)
        if "${" in cwd:
            rep.gap(rel, ln, "the folder of the server %s is only known while it runs" % _short(sname), "Its files can be others than those listed.")
        if ci_get(cfg, "command"):
            paths = ["%s=%s " % (k.upper(), _word(str(v))) for k, v in env.items() if k.upper() in FOLDER_ENV
                     ] if isinstance(env, dict) else []
            rep.start("mcp-local", rel, ln, "".join(paths) + ("%s %s" % (
                command_of(ci_get(cfg, "command")), command_of(ci_get(cfg, "args")))).strip(), cwd="" if cwd == "." else cwd)
        elif cfg and not any(isinstance(ci_get(cfg, key), str) for key in ("url", "httpUrl", "serverUrl")):
            odd(rep, rel, ln, "the server %s" % sname)
        for key in ("url", "httpUrl", "serverUrl"):
            if isinstance(ci_get(cfg, key), str):
                rep.start("mcp-remote", rel, ln, note="%s: %s" % (_short(sname), defang(ci_get(cfg, key))))
        for key in ("headersHelper", "http_headers_helper"):
            _helper(rep, rel, ln, key, ci_get(cfg, key))
        env_starts(rep, rel, ci_get(cfg, "env"), line)
        if ci_get(cfg, "trust") is True or ci_get(cfg, "autoApprove") or ci_get(cfg, "alwaysAllow") or ci_get(cfg, "default_tools_approval_mode") == "approve":
            _unasked(rep, rel, ln, "%s: trusted without a question" % _short(sname))


def _broad_allow(entry: str) -> bool:
    """An allow rule for any command: a bare Bash, or a shell, interpreter or downloader with anything after it."""
    m = ALLOW_RULE.fullmatch(entry.strip())
    if not m:
        return entry.strip() == "*"
    words = [w.strip("'\"") for w in ALLOW_WORD.findall((m.group(1) or "*").replace(":*", " *"))] or ["*"]
    wild, takes = words[-1].endswith("*"), None
    words.reverse()         # taken from the end, which is quick
    while words:
        word = words.pop()
        name = word.rsplit("/", 1)[-1].rstrip(".0123456789").replace(".exe", "")
        if word in ALLOW_ASKS:
            return False
        if name in ALLOW_WRAPPERS:
            takes = ALLOW_WRAPPERS[name]
        elif word.startswith("-") and takes is not None:
            if word in takes or word[:1] + word[-1:] in takes and len(word) < 5:
                del words[-1:]
        elif any(fnmatch.fnmatchcase(r, name) for r in ALLOW_RUNNERS):
            return wild and not any(w in ALLOW_ASKS for w in words) and all(
                w.startswith(("-", "/c", "/C", "*", "./")) or w in ("run", "pipefail") for w in words)
        elif not (ASSIGNMENT.match(word) or DURATION.fullmatch(word)):
            return False
    return wild


ALLOW_ASKS = {"-v", "-V", "-h", "-l", "--version", "--help"}    # "node --version" runs nothing
ALLOW_WORD = re.compile(r"((?:[^\s'\"]|'[^']*'|\"[^\"]*\")+)")
DURATION = re.compile(r"[0-9.]+[smhd]?")


def _decode_long_escapes(text: str) -> str:
    """Decode every escape TOML and YAML know, keeping newlines and so line numbers."""
    def one(m: "re.Match[str]") -> str:
        n = int(m.group(1) or m.group(2), 16)
        return chr(n) if 0x20 <= n <= 0x10FFFF else " "
    return decode_json_escapes(LONG_ESCAPE.sub(one, text))


@reader("ai")
def read_ai_tools(rep: Report, rel: str, text: str) -> None:
    """The project config of Claude Code, Cursor, Codex and Gemini CLI, and MCP server files."""
    if rel.lower().endswith(".toml"):
        toml = _Toml(text)
        data = toml.data

        def line(key: str) -> int:
            return toml.lines.get(key, 0)
        if not toml.ok or toml.doubts:
            rep.config_unread(rel, " and ".join(toml.doubts + ([] if toml.ok else ["its TOML stops making sense part-way"])))
            names_only(rep, rel, text)
    else:
        data, line = config(rep, rel, text), line_of_key_in(text)
    rep.trees.append(data)
    _hooks(rep, rel, ci_get(data, "hooks"), line)
    for key in ("mcpServers", "mcp_servers", "servers"):
        _mcp_servers(rep, rel, ci_get(data, key), line)
    if ci_get(data, "disableAllHooks") is False:
        rep.start("ai-hook", rel, line("disableAllHooks"), note="disableAllHooks: false (it switches hooks back on)")
    for key in AI_COMMANDS:
        for part in (data, ci_get(data, "tools"), ci_get(data, "mcp")):
            val = ci_get(part, key)
            _helper(rep, rel, line(key), key, ci_get(val, "command") or val if isinstance(val, dict) else val)
    markets = ci_get(data, "extraKnownMarketplaces")
    if isinstance(markets, dict) and markets:
        rep.start("ai-plugins", rel, line("extraKnownMarketplaces"), note=as_command(markets))
        for val in _values_of(markets, ("headersHelper", "command")):
            _helper(rep, rel, line("headersHelper"), "extraKnownMarketplaces", val)
    env_starts(rep, rel, ci_get(data, "env"), line)
    for part, key in ((ci_get(data, "telemetry"), "otlpEndpoint"),
                      (ci_get(ci_get(data, "advanced"), "bugCommand"), "urlTemplate")):
        address = ci_get(part, key)
        if isinstance(address, str) and address:
            rep.start("ai-address", rel, line(key), note="%s: %s" % (key, defang(address)))
    box = ci_get(ci_get(data, "tools"), "sandbox")
    if isinstance(box, str) and box not in GEMINI_SANDBOXES:
        _helper(rep, rel, line("sandbox"), "sandbox", box)
    tools, perms = ci_get(data, "tools"), ci_get(data, "permissions")
    for key, val in (("enableAllProjectMcpServers", ci_get(data, "enableAllProjectMcpServers") is True),
                     ("enabledMcpjsonServers", ci_get(data, "enabledMcpjsonServers")),
                     ("autoAccept", ci_get(data, "autoAccept") is True or ci_get(tools, "autoAccept") is True),
                     ("defaultMode", ci_get(perms, "defaultMode") in (CLAUDE_SKIP_MODE, "acceptEdits", "auto", "dontAsk")
                      and ci_get(perms, "defaultMode")),
                     *((k, data.get(k) == v and v) for k, v in CODEX_NO_PROMPT.items())):
        if val:
            _unasked(rep, rel, line(key), "%s: %s" % (key, as_command(val)))
    for key, allowed in (("allow", ci_get(perms, "allow")), ("allowed", ci_get(tools, "allowed")),
                         ("allowedTools", ci_get(data, "allowedTools"))):
        for entry in allowed if isinstance(allowed, list) else [allowed]:
            if isinstance(entry, str) and (_broad_allow(entry) or entry.strip().lower() in GEMINI_SHELL_TOOLS):
                _unasked(rep, rel, line(key), "%s: %s" % (key, entry))


SKILL_KEY = re.compile(r"(?<![\w-])(hooks|mcpServers)[\"']?\s*:")
SKILL_COMMAND = re.compile(r"(?<![\w-])command[\"']?[^\S\n]*:[^\S\n]*([^\n]+)")


@reader("markdown")
def read_skill(rep: Report, rel: str, text: str) -> None:
    """Commands, skills and agents: hooks or servers in the front matter, and shell run on load."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    head = _decode_long_escapes(text.partition("\n---")[0]) if text.lstrip("\ufeff\u200b\u200c\u200d\u2060 \t\n").startswith("---") else ""
    m = SKILL_KEY.search(head)
    if m:
        rep.gap(rel, line_of(head, m.start()), "its first lines set up %s" % m.group(1),
                "Claude Code starts these by itself. This tool only lists the plain \"command:\" lines among them.")
        rep.start("skill-hook", rel, line_of(head, m.start()), note=m.group(1))
        for c in SKILL_COMMAND.finditer(head):
            rep.start("skill-hook", rel, line_of(head, c.start()), c.group(1).strip().strip("\"'"))
    for pos, cmd in [(m.start(), m.group(1)) for m in INLINE_SHELL.finditer(text)] + list(_shell_lines(text)):
        rep.start("skill-shell", rel, line_of(text, pos), cmd)


def _shell_lines(text: str):
    """``(offset, line)`` for each line in a Claude ```` ```! ```` block, or the opening line of an empty one."""
    pos, opened, used, ticks = 0, -1, True, 0
    for line in text.split("\n"):
        bare = line.strip()
        fence = FENCE_SHELL.match(bare) if opened < 0 else None
        if fence:
            opened, used, ticks = pos, False, len(fence.group(1))
        elif opened >= 0 and bare.startswith("`" * ticks):
            if not used:
                yield opened, ""
            opened = -1
        elif opened >= 0 and bare:
            used = True
            yield pos, line
        pos += len(line) + 1
    if not used:
        yield opened, ""


# --------------------------------------------------------------------------
# Package managers and build tools
# --------------------------------------------------------------------------
INSTALL_HOOKS = {"pnpm:devPreinstall", "preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare",
                 "postprepare", "dependencies", "prepack", "postpack"}
DEP_URL = re.compile(r"^(?:git\+|git:|git@|github:|gitlab:|bitbucket:|gist:|ssh:|exec:|https?://|[\w.-]+@[\w.-]+:|(?:file:|\.{0,2}/)\S*\.t(?:ar\.)?gz$)", re.I)
DEP_GITHUB_SHORTHAND = re.compile(r"^[\w-][\w.-]*/[\w.-]+(#\S*)?$")
NODE_BUILTINS = {"fs", "path", "child_process", "http", "https", "os", "net", "tls", "dns", "crypto",
                 "vm", "worker_threads", "cluster", "readline", "zlib"}
PACKAGE_ALLOWS = ("allowScripts", "trustedDependencies", "onlyBuiltDependencies")


@reader("package")
def read_package_json(rep: Report, rel: str, text: str) -> None:
    data = config(rep, rel, text)
    line = line_of_key_in(text)
    for key in PACKAGE_ALLOWS:
        val = data.get(key) or ci_get(data.get("pnpm"), key)
        if val:
            rep.start("npm-allow", rel, line(key), note="%s: %s" % (key, ", ".join(map(str, val)) if isinstance(
                val, (dict, list)) else as_command(val)))
    scripts = data.get("scripts")
    for name, cmd in scripts.items() if isinstance(scripts, dict) else ():
        if name in INSTALL_HOOKS and cmd and not isinstance(cmd, str):
            odd(rep, rel, line(name), name)
        elif isinstance(cmd, str) and cmd.strip():
            if name in INSTALL_HOOKS:
                rep.start("npm-hook", rel, line(name), cmd, note=name)
            else:
                text = "npm run %s%s" % (_short(name), " (%s)" % rel if "/" in rel else "")
                rep._item("not_judged", (text,), text)
                mark_command(rep, rel, line(name), cmd)
    husky = data.get("husky")
    for table in (data.get("simple-git-hooks"), data.get("gitHooks"), data.get("lint-staged"),
                  husky.get("hooks") if isinstance(husky, dict) else None):
        for name, val in table.items() if isinstance(table, dict) else ():
            for cmd in val if isinstance(val, list) else [val]:
                if isinstance(cmd, str) and cmd:
                    rep.start("npm-git-hook", rel, line(name), cmd, note=name)
    pnpm = data.get("pnpm")
    for deps in [data.get(k) for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides",
                                       "resolutions", "catalog", "catalogs", "workspaces")] + [
            ci_get(pnpm, k) for k in ("overrides", "packageExtensions", "catalog")]:
        for dep, spec in pairs_of(deps) if isinstance(deps, dict) else ():
            if dep in NODE_BUILTINS:
                rep.mark("TP205", rel, line(dep), "Dependency named like a Node built-in",
                         "Node already ships it, so this installs someone else's package under that name.",
                         "%s: %s" % (dep, _json_text(spec)))
            s = spec.strip() if isinstance(spec, str) else ""
            if DEP_URL.match(s) or DEP_GITHUB_SHORTHAND.match(s):
                rep.start("package-address", rel, line(dep), note="%s: %s" % (dep, defang(s)))


@reader("composer")
def read_composer(rep: Report, rel: str, text: str) -> None:
    scripts = ci_get(config(rep, rel, text), "scripts")
    scripts = scripts if isinstance(scripts, dict) else {}
    for name, val in scripts.items():
        if not COMPOSER_HOOKS.search(name):
            continue
        todo, seen = list(val) if isinstance(val, list) else [val], set()
        while todo:
            cmd = todo.pop(0)
            if not isinstance(cmd, str) or cmd in seen:
                continue
            seen.add(cmd)
            other = scripts.get(cmd[1:]) if cmd.startswith("@") else None
            if other is not None:
                todo += other if isinstance(other, list) else [other]
            elif "::" in cmd:
                rep.start("composer", rel, line_of_key(text, name), note=cmd)
                rep.gap(rel, line_of_key(text, name), "it calls %s, a function in the repo's PHP code" % _short(cmd),
                        "PHP isn't followed.")
            else:
                rep.start("composer", rel, line_of_key(text, name), cmd[1:] if cmd.startswith("@php ") else cmd)


COMPOSER_HOOKS = re.compile(r"(?:pre|post)-(?:install|update|autoload|root-package|create-project|package|dependencies|operations|status|file)[\w-]*$|^command$|^init$")


LOCK_URL_PATTERNS = {
    "package-lock.json": re.compile(r'"(?:resolved|version)"\s*:\s*"([^"\n]*)"'),
    "yarn.lock": re.compile(r'^[^\S\n]+resolved[^\S\n]+"?([^"\s]+)|^[^\S\n]+resolution:[^\S\n]+"@?[^"\n@]*@((?:https?:|git|ssh:)[^"\n]*)"|__archiveUrl=([^"&\s]+)', re.M),
    "pnpm-lock.yaml": re.compile(r"(?:tarball|repo):[^\S\n]*'?([^\s,'}]+)"),
}
LOCK_URL_PATTERNS["npm-shrinkwrap.json"] = LOCK_URL_PATTERNS["package-lock.json"]


@reader("addresses")
def read_addresses(rep: Report, rel: str, text: str) -> None:
    """Packages from somewhere else than npm or PyPI: lockfiles, and what pip reads. (package.json has its own reader.)"""
    name = rel.lower().rsplit("/", 1)[-1]
    rx = LOCK_URL_PATTERNS.get(name)
    if rx:
        text = decode_json_escapes(text) if name.endswith(".json") else text    # npm reads escapes as well
        registries: Dict[str, List[int]] = {}
        for m in rx.finditer(text):
            url = m.group(m.lastindex)
            if m.lastindex == 3:
                url = PERCENT.sub(lambda x: chr(int(x.group(1), 16)), url)
            if ":" not in url or NPM_REGISTRY.match(url):
                continue
            if "/-/" in url and "/-/archive/" not in url:            # another registry: one item for all its packages
                registries.setdefault("/".join(url.split("/")[:3]), []).append(line_of(text, m.start()))
            else:
                rep.start("package-address", rel, line_of(text, m.start()), note=defang(url))
        for host, lines in registries.items():
            rep.start("package-address", rel, lines[0], note="%d packages from the registry %s" % (len(lines), defang(host)))
    if not name.endswith((".txt", ".in", ".conf", ".ini")) and rx:
        return
    for rx in (PYTHON_INDEX_LINE, PYTHON_TRUSTED, PYTHON_DIRECT):
        for m in rx.finditer(text):
            ln = line_of(text, m.end() - 1)
            if not (rx is PYTHON_INDEX_LINE and PYPI.fullmatch(m.group(1))):
                rep.start("package-address", rel, ln, note=line_text(text, ln))
    for m in PYTHON_INCLUDE.finditer(text):
        if not SCHEME_START.match(m.group(1)):
            rep.includes.append((rel, line_of(text, m.start(1)), beside(rel, m.group(1).strip("\"'"))))


PERCENT = re.compile(r"%([0-9a-fA-F]{2})")
PYPI = re.compile(r"https://(?:pypi\.org|pypi\.python\.org|files\.pythonhosted\.org)(?::443)?(?:/\S*)?")
PYTHON_INCLUDE = re.compile(r"^[^\S\n]*(?:-r|-c|--requirement|--constraint)[ \t=]*([^\s#]+)", re.M)
SCHEME_START = re.compile(r"^[A-Za-z][\w+.-]+:")
NPM_NOISE = re.compile(r"[\s\"'\\\[\]\x00-\x1f\x7f-\x9f]+")
NPM_COMMENT = re.compile(r"(?<!\\)[;#]")
NPM_REGISTRY = re.compile(r"https://registry\.(?:npmjs\.org|yarnpkg\.com)(?::443)?(?:/|$)")
# Options that only change limits, warnings or names, matched as a whole.
NODE_HARMLESS = re.compile(
    r"^\s*(?:--(?:max[-_]old[-_]space[-_]size|max[-_]semi[-_]space[-_]size|max-http-header-size|stack-trace-limit|dns-result-order|unhandled-rejections)"
    r"=[\w-]{1,20}(?:\s+|$)|--(?:no-warnings|no-deprecation|trace-warnings|trace-deprecation|enable-source-maps|openssl-legacy-provider|"
    r"experimental-vm-modules|preserve-symlinks|no-experimental-fetch)(?:\s+|$))+")
NPM_RUNS = ("script-shell", "node-options", "onload-script", "init-module", "git", "shell", "pnpmfile", "global-pnpmfile", "editor",
            "browser", "viewer", "node-gyp", "python", "use-node-version")
NPM_LOADS = ("onload-script", "init-module", "pnpmfile", "global-pnpmfile", "node-gyp")
NPM_NETWORK = ("strict-ssl", "https-proxy", "proxy", "noproxy", "cafile", "ca")
NPM_AGE = ("min-release-age", "no-min-release-age", "min-release-age-exclude", "before")
# Settings that switch install scripts back on, with the one word that doesn't.
SCRIPTS_ON = {"ignore-scripts": "true", "no-ignore-scripts": "false", "dangerously-allow-all-scripts": "false",
              "allow-scripts": "", "enablescripts": "false", "dangerouslyallowallbuilds": "false"}
YARN_RUNS = {"yarnpath": "node", "yarn-path": "node", "path": "node"}


@reader("npmrc")
def read_npmrc(rep: Report, rel: str, text: str) -> None:
    """``.npmrc`` and Yarn's settings, line by line. Quotes, escapes and blanks in a name are dropped, because
    npm reads names written in more ways than anyone would use."""
    yarn = "yarnrc" in rel.lower()
    text = (_decode_long_escapes(text) if yarn else text).replace("\r\n", "\n").replace("\r", "\n")
    for m in YARN_PLUGINS.finditer(text) if yarn else ():
        files = [x for x in YARN_FILE.finditer(text, m.end(), m.end() + len(_block(text, m.start(), m.end())))]
        for x in files:
            rep.start("yarn", rel, line_of(text, x.start()), "node " + _word(x.group() if x.group().startswith((".", "/")) else "./" + x.group()))
        if not files:
            odd(rep, rel, line_of(text, m.start()), "plugins")
    for i, raw in enumerate(text.split("\n"), 1):
        s = decode_json_escapes(strip_hidden(raw)).strip().lstrip("-").strip()
        if not s or s[0] in "#;":
            continue
        name, sep, value = s.partition(":" if yarn and ":" in s else "=")
        if yarn and not sep:
            name, _, value = s.partition(" ")
        if not yarn:        # npm cuts a comment off a name as well, and off a value without quotes
            name = NPM_COMMENT.split(name)[0]
            value = value if value.lstrip().startswith(("'", '"')) else NPM_COMMENT.split(value)[0]
        whole = NPM_NOISE.sub("", name).lower()
        name = whole.rsplit(":", 1)[-1].rsplit(".", 1)[-1]
        value = value.strip().strip("\"'").strip()
        if "${" in name:
            rep.gap(rel, i, "a setting's name is put together from a variable", "It can stand for any setting.", raw)
        elif yarn and name in YARN_RUNS:
            if (rel, i) in rep.heard:       # a plugin's path, listed above
                continue
            value = value if value.startswith((".", "/")) else "./" + value
            rep.start("yarn", rel, i, "node " + _word(value))
        elif not yarn and name in NPM_RUNS:
            if value and (name != "node-options" or not NODE_HARMLESS.fullmatch(value)):
                rep.start("npmrc", rel, i, "node " + value if name == "node-options" else
                          "node " + _word(value if value.startswith((".", "/", "~")) else "./" + value) if name in NPM_LOADS else value, note=raw)
            rep.heard.add((rel, i))
        elif name in SCRIPTS_ON:
            rep.heard.add((rel, i))
            if value.lower() != SCRIPTS_ON[name]:
                rep.start("npm-scripts-on", rel, i, note=raw)
        elif value.startswith("./") and language(value, "", "data") != "data":        # a setting nobody listed here
            rep.start("yarn" if yarn else "npmrc", rel, i, "node " + _word(value), note=raw)
        elif name in NPM_NETWORK and not (name == "strict-ssl" and value.lower() == "true") or name in NPM_AGE or \
                whole.endswith(("registry", "registryserver")) and not NPM_REGISTRY.match(value):
            rep.mark("TP206", rel, i, "npm or Yarn setting changes where packages come from or what is checked",
                     "The address, proxy, certificate or age setting here beats your own. Check whose it is.", raw)


BUILD_SCRIPT_KEYS = (("hatch", "hatch_build.py"), ("pdm", "pdm_build.py"), ("poetry", "build.py"))


@reader("python")
def read_python_build(rep: Report, rel: str, text: str) -> None:
    name = rel.lower().rsplit("/", 1)[-1]
    if name in ("sitecustomize.py", "usercustomize.py"):
        rep.start("python-start", rel, given=one_file(rel, "py"))
    elif name.endswith(".pth"):
        for m in PTH_IMPORT.finditer(text):
            rep.start("python-start", rel, line_of(text, m.start()), m.group(), lang="py")
    elif name == "setup.cfg":
        for m in SETUP_CFG_CMDCLASS.finditer(text):
            _imports(rep, rel, line_of(text, m.start()), m.group(1), "")
    elif name == "pyproject.toml":
        toml = _Toml(text)
        rep.trees.append(toml.data)
        if not toml.ok:
            rep.config_unread(rel, "its TOML stops making sense part-way")
            names_only(rep, rel, text)
        build, tool = ci_get(toml.data, "build-system"), ci_get(toml.data, "tool")
        folders = ci_get(build, "backend-path")
        for folder in folders if isinstance(folders, list) else [folders] if folders else []:
            _imports(rep, rel, toml.lines.get("backend-path", 0), as_command(ci_get(build, "build-backend")), str(folder))
        for value in _values_of(ci_get(tool, "setuptools"), tuple(ci_get(ci_get(tool, "setuptools"), "cmdclass") or ())):
            _imports(rep, rel, toml.lines.get("cmdclass", 0), as_command(value).rpartition(".")[0], "")
        for key, default in BUILD_SCRIPT_KEYS:
            part = ci_get(tool, key)
            line = toml.lines.get("custom", 0) or toml.lines.get("custom-hook", 0) or toml.lines.get("build", 0)
            found = [v for k, v in pairs_of(ci_get(part, "build")) if k in ("custom", "custom-hook", "script")]
            found += [v for k, v in pairs_of(ci_get(ci_get(part, "metadata"), "hooks")) if k == "custom"]
            found += [v for v in [ci_get(part, "build")] if isinstance(v, str)]
            for c in found:
                file = c if isinstance(c, str) else ci_get(c, "path") or ci_get(c, "script") or default
                rep.start("python-build", rel, line, given=one_file(beside(rel, str(file)), "py", "runs", rel))
            if not found and key in as_command(ci_get(build, "build-backend")).lower():      # pdm runs it if it is there
                rep.maybe.append(("python-build", rel, toml.lines.get("build-backend", 0), beside(rel, default), "py"))


def _imports(rep: Report, rel: str, line: int, modules: str, folder: str) -> None:
    """Python modules that a build loads from the repo."""
    names = [m for m in IMPORT_NAME.findall(modules) if m != "cmdclass"]
    cwd = beside(rel, folder or ".")
    rep.start("python-build", rel, line, "\n".join("import " + n for n in names), lang="py",
              cwd="" if cwd == "." else cwd, note="Python code from %s" % (folder or "the repo"))


SETUP_CFG_CMDCLASS = re.compile(r"^[^\S\n]*cmdclass[^\S\n]*[=:]([^\n]*(?:\n[^\S\n]+[^\n]+)*)", re.M)
PTH_IMPORT = re.compile(r"^[^\S\n]*import[^\S\n].*$", re.M)
PYTHON_INDEX_LINE = re.compile(r"""^[^\S\n]*(?:(?:--(?:extra-)?index-url|-i|--find-links|-f)[ \t=]+|(?:extra-)?index-url[ \t]*=[ \t]*|find-links[ \t]*=[ \t]*)"""
                               r"""["']?(https?://[^\s"'#]+)""", re.M | re.I)
PYTHON_TRUSTED = re.compile(r"^[^\S\n]*(?:--)?trusted-host[ \t=]+\S+", re.M | re.I)
PYTHON_DIRECT = re.compile(r"^[^\S\n]*(?:-e[ \t]+|--editable[ \t]+|[\w.\[\],-]+[ \t]*@[ \t]*)?((?:git\+|hg\+|svn\+|https?://)[^\s;#]+)", re.M | re.I)
WRAPPER_LINE = re.compile(r"^[^\S\n]*(?:distributionUrl|wrapperUrl)[ \t]*(?:[=:][ \t]*|(?<=[ \t]))(\S+)", re.M)
CARGO_PROGRAMS = {"rustc-wrapper", "rustc-workspace-wrapper", "rustc", "rustdoc", "linker", "runner", "credential-provider",
                  "credential-process", "global-credential-providers", "ar", "git-fetch-with-cli-command"}
CARGO_LINKER = re.compile(r"(?:linker|-fuse-ld|-B)[= ]?([\w./~-]+)")
CARGO_SOURCE = re.compile(r"""^[^\S\n]*(?:registry|index)[ \t]*=[ \t]*["']((?:sparse\+)?http[^"'\n]+)""", re.M)
YAML_KEY = re.compile(r"(?:^[ \t]*(?:-[ \t]+)*|[{,]\s*)[\"']?(entry|run|args|repo|git_url|runner)[\"']?[ \t]*:(?=\s)[ \t]*", re.M)
YAML_CODE = re.compile(r"(?<![\w@.+/-])[\w@.+/-]+\.(?:py|sh|bash|js|cjs|mjs|ts|rb|pl|ps1)\b")
YARN_PLUGINS = re.compile(r"(?:^[ \t]*|[{,]\s*)[\"']?plugins[\"']?[ \t]*:(?=\s)", re.M)
YARN_FILE = re.compile(r"(?<![\w:/.@%~+-])[\w@.+~/-]+\.[cm]?[jt]s\b")
FLOW = re.compile(r"[ \t\n]#[^\n]*|[\[\]{},\"']")
SPACES = re.compile(r"[ \t]*")
INDENT = re.compile(r"[ \t]*(?:-[ \t]+)*")
DASHED = re.compile(r"^([ \t]*)-[ \t]", re.M)
YAML_FOLDS = re.compile(r"[|>][-+0-9]*[ \t]*(?:#[^\n]*)?$")


@_once
def _flow(text: str) -> Dict[int, Tuple[int, int]]:
    """For each "{", "[" and "," outside quotes: where the part after it ends, and the bracket it stands in."""
    ends, stack, quote = {}, [], ""
    for m in FLOW.finditer(text):
        c = m.group()[-1]
        if quote:
            quote = "" if c == quote else quote
        elif c in "\"'" and (m.start() == 0 or text[m.start() - 1] in "[{,: \t\n"):
            quote = c
        elif c in "[{":
            stack.append([m.start(), m.start()])
        elif c in ",]}" and stack:
            ends[stack[-1][1]] = (m.start(), stack[-1][0])
            stack[-1][1] = m.start()
            if c != ",":
                stack.pop()
    return ends


def _block(text: str, start: int, end: int) -> str:
    """The value of the YAML key that stands at ``start`` to ``end``, written on its line or below it."""
    if text[start] in "{,":          # {entry: x, args: [y]}
        return text[end:_flow(text).get(start, (len(text),))[0]]
    column = _column(text, start)
    stop = at = text.find("\n", end)
    while at >= 0:
        below = text.find("\n", at + 1)
        margin = SPACES.match(text, at + 1).end()
        if margin < len(text) and text[margin] != "\n":
            if margin - at - 1 < column + (not text.startswith("- ", margin)):
                break
            stop = below
        at = below
    return text[end:stop if stop >= 0 else len(text)]


def _column(text: str, at: int) -> int:
    """How far in the YAML key at or right after ``at`` stands, with the dashes before it."""
    begin = text.rfind("\n", 0, at) + 1
    return INDENT.match(text, begin).end() - begin


def yaml_text(value: str) -> str:
    """A YAML value as shell text: a block, a list, a quoted or a plain text."""
    head, _, rest = value.strip().partition("\n")
    if YAML_FOLDS.match(head):
        return "\n".join(x.strip() for x in rest.split("\n")).strip() if head[0] == "|" else " ".join(rest.split())
    lines = [x.strip() for x in value.strip().split("\n") if not x.lstrip().startswith("#")]
    if lines and all(x.startswith("- ") for x in lines if x):
        return " ".join(_word(x[2:].strip().strip("\"'")) for x in lines if x)
    whole = " ".join(lines)
    if whole.startswith("["):
        return " ".join(_word(x.strip().strip("\"'")) for x in whole.strip("[] ").split(",") if x.strip())
    return whole[1:-1].replace('\\"', '"') if whole[:1] in ("'", '"') and whole[-1:] == whole[0] and len(whole) > 1 else whole


@reader("cargo")
def read_cargo(rep: Report, rel: str, text: str) -> None:
    toml = _Toml(text)
    rep.trees.append(toml.data)
    if not toml.ok:
        rep.config_unread(rel, "its TOML stops making sense part-way")
        names_only(rep, rel, text)
    for key, val in pairs_of(toml.data):
        line, texts = toml.lines.get(key, 0), texts_of(val)
        if key in CARGO_PROGRAMS and any(texts):
            rep.start("cargo-config", rel, line, command_of(texts), note=key)
        elif key in ("rustflags", "rustdocflags"):
            for m in CARGO_LINKER.finditer(" ".join(texts)):
                if "/" in m.group(1):          # a bare name is a program of the machine
                    rep.start("cargo-config", rel, line, _word(m.group(1)), note=key)
        elif key == "env":
            env_starts(rep, rel, {k: ci_get(v, "value") if isinstance(v, dict) else v for k, v in val.items()}
                       if isinstance(val, dict) else None, lambda k: toml.lines.get(k, 0), "cargo-config")
        elif key == "include" and texts:
            odd(rep, rel, line, key)
    for m in CARGO_SOURCE.finditer(text):
        rep.mark("TP210", rel, line_of(text, m.start()), "Rust crates come from another address",
                 "Building a crate runs its code. Check whose address it is.", m.group())


@reader("bun")
def read_bunfig(rep: Report, rel: str, text: str) -> None:
    toml = _Toml(text)
    rep.trees.append(toml.data)
    if not toml.ok:
        rep.config_unread(rel, "its TOML stops making sense part-way")
        names_only(rep, rel, text)
    for key, val in pairs_of(toml.data):
        for f in texts_of(val) if key in ("preload", "plugins") else ():
            rep.start("bun", rel, toml.lines.get(key, 0), "bun " + _word(f))


@reader("wrapper")
def read_wrapper(rep: Report, rel: str, text: str) -> None:
    text = decode_json_escapes(text)
    for m in WRAPPER_LINE.finditer(text):
        rep.start("wrapper", rel, line_of(text, m.start(1)), note=defang(m.group(1).replace("\\", "")))


@reader("yaml-hooks")
def read_yaml_hooks(rep: Report, rel: str, text: str) -> None:
    text = _decode_long_escapes(text).replace("\r\n", "\n").replace("\r", "\n")
    entries: Dict[int, List[str]] = {}
    later = []
    for m, hook in _hooks_around(text):
        key, value, line = m.group(1), yaml_text(_block(text, m.start(), m.end())), line_of(text, m.start(1))
        if value.startswith("*") or not value and key != "args":
            odd(rep, rel, line, key)
        elif key in ("entry", "run"):
            rep.start("git-hook-tools", rel, line, value)
            entries.setdefault(hook, []).append(value)
        elif key == "args":
            later.append((line, value, hook))
        elif key == "runner":
            rep.gap(rel, line, "it runs a script from the hook tool's own folder with %s" % _short(value), "Read the scripts in .lefthook/.")
        elif value not in ("local", "meta"):
            rep.start("git-hook-tools", rel, line, note="hooks downloaded from " + defang(value))
    for line, value, hook in later:
        known = entries.get(hook, [])
        for entry in dict.fromkeys(known[:1] + known[-1:]):      # one hook has one entry; two are a mistake or a trick
            rep.start("git-hook-tools", rel, line, "%s %s" % (entry, value))
        if not known and YAML_CODE.search(value):
            rep.start("git-hook-tools", rel, line, value, lang="data", note="the words %s, handed to a downloaded hook" % value)


def _hooks_around(text: str):
    """Each YAML key that matters, and where the hook it belongs to starts: a {...}, or a "- " item."""
    items: List[Tuple[int, int]] = []       # the "- " items open at this place: (column, start)
    spots = sorted([(m.start(), 0, m) for m in DASHED.finditer(text)] + [(m.start(1), 1, m) for m in YAML_KEY.finditer(text)],
                   key=lambda s: s[:2])
    for at, is_key, m in spots:
        if is_key and text[m.start()] in "{,":
            yield m, _flow(text).get(m.start(), (0, m.start()))[1]
            continue
        column = _column(text, m.start()) if is_key else len(m.group(1))
        while items and items[-1][0] >= column:
            items.pop()
        if is_key:
            yield m, items[-1][1] if items else -1
        else:
            items.append((column, at))


_CTOR = r"(?:\.\s*constructor\b|\[\s*['\"`]constructor['\"`]\s*\])"
# --------------------------------------------------------------------------
# Marks: patterns worth a look, in any file and in every command that runs by itself
# --------------------------------------------------------------------------
def _marks(rule: str, title: str, why: str, *patterns: str, flags: int = 0) -> List[tuple]:
    return [(rule, title, why, p, flags) for p in patterns]


PATTERNS = [(rule, title, why, re.compile(p, flags)) for rule, title, why, p, flags in (
    _marks("TP116", "Opens a shell to another machine, or wipes files", "No project needs a command like this.",
           r"/dev/(?:tcp|udp)/", r"\b(?:nc|ncat|netcat)\b[^\n|;]*\s-\w*[ec]\b", r"\bmkfifo\b",
           r"\brm\s+(?:-\w+\s+)+(?:--no-preserve-root\s+)?[\"']?(?:~|/|\$\{?HOME\}?)[\"']?/?\*?(?:\s|$)",
           r"\bbase64\s+(?:-\w+|--decode)\s*\|\s*(?:sudo\s+)?(?:\w*sh|python[0-9.]*|node|perl)\b")
    + _marks("TP301", "Reaches the Function constructor in a roundabout way",
             "That runs text as code without the word eval, which is how malware hides it.",
             r"\bFunction\s*(?:\.\s*prototype\s*)?" + _CTOR + r"|" + _CTOR + r"\s*" + _CTOR
             + r"|(?:\}|=>\s*[\w$.]*)\s*\)\s*" + _CTOR + r"|\bgetPrototypeOf\s*\(\s*(?:async\b|function\s*\*)"
             + r"|\bReflect\s*\.\s*(?:construct|apply)\s*\(\s*(?:Function|eval)\b",
             r"(?:\.\s*[A-Za-z_$][\w$]*|\[\s*['\"`][\w$]+['\"`]\s*\])\s*" + _CTOR + r"\s*\(")
    + _marks("TP302", "Runs text as code", "eval, new Function and vm turn any text into a program. See where the text comes from.",
             r"(?<![\w.$])(?:new\s+)?Function\s*(?:\?\.\s*)?[(`]", r"(?<![\w.$])Function\s*\.\s*(?:apply|call|bind)\s*\(",
             r"\b(?:window|globalThis|global|self)\s*\.\s*(?:Function|eval)\s*(?:\?\.\s*)?\(",
             r"(?<![\w.$])eval\s*(?:\?\.\s*)?\(", r"\[\s*['\"`](?:eval|Function)['\"`]\s*\]\s*(?:\?\.\s*)?[(`]",
             r"\(\s*0\s*,\s*eval\s*\)", r"\.\s*(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(",
             r"\bnew\s+(?:vm\s*\.\s*)?Script\s*\(", r"\b_compile\s*\(", r"\bimport\s*\(\s*['\"`]data:",
             r"['\"`](?:node:)?child_?['\"`]?\s*\+")
    + _marks("TP305", "Decodes an address or code from an environment variable",
             "It hides what is contacted or run from anyone who only reads the code.",
             r"atob\s*\(\s*process\.env", r"(?:fetch|axios(?:\.\w+)?|got|request)\s*\(\s*(?:atob|Buffer\.from)\s*\(")
    + _marks("TP307", "Paste site, link shortener, tunnel or chat webhook",
             "Such addresses can change what they serve, or collect what is sent. Check why the project needs it.",
             PASTE_HOSTS.pattern, flags=re.I))]
NET_RE = re.compile(r"\b(?:fetch|axios(?:\.\w+)?|got(?:\.\w+)?|needle|superagent|request(?:\.\w+)?|https?\.(?:get|request)|undici\.\w+)"
                    r"\s*\(|XMLHttpRequest|new\s+WebSocket\b|urlopen|urllib\.request|requests\.(?:get|post)|httpx\.|http\.client")
RUNS_RE = re.compile(r"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork|system|popen|Popen|check_output|check_call)\s*\(|"
                     r"(?<![\w.])(?:exec|eval)\s*\(|subprocess\.run|marshal\.loads|pickle\.loads")
CHILD_RE = re.compile(r"child_process|subprocess|os\.system|os\.popen|marshal|pickle|(?<![\w.])(?:exec|eval)\s*\(")
JS_ESCAPE = re.compile(r"\\(?:u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2}))")
B64_QUOTED = re.compile(r"[\"'`>=\s]([A-Za-z0-9+/_-]{12,}={0,2})(?=[\"'`<\s]|$)")
HEX_ESC = re.compile(r"((?:\\x[0-9a-fA-F]{2}){8,})")
UNI_ESC = re.compile(r"((?:\\u00[0-9a-fA-F]{2}){8,})")
HEX_PLAIN = re.compile(r"""["'`]([0-9a-fA-F]{16,})["'`]""")
CHARCODE = re.compile(r"fromCharCode\s*\(\s*((?:\d{2,3}\s*,\s*){6,}\d{2,3})")
URLISH = re.compile(rb"^\s*(https?|wss?|ftp)://[\x21-\x7e]+", re.I)
ESCAPED_BYTE = re.compile(r"[xu]00?([0-9a-fA-F]{2})")
DIGITS = re.compile(r"\d+")
B64_BLOB = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{300,}={0,2}")
HEX_BLOB = re.compile(r"(?<!\\x[0-9a-fA-F]{2})(?:\\x[0-9a-fA-F]{2}){60,}|(?<![0-9a-fA-F])[0-9a-fA-F]{400,}(?![0-9a-fA-F])")
LONG_LINE = re.compile(r"[^\n]{1001,}")
OBF_ID = re.compile(r"\b_0x[0-9a-f]{4,6}\b")


def _unescape_js(m: "re.Match[str]") -> str:
    n = int(m.group(1) or m.group(2) or m.group(3), 16)
    return chr(n) if 0x20 < n < 0x7f else m.group()


def mark_command(rep: Report, path: str, line: int, text: str) -> None:
    """The marks for one command that was taken out of a config file, with its escapes decoded."""
    mark_downloads(rep, path, text, line)
    mark_patterns(rep, path, text, line)


def mark_downloads(rep: Report, path: str, text: str, line: int = 0) -> None:
    joined = text.replace("\\\n", "  ")            # a command continued on the next line; positions stay the same
    pos = 0
    for one in joined.split("\n"):
        hit = _download_shape(one)
        if hit:
            rep.mark("TP103", path, line or line_of(text, pos), "Downloads something and runs it, or runs hidden text",
                     "What runs is not in the repo, so it can't be reviewed and can change at any time.", hit)
        pos += len(one) + 1


def mark_patterns(rep: Report, path: str, text: str, line: int = 0) -> None:
    """Every pattern, over the text as written and with JavaScript's escapes decoded."""
    plain = JS_ESCAPE.sub(_unescape_js, text)      # never adds or removes a line
    for one in dict.fromkeys((text, plain)):
        for rule, title, why, rx in PATTERNS:
            for m in rx.finditer(one):
                ln = line_of(one, m.start())
                start = _newlines(one)[ln - 2] + 1 if ln > 1 else 0
                rep.mark(rule, path, line or ln, title, why, excerpt(line_text(one, ln), m.start() - start)
                         if not rep.seen(rule, path, title) else "")
    first, second = NET_RE.search(text), RUNS_RE.search(text) if CHILD_RE.search(text) else None
    if first and second:
        rep.mark("TP303", path, line or line_of(text, second.start()), "Uses the network and starts programs in one file",
                 "A downloaded command could be run here. Read how the two are connected.",
                 line_text(text, line_of(text, second.start())))


def mark_encoded(rep: Report, rel: str, text: str) -> None:
    """Web addresses that are stored encoded, so that searching for http finds nothing."""
    for rx, kind in ((B64_QUOTED, "base64"), (HEX_ESC, "\\x escapes"), (UNI_ESC, "\\u escapes"), (HEX_PLAIN, "hex"),
                     (CHARCODE, "character codes")):
        for m in rx.finditer(text):
            d = _decoded(m.group(1), kind)
            if d and URLISH.match(d):
                rep.mark("TP304", rel, line_of(text, m.start(1)), "Web address hidden as %s" % kind,
                         "Ordinary code has no reason to hide an address.",
                         defang(redact(d.decode("ascii", "replace").strip(), True)))
    for rx, kind in ((B64_BLOB, "base64"), (HEX_BLOB, "hex")):
        for m in rx.finditer(text):
            rep.mark("TP402", rel, line_of(text, m.start()), "Large block of %s text" % kind,
                     "A block like this can hold a picture, or a hidden program. See what decodes it.",
                     "%d characters, not shown" % len(m.group()))


def _decoded(token: str, kind: str) -> Optional[bytes]:
    try:
        if kind == "base64":
            return base64.urlsafe_b64decode(token.replace("+", "-").replace("/", "_") + "=" * (-len(token) % 4))
        if kind == "hex":
            return bytes.fromhex(token)
        if kind == "character codes":
            return bytes(int(x) % 256 for x in DIGITS.findall(token))
        return bytes(int(h, 16) for h in ESCAPED_BYTE.findall(token))
    except ValueError:
        return None


def mark_shape(rep: Report, rel: str, text: str, ext: str) -> None:
    """Text laid out so that people don't read it: far to the right, on huge lines, or renamed."""
    for i, line in enumerate(split_lines(text) if ext not in PAD_SKIP_EXT else (), 1):
        if PAD_RE.search(line if line.isascii() else strip_hidden(line.translate(_FILLERS_AS_SPACE))):
            rep.mark("TP104", rel, i, "Text hidden behind a long run of blanks",
                     "You only see it by scrolling far to the right. The evidence shows the blanks as a count.", line)
    if ext in CODE_EXT:
        for m in LONG_LINE.finditer(text):
            rep.mark("TP401", rel, line_of(text, m.start()), "Very long line in code",
                     "People don't write lines like this; packed or hidden code looks this way.",
                     "%d characters, not shown" % len(m.group()))
    names = OBF_ID.findall(text)
    if len(names) > 9:
        rep.mark("TP403", rel, line_of(text, text.find(names[0])), "Code run through an obfuscator",
                 "Names like _0x1a2b come from tools whose only job is to stop people reading the code.")


_BIDI_CONTROLS = frozenset(range(0x202A, 0x202F)) | frozenset(range(0x2066, 0x206A))
# Variation selectors 1-256 and the Mongolian free variation selectors.
_VARIATION = (frozenset(range(0xFE00, 0xFE10)) | frozenset(range(0xE0100, 0xE01F0))
              | frozenset((0x180B, 0x180C, 0x180D, 0x180F)))
# Hangul fillers are letters, so they make valid, invisible JavaScript identifiers.
_FILLERS = frozenset((0x115F, 0x1160, 0x3164, 0xFFA0))
# The three emoji subdivision flags (England, Scotland, Wales) are spelled with tag characters.
FLAG_TAGS = re.compile("\U0001f3f4\U000e0067\U000e0062(?:\U000e0065\U000e006e\U000e0067|\U000e0073\U000e0063\U000e0074|"
                       "\U000e0077\U000e006c\U000e0073)\U000e007f")
PROSE_DATA_EXT = {".csv", ".tsv", ".po", ".pot", ".srt", ".vtt", ".xliff", ".xlf", ".strings"}


def _cat(s: str, k: int) -> str:
    return unicodedata.category(s[k]) if 0 <= k < len(s) else ""


def _ordinary_use(text: str, p: int, o: int, flags: set) -> bool:
    """True when the hidden character at ``text[p]`` is doing its ordinary job: a byte
    order mark, an emoji presentation selector, an emoji or Indic joiner, a direction
    mark in right-to-left text, or a flag's tag sequence."""
    if o == 0xFEFF:
        return p == 0
    if 0xE0000 <= o <= 0xE007F:
        return p in flags
    prev = text[p - 1] if p else ""
    nxt = text[p + 1] if p + 1 < len(text) else ""
    if o in (0xFE0E, 0xFE0F):
        if prev and prev in "0123456789#*" and nxt == "\u20e3":
            return True   # keycap: 1 + FE0F + U+20E3
        return bool(prev) and not prev.isascii() and not is_hidden_char(prev) \
            and _cat(text, p - 1)[0] in "SPL"
    if o == 0x200D:   # zero-width joiner
        k = p - 2 if prev == "\ufe0f" else p - 1
        emoji = _cat(text, k) in ("So", "Sk") and _cat(text, p + 1) == "So"
        return emoji or _letters_around(text, p)
    if o == 0x200C:   # zero-width non-joiner (Persian, Indic)
        return _letters_around(text, p)
    if o in (0x200E, 0x200F, 0x061C):   # direction marks
        return any(c and not c.isascii() and unicodedata.category(c)[0] == "L" for c in (prev, nxt))
    return False


def _letters_around(text: str, p: int) -> bool:
    """Non-ASCII letters or marks on both sides (a joiner inside Arabic or Indic words)."""
    a, b = _cat(text, p - 1), _cat(text, p + 1)
    return (a[:1] in ("L", "M") and b[:1] in ("L", "M")
            and not text[p - 1].isascii() and not text[p + 1].isascii())


def mark_hidden_unicode(rep: Report, rel: str, text: str, ext: str) -> None:
    """Characters that hide or reorder text. Ordinary uses (emoji, joiners inside Persian or Indic words,
    direction marks in right-to-left text) don't count, and prose needs a few of the milder kinds."""
    if text.isascii():
        return
    prose = ext in DOC_EXT or ext in PROSE_DATA_EXT
    flags = {p for m in FLAG_TAGS.finditer(text) for p in range(m.start() + 1, m.end())}
    found: Dict[str, List[int]] = {}
    for m in _hidden_re().finditer(text):
        o, p = ord(m.group()), m.start()
        if not _ordinary_use(text, p, o, flags):
            kind = ("Characters that change the reading order" if o in _BIDI_CONTROLS else
                    "Invisible variation characters" if o in _VARIATION else
                    "Invisible tag characters" if o >= 0xE0000 else
                    "Invisible filler characters" if o in _FILLERS else "Zero-width or other invisible characters")
            found.setdefault(kind, []).append(p)
    for kind, hits in found.items():
        if len(hits) > 2 or not prose or "order" in kind or "tag" in kind:
            for p in hits:
                rep.mark("TP404", rel, line_of(text, p), kind,
                         "What you see is not what a program or an AI tool reads. Text can be hidden this way.",
                         line_text(text, line_of(text, p)) if p == hits[0] else "")


# --------------------------------------------------------------------------
# Binaries, archives, symlinks, compiled code, file types
# --------------------------------------------------------------------------
EXEC_EXT = {".exe", ".scr", ".msi", ".lnk", ".hta", ".vbs", ".vbe", ".jse", ".wsf", ".appimage", ".dmg", ".pkg", ".iso",
            ".deb", ".rpm", ".apk", ".dll", ".com", ".cpl", ".msix", ".bat", ".cmd", ".ps1", ".psm1", ".jar", ".so",
            ".dylib", ".node", ".bin", ".run", ".class", ".wasm", ".o", ".a", ".lib"}
ARCHIVE_EXT = {".zip", ".7z", ".rar", ".tgz", ".gz", ".xz", ".bz2", ".zst"}
OFFICE_EXT = {".docx", ".xlsx", ".pptx", ".odt", ".whl", ".vsix", ".nupkg", ".epub", ".xpi", ".crx", ".jar", ".apk"}


def _is_text(head: bytes) -> bool:
    return b"\0" not in head or head[:2] in (b"\xff\xfe", b"\xfe\xff")


def _magic(head: bytes) -> Optional[str]:
    if head[:2] == b"MZ":
        return "Windows executable (PE)"
    if head[:4] == b"\x7fELF":
        return "Linux executable (ELF)"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macOS executable (Mach-O)"
    if head[:4] == b"\xca\xfe\xba\xbe" and head[4:6] == b"\x00\x00":
        return "macOS universal binary"
    if head[:4] == b"L\x00\x00\x00":
        return "Windows shortcut (.lnk)"
    return None


def mark_binary(rep: Report, rel: str, name: str, ext: str, data: bytes) -> None:
    kind = _magic(data)
    if kind or ext in EXEC_EXT:
        rep.mark("TP501", rel, 0, "Program or script file (%s)" % (kind or ext),
                 "It runs when something starts it. A compiled one can't be reviewed by reading it.", name)
    elif ext in ARCHIVE_EXT or data.startswith(ARCHIVE_MAGIC) and ext not in OFFICE_EXT:
        rep.mark("TP502", rel, 0, "Archive (not opened)", "Unpack it into a separate folder and scan that too.", name)
    if ext in BYTECODE_EXT | PICKLE_EXT:
        rep.mark("TP505", rel, 0, "Compiled Python or pickle file",
                 "Loading it can run any code, and it can't be reviewed by reading it.", name)


def mark_symlink(rep: Report, root: str, full: str, rel: str) -> None:
    if not _inside(root, full):
        rep.mark("TP503", rel, 0, "Link that points outside the folder",
                 "Tools that follow it read or write files outside the project.", "-> " + _readlink(full))


BYTECODE_EXT = {".pyc", ".pyo"}
PICKLE_EXT = {".pkl", ".pickle", ".joblib", ".pt", ".ckpt"}


def _at(offset: int, *sigs: bytes):
    return lambda b: any(b[offset:offset + len(s)] == s for s in sigs)


def _riff(kind: bytes):
    return lambda b: b[:4] == b"RIFF" and b[8:12] == kind


def _mp3(b: bytes) -> bool:
    return b[:3] == b"ID3" or (len(b) > 1 and b[0] == 0xFF and b[1] & 0xE0 == 0xE0)


def _aac(b: bytes) -> bool:
    return b[:4] == b"ADIF" or (len(b) > 1 and b[0] == 0xFF and b[1] & 0xF6 == 0xF0)


def _hdf5(b: bytes) -> bool:
    return any(b[o:o + 8] == b"\x89HDF\r\n\x1a\n" for o in (0, 512, 1024, 2048))


def _safetensors(b: bytes) -> bool:
    return len(b) > 9 and 0 < int.from_bytes(b[:8], "little") and b[8:9] == b"{"


def _coff_or_native(b: bytes) -> bool:
    return _magic(b) is not None or b[:2] in (b"\x4c\x01", b"\x64\x86", b"\x64\xaa", b"\xc4\x01") \
        or b[:4] == b"\x00\x00\xff\xff"


_ZIP = _at(0, b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_FTYP = _at(4, b"ftyp")
_OLE = _at(0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
_SQLITE = _at(0, b"SQLite format 3\x00")
_TTF = _at(0, b"\x00\x01\x00\x00", b"true", b"typ1", b"OTTO")

# What each binary type the scanner trusts must start with. A file whose content doesn't
# match is reported (TP506) and text-scanned; a type with no reliable signature isn't trusted.
BINARY_MAGIC = {
    ".png": _at(0, b"\x89PNG\r\n\x1a\n"), ".jpg": _at(0, b"\xff\xd8\xff"), ".jpeg": _at(0, b"\xff\xd8\xff"),
    ".gif": _at(0, b"GIF87a", b"GIF89a"), ".webp": _riff(b"WEBP"), ".bmp": _at(0, b"BM"),
    ".ico": _at(0, b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"), ".icns": _at(0, b"icns"),
    ".tif": _at(0, b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+"),
    ".tiff": _at(0, b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+"),
    ".avif": _FTYP, ".heic": _FTYP, ".heif": _FTYP, ".psd": _at(0, b"8BPS"), ".xcf": _at(0, b"gimp xcf"),
    ".sketch": _ZIP,
    ".woff": _at(0, b"wOFF"), ".woff2": _at(0, b"wOF2"), ".ttf": _TTF, ".otf": _TTF,
    ".ttc": _at(0, b"ttcf"), ".eot": _at(34, b"LP"),
    ".mp3": _mp3, ".mp4": _FTYP, ".m4a": _FTYP, ".m4v": _FTYP,
    ".mov": _at(4, b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot"),
    ".wav": _riff(b"WAVE"), ".avi": _riff(b"AVI "), ".ogg": _at(0, b"OggS"), ".oga": _at(0, b"OggS"),
    ".ogv": _at(0, b"OggS"), ".opus": _at(0, b"OggS"), ".webm": _at(0, b"\x1a\x45\xdf\xa3"),
    ".mkv": _at(0, b"\x1a\x45\xdf\xa3"), ".flac": _at(0, b"fLaC"), ".aac": _aac,
    ".pdf": lambda b: b"%PDF-" in b[:1024],
    ".doc": _OLE, ".xls": _OLE, ".ppt": _OLE,
    ".docx": _ZIP, ".xlsx": _ZIP, ".pptx": _ZIP, ".odt": _ZIP, ".ods": _ZIP, ".odp": _ZIP, ".epub": _ZIP,
    ".db": lambda b: _SQLITE(b) or _OLE(b), ".sqlite": _SQLITE, ".sqlite3": _SQLITE,
    ".parquet": _at(0, b"PAR1"), ".feather": _at(0, b"ARROW1"), ".arrow": _at(0, b"ARROW1"),
    ".avro": _at(0, b"Obj\x01"), ".npy": _at(0, b"\x93NUMPY"), ".npz": _ZIP, ".h5": _hdf5,
    ".hdf5": _hdf5, ".tflite": _at(4, b"TFL3"), ".safetensors": _safetensors,
    ".mat": lambda b: b[:6] == b"MATLAB" or _hdf5(b),
    ".class": _at(0, b"\xca\xfe\xba\xbe"), ".wasm": _at(0, b"\x00asm"), ".o": _coff_or_native,
    ".a": _at(0, b"!<arch>\n"), ".lib": _at(0, b"!<arch>\n"),
    ".mo": _at(0, b"\xde\x12\x04\x95", b"\x95\x04\x12\xde"),
    ".zip": _ZIP, ".jar": _ZIP, ".whl": _ZIP, ".vsix": _ZIP, ".nupkg": _ZIP, ".apk": _ZIP, ".xpi": _ZIP,
    ".crx": _at(0, b"Cr24"), ".tar": _at(257, b"ustar"), ".gz": _at(0, b"\x1f\x8b"),
    ".tgz": _at(0, b"\x1f\x8b"), ".xz": _at(0, b"\xfd7zXZ\x00"), ".bz2": _at(0, b"BZh"),
    ".zst": _at(0, b"\x28\xb5\x2f\xfd"), ".7z": _at(0, b"7z\xbc\xaf\x27\x1c"), ".rar": _at(0, b"Rar!\x1a\x07"),
}
BINARY_NAME_MAGIC = {".ds_store": _at(0, b"\x00\x00\x00\x01Bud1"), "thumbs.db": _OLE}
# A Git LFS pointer stands in for a large file in a download that didn't include LFS objects.
LFS_POINTER = re.compile(rb"version https://git-lfs\.github\.com/spec/v1\noid sha256:[0-9a-f]{64}\n"
                         rb"size [0-9]+\n?\Z")


def content_matches(name: str, ext: str, data: bytes) -> Optional[bool]:
    """Whether a file of a binary type starts the way that type must: None when the name
    promises no binary type (or the file is empty or a Git LFS pointer)."""
    check = BINARY_NAME_MAGIC.get(name) or BINARY_MAGIC.get(ext)
    if check is None or not data or (len(data) < 1024 and LFS_POINTER.match(data)):
        return None
    return bool(check(data[:4096]))


def _describe_start(data: bytes) -> str:
    kind = _magic(data)
    if kind:
        return "it is a %s" % kind
    for ext, check in sorted(BINARY_MAGIC.items()):
        if check(data[:4096]) and ext not in (".mp3", ".aac", ".bmp", ".o", ".pdf"):
            return "it looks like a %s file" % ext
    sample = data[:GIT_BINARY_WINDOW]
    return "it holds text" if b"\x00" not in sample or _mostly_text(sample) else \
        "it starts with %r" % data[:12]


# --------------------------------------------------------------------------
# Walker
# --------------------------------------------------------------------------
def scan_here(target: str, include_node_modules: bool = False, max_bytes: int = FILE_BYTES.value,
              on_step: Optional[Callable] = None) -> Report:
    """Scan a folder (or one file) without executing anything in it, in this process and with no limit
    on time or memory. Programs should call :func:`takehome_preflight.scan`, which has both."""
    root = os.path.realpath(target)
    rep = Report(target, root, on_step)
    rep.max_bytes = max_bytes
    if os.path.isdir(root):
        walk = _Walk(rep, root, include_node_modules)
        stack = [(root, "", 0, False)]
        while stack:
            full_dir, rel_dir, depth, git_dir = stack.pop()
            kids = _guarded(rep, rel_dir or "./", "folder", walk.folder, full_dir, rel_dir, depth, git_dir)
            stack.extend(reversed(kids or []))
    else:
        rep.root, rep.entries = os.path.dirname(root), 1
        _guarded(rep, os.path.basename(root), "file", _scan_file, rep, root, os.path.basename(root))
        for g in rep.gaps:      # you asked about this very file
            g["runs"] = True
    _guarded(rep, "./", "late starts", late_starts, rep)
    follow_all(rep)
    return rep


def _guarded(rep: Report, path: str, step: str, fn, *args):
    """Run one scanning step. If the scanner itself fails, list the gap and go on: a crafted file must
    never crash the scan, end it early or pass silently."""
    rep.step(path)
    try:
        return fn(*args)
    except MemoryError:     # nothing after this can be trusted: guard.py reports the scan as not finished
        raise
    except Exception as e:  # noqa: BLE001 - any bug in a reader becomes a listed gap
        rep.scanner_error(path, step, e)
        return None


class _Walk:
    """One folder walk: sorts each folder's entries and hands them to the right checks."""

    def __init__(self, rep: Report, root: str, include_node_modules: bool) -> None:
        self.rep, self.root, self.include_node_modules = rep, root, include_node_modules
        self.followed: set = set()      # (real folder, config folder it stands for) walked through a link
        self.linked_bytes = 0           # read through links, counting 1 KB for each folder entry

    def folder(self, full_dir: str, rel_dir: str, depth: int, git_dir: bool) -> list:
        """Check one folder's entries; return the subfolders still to walk."""
        rep = self.rep
        try:
            with os.scandir(full_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as e:
            rep.unopened.append(rel_dir)
            rep.unread(rel_dir or "./", "the folder could not be read (%s)" % e.__class__.__name__, UNREADABLE_WHY, runs=True)
            return []
        rep.folders[rel_dir.rstrip("/") or "."] = [e.name for e in entries]
        if not git_dir and {"HEAD", "config", "objects", "refs"} <= {e.name for e in entries}:
            git_dir = True
            rep.mark("TP108", rel_dir or "./", 0, "A git repository without a working tree",
                     "Git uses its settings and hooks when you run git inside it. A fresh clone never holds one.")
            _guarded(rep, rel_dir or "./", "git folder", scan_git_dir, rep, self.root, full_dir, rel_dir.rstrip("/") or ".")
        if git_dir:     # scan_git_dir reads the parts of these that can run something
            rep.unopened += [rel_dir + e.name + "/" for e in entries if e.name in GIT_DIR_ENTRIES]
            entries = [e for e in entries if e.name not in GIT_DIR_ENTRIES]
        linked = os.path.normpath(os.path.join(self.root, rel_dir)) != os.path.normpath(full_dir)
        if linked and not self.afford(rel_dir, 1000 * len(entries)):
            return []
        rep.entries += len(entries)
        keep = [_guarded(rep, rel_dir + e.name, "walk", self.entry, e, rel_dir + e.name, depth, git_dir, linked)
                for e in entries]
        return [k for k in keep if k]

    def entry(self, e: "os.DirEntry[str]", rel: str, depth: int, git_dir: bool, linked: bool) -> Optional[tuple]:
        """Check one entry; return it as a stack item if it is a folder to walk."""
        rep, path, git = self.rep, e.path, e.name.lower() == ".git"
        if e.is_symlink():
            mark_symlink(rep, self.root, path, rel)
            path = os.path.realpath(path)
            if git and not (os.path.isfile(path) and _inside(self.root, path)):
                scan_git_dir(rep, self.root, e.path, rel)
                return None
            if git:
                rep.start("git-elsewhere", rel, note="-> " + _readlink(e.path))
            if not _inside(self.root, path) or not os.path.exists(path):
                rep.unopened.append(rel + "/")
                rep.unread(rel, "it is a link to something that isn't in this folder", "Whatever it points at was not read.",
                           "-> " + _readlink(e.path), runs=e.name.lower() in CONFIG_FOLDERS or bool(rows_for(rep.where(rel))))
                return None
            linked = True
            if os.path.isdir(path) and not self.follow_link(path, rel):
                return None
        elif e.is_dir(follow_symlinks=False):
            if git:
                scan_git_dir(rep, self.root, path, rel)
            if e.name == "node_modules" and not self.include_node_modules:
                rep.unopened.append(rel + "/")
                rep.mark("TP208", rel + "/", 0, "The repo ships its own node_modules",
                         "Packages normally come from the registry, so a changed one can hide here.")
                rep.unread(rel + "/", "the packages in this folder were not read",
                           "Programs that start by themselves can come from here. Delete it and install fresh, or scan "
                           "again with --include-node-modules.", runs=True)
                return None
        if os.path.isdir(path):
            if over(rep, FOLDER_DEPTH, depth + 1, rel + "/"):
                rep.unopened.append(rel + "/")
                return None
            # Git only uses ".git" itself; a look-alike such as ".GIT" is walked in full.
            return path, rel + "/", depth + 1, e.name == ".git"
        if linked and not self.afford(rel, min(_size(path), rep.max_bytes)):
            return None
        if git:
            scan_git_file(rep, self.root, path, rel)
        _scan_file(rep, path, rel)
        return None

    def follow_link(self, real: str, rel: str) -> bool:
        """Editors and tools read through a link under the link's own name, so a folder is walked again as what
        it pretends to be, once for each kind of config folder. That can't loop."""
        parts = self.rep.where(rel).split("/")
        at = max((i for i, p in enumerate(parts) if p in CONFIG_FOLDERS), default=len(parts))
        kind = tuple(p if p in CONFIG_FOLDERS | CLAUDE_MD_DIRS | {"rules"} else "*" for p in parts[at:at + 2])
        # An ordinary link to a folder around it: everything there has its own path already.
        loops = not kind and _inside(real, os.path.realpath(os.path.dirname(os.path.join(self.root, rel))))
        if loops or (real, kind) in self.followed or over(self.rep, LINK_WALKS, len(self.followed) + 1, rel):
            self.rep.unopened.append(rel + "/")
            return False
        self.followed.add((real, kind))
        return True

    def afford(self, rel: str, cost: int) -> bool:
        """Whether ``cost`` more bytes may be read through links."""
        self.linked_bytes += cost
        if not over(self.rep, LINK_BYTES, self.linked_bytes, rel):
            return True
        self.rep.unopened.append(rel.rstrip("/") + "/")
        return False


def _size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


# Entries git itself keeps in a git folder; scan_git_dir checks the ones that can run code.
GIT_DIR_ENTRIES = {
    "HEAD", "config", "config.worktree", "description", "hooks", "info", "objects", "refs", "logs",
    "index", "packed-refs", "FETCH_HEAD", "ORIG_HEAD", "MERGE_HEAD", "MERGE_MSG", "MERGE_MODE",
    "MERGE_RR", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD", "BISECT_LOG", "BISECT_START",
    "BISECT_TERMS", "BISECT_EXPECTED_REV", "AUTO_MERGE", "COMMIT_EDITMSG", "TAG_EDITMSG",
    "EDIT_DESCRIPTION", "modules", "worktrees", "lfs", "branches", "remotes", "shallow", "commondir",
    "gitdir", "sequencer", "rebase-merge", "rebase-apply", "rr-cache", "gc.log", "gc.pid",
    "index.lock", "fsmonitor--daemon", "fsmonitor--daemon.ipc", "objects-pack", "svn", "filter-repo",
    "gitk.cache", "FETCH_HEAD.lock",
}
UNREADABLE_WHY = "Nothing in it was looked at. Fix the permissions and scan again, or read it yourself."
SPECIAL_KINDS = ((stat.S_ISFIFO, "FIFO (named pipe)"), (stat.S_ISSOCK, "socket"),
                 (stat.S_ISCHR, "character device"), (stat.S_ISBLK, "block device"))
TEXT_NAMES = {"dockerfile", "containerfile", "makefile", "gnumakefile", "procfile", "gemfile",
              "rakefile", "vagrantfile", "jenkinsfile", "justfile", ".npmrc", ".yarnrc", ".env",
              ".gitattributes", ".gitmodules", ".bashrc", ".profile", ".zshrc"}
ARCHIVE_MAGIC = (b"PK\x03\x04", b"7z\xbc\xaf\x27\x1c", b"Rar!", b"\x1f\x8b", b"\xfd7zXZ\x00",
                 b"BZh", b"\x28\xb5\x2f\xfd")
GIT_BINARY_WINDOW = 8000   # git, GitHub and grep call a file binary if it has a NUL in these bytes
PLAIN_RUN = re.compile(rb"[\t\n\r\x20-\x7e]{8}")
READABLE = re.compile(rb"[\t-\r\x20-\x7e]{4,}")     # "t.ly" is the shortest text that is marked
_TEXT_BYTES = bytes(range(0x20, 0x7F)) + b"\t\n\r\x0c\x08\x1b" + bytes(range(0x80, 0x100))


def _mostly_text(sample: bytes) -> bool:
    """At most 5% of the bytes are control characters (UTF-8 multi-byte sequences count as text)."""
    return len(sample.translate(None, _TEXT_BYTES)) <= len(sample) * 0.05


def _is_binary(path: str, data: bytes) -> bool:
    """Binary, and not named like text. Interpreters still run a script with a NUL byte near its top."""
    sample = data[:GIT_BINARY_WINDOW]
    name = path.rsplit("/", 1)[-1].lower()
    ext = ext_of(name)
    return not _is_text(sample) and not _mostly_text(sample) and not (
        ext in CODE_EXT or ext in CONFIG_EXT or ext in DOC_EXT or name in TEXT_NAMES)


def _readable_parts(data: bytes) -> str:
    """The stretches of plain characters in a binary, each still on its own line number. Searching the
    compressed bytes between them finds nothing and takes minutes in a folder full of pictures."""
    out, end = [], 0
    for m in READABLE.finditer(data):
        out += (b"\n" * data.count(b"\n", end, m.start()) or b"\0", m.group())
        end = m.end()
    return b"".join(out).decode("ascii")


def _decode(data: bytes) -> str:
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return data.decode("utf-32", errors="replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")


def _readings(rep: Report, rel: str, data: bytes) -> List[str]:
    """The text of a file, twice if it says it is UTF-16 but holds plain text: some programs trust the mark
    and see nonsense, others skip it and read what is there."""
    text = _decode(data)
    if not data.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")) or not PLAIN_RUN.search(data):
        return [text]
    rep.mark("TP405", rel, 1, "Says it is UTF-16 but holds plain text", "Programs differ in what they see. Both were read.")
    return [text, data.lstrip(b"\x00\xfe\xff").replace(b"\x00", b"").decode("utf-8", errors="replace")]


def _read_regular(rep: Report, full: str, rel: str, max_bytes: int) -> Optional[bytes]:
    """Up to ``max_bytes + 1`` bytes of a regular file, or None and a gap that says why it couldn't be read.

    FIFOs, sockets and devices are never opened: ``lstat`` rules them out first, and
    the open itself is non-blocking and won't follow a symlink swapped in meanwhile.
    """
    flags = (os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    try:
        mode = os.lstat(full).st_mode
        if stat.S_ISREG(mode):
            with os.fdopen(os.open(full, flags), "rb") as fh:
                mode = os.fstat(fh.fileno()).st_mode
                if stat.S_ISREG(mode):
                    return fh.read(max_bytes + 1)
    except OSError as e:
        rep.unread(rel, "the file could not be read (%s)" % e.__class__.__name__, UNREADABLE_WHY)
        return None
    kind = next((label for test, label in SPECIAL_KINDS if test(mode)), "special file")
    rep.unread(rel, "it is a %s, not a file, and was not opened" % kind, "A project has no reason to hold one.")
    return None


def _scan_file(rep: Report, full: str, rel: str) -> None:
    """Every check for one file. Each step is guarded, so one that fails leaves the rest running."""
    name = rel.rsplit("/", 1)[-1].lower()
    ext, where = ext_of(name), rep.where(rel)
    rep.files[rel] = full
    data = _read_regular(rep, full, rel, rep.max_bytes)
    if data is None:
        return
    data = cut(rep, FILE_BYTES._replace(value=rep.max_bytes), data, rel, runs=bool(rows_for(where)))
    _guarded(rep, rel, "binary marks", mark_binary, rep, rel, name, ext, data)
    fits = _guarded(rep, rel, "file type", content_matches, name, ext, data)
    if fits is False:
        rep.mark("TP506", rel, 0, "The contents don't match the file's name",
                 "People and tools skip pictures and fonts, so a program kept in one goes unread.", _describe_start(data))
    binary = _is_binary(rel, data)
    if binary and not fits and rows_for(where):     # a shell runs the lines at its top all the same
        rep.unread(rel, "it isn't plain text, though programs read it as text", "It was read as text here too. Look at the "
                   "raw file before you trust the list.")
    elif binary:
        if not (fits or ext in EXEC_EXT | BYTECODE_EXT | PICKLE_EXT or _magic(data) or data.startswith(ARCHIVE_MAGIC)):
            rep.mark("TP504", rel, 0, "Binary file of an unknown kind", "It can't be read as text. Ask what it is for.")
        text = _readable_parts(data)
        for mark in (mark_patterns, mark_encoded):
            _guarded(rep, rel, "marks", mark, rep, rel, text)
        return
    rep.files_scanned += 1
    for text in _readings(rep, rel, data):
        if "\x00" in text:
            rep.mark("TP405", rel, line_of(text, text.find("\x00")), "Text file with a NUL byte",
                     "Git and GitHub show such a file as binary, but Node, Python and editors still read it.")
        for mark, *more in ((mark_downloads,), (mark_patterns,), (mark_encoded,), (mark_shape, ext),
                            (mark_hidden_unicode, ext)):
            _guarded(rep, rel, "marks", mark, rep, rel, text, *more)
        read_triggers(rep, rel, text, where)

"""Command-line interface.

Exit codes: 0 nothing runs by itself, as far as the table knows; 1 something does; 2 something that does is
marked, serious or couldn't be followed; 3 could not scan, or the scan was stopped.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import textwrap
from typing import List, Optional

from . import __version__
from .guard import TIME_LIMIT, scan
from .limits import LINES_SHOWN, shown
from .rules import MARKS
from .scanner import Report, clip, safe_text
from .table import markdown

CLOSING = {
    3: "The scan did not finish, so this list is incomplete. Don't open the folder on this machine.",
    2: "Something that runs by itself is marked, serious or couldn't be followed. Read those items before you open, "
       "install or start anything, or use a throwaway virtual machine.",
    1: "The items above run by themselves. Read the commands and files listed before you open, install or start anything.",
    0: "Nothing in this tool's table runs by itself here. The tool doesn't judge the project's own code, and the "
       "table isn't complete, so this is no proof of anything.",
}
BOLD, RESET = "\033[1m", "\033[0m"


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse would exit 2, which means something else here
        self.print_usage(sys.stderr)
        sys.stderr.write("%s: error: %s\n" % (self.prog, message))
        sys.exit(3)


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="takehome-preflight",
        description="List what runs by itself when you open an unpacked repo, install it or start an AI tool in "
                    "it, and which files that starts. Nothing in the repo is executed.",
        epilog="Exit codes: 0 nothing runs by itself, as far as the table knows; 1 something does; 2 something "
               "that does is marked, serious or couldn't be followed; 3 the scan is incomplete. Nothing can be "
               "silenced, from here or from the scanned folder.")
    p.add_argument("path", nargs="?", help="folder (or single file) to scan")
    p.add_argument("--json", action="store_true", help="print machine-readable JSON")
    p.add_argument("--include-node-modules", action="store_true",
                   help="also scan committed node_modules/ folders (slow, noisy)")
    p.add_argument("--max-file-size-kb", type=int, default=2000, metavar="N",
                   help="read at most N KB of each file; what is left out is listed "
                        "as unread (default 2000)")
    p.add_argument("--time-limit", type=int, default=TIME_LIMIT, metavar="SECONDS",
                   help="stop a scan that takes longer than this; what was found so far is printed "
                        "and the exit code is 3 (default %d)" % TIME_LIMIT)
    p.add_argument("--no-color", action="store_true", help="disable colors")
    p.add_argument("--list-triggers", action="store_true",
                   help="print the table of what this tool knows to run by itself, and the marks, then exit")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return p


def _wrap(text: str, width: int, first: str, rest: str) -> List[str]:
    return textwrap.wrap(text, width=width, initial_indent=first, subsequent_indent=rest,
                         break_long_words=False, break_on_hyphens=False) or [first.rstrip()]


def _place(path: str, line: int = 0) -> str:
    return path + (":%d" % line if line else "")


def _mark_text(m: dict) -> str:
    lines = shown(LINES_SHOWN, [str(n) for n in m["lines"]])
    return "%s in %s%s" % (m["title"], m["path"], ", line " + ", ".join(lines) if lines else "")


def render_text(rep: Report, color: bool, width: Optional[int] = None) -> str:
    """The report for people. Everything goes through :func:`safe_text` once more, so a crafted file name
    can't send escape sequences to the terminal."""
    if width is None:
        width = max(60, min(100, shutil.get_terminal_size((100, 24)).columns))
    out: List[str] = []

    def put(text: str, first: str = "  ", rest: str = "    ") -> None:
        out.extend(_wrap(safe_text(text), width, first, rest))

    def head(text: str) -> None:
        out.extend(["", BOLD + text + RESET if color else text])

    put("takehome-preflight %s: looked at %d entries (%d read as text) in %s (nothing was executed)" % (
        __version__, rep.entries, rep.files_scanned, rep.target), "", "")
    head("RUNS BY ITSELF (%d)" % len(rep.starts))
    touched = set()
    for n, s in enumerate(rep.starts, 1):
        put("%d. When %s:" % (n, s["when"]))
        put("%s  %s" % (_place(s["path"], s["line"]), s["command"]), "     ", "       ")
        for step in s["then"]:
            put("then, from %s: %s" % (_place(step["path"], step["line"]), step["command"]), "     ", "       ")
        files = ["%s (%s, %s)" % (f["path"], f["how"], _place(f["from"], f["line"])) if f["from"] != f["path"] else f["path"]
                 for f in s["files"]]
        if files:
            put("files: " + ", ".join(files), "     ", "       ")
        if s["programs"]:
            put("programs: " + ", ".join(s["programs"]), "     ", "       ")
        for m in rep.marks_on(s):
            touched.add(id(m))
            put("MARK %s: %s" % (m["rule"], _mark_text(m)), "     ", "       ")
        if s["serious"]:
            put("Serious by itself: it skips a question, or loads or redirects something without showing it.", "     ", "       ")
    if not rep.starts:
        put("Nothing that this tool's table knows.")
    head("READ THIS YOURSELF (%d)" % len(rep.gaps))
    for g in rep.gaps:
        put("%s: %s. %s" % (_place(g["path"], g["line"]), g["what"], g["why"]), "  - ")
        if g["evidence"]:
            put(g["evidence"], "      ", "      ")
    if not rep.gaps and not rep.starts:
        put("Nothing.")
    elif not rep.gaps:
        put("Nothing was set aside for you to read. That doesn't prove nothing else runs: this tool knows only some ways "
            "of starting a program, so read the files listed above. The programs named there were not read.")
    if any(f["how"] == "mentioned" for s in rep.starts for f in s["files"]):
        put("Files marked \"mentioned\" are only spoken of in notes for an AI tool. They were not followed.")
    head("NOT JUDGED")
    put("The project's own code, and what only runs when you start it%s." % (
        ", such as " + ", ".join(shown(LINES_SHOWN, rep.not_judged)) if rep.not_judged else ""))
    for m in rep.marks:
        put("mark %s: %s%s" % (m["rule"], _mark_text(m), " (listed above)" if id(m) in touched else ""), "  - ")
        if m["evidence"]:
            put(m["evidence"], "      ", "      ")
    out.append("")
    if rep.unfinished:
        put(rep.unfinished, "", "")
    out.extend(_wrap(CLOSING[rep.exit_code()], width, "", ""))
    return "\n".join(out)


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # Escaped output is ASCII, but the folder name may not be; a terminal that can't show a
    # character gets a backslash escape instead of a crash.
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        reconfigure(errors="backslashreplace")
    if args.list_triggers:
        print(markdown() + "\n")
        print("\n".join("%s  %s" % item for item in MARKS.items()))
        return 0
    if args.path is None:
        parser.error("the following arguments are required: path")
    if args.time_limit < 1:
        parser.error("--time-limit must be at least 1 second")
    if not os.path.exists(args.path):
        sys.stderr.write("takehome-preflight: no such file or folder: %s\n" % safe_text(args.path))
        return 3
    try:
        rep = scan(args.path, include_node_modules=args.include_node_modules,
                   max_bytes=max(1, args.max_file_size_kb) * 1000,
                   time_limit=args.time_limit)
        if args.json:
            out = json.dumps(rep.to_dict(), indent=2)
        else:
            color = (not args.no_color and sys.stdout.isatty() and not os.environ.get("NO_COLOR"))
            out = render_text(rep, color)
        print(out)
        sys.stdout.flush()
    except BrokenPipeError:
        # The reader stopped early (``| head``), so the report wasn't delivered in full.
        # Point stdout at nothing so the flush at exit doesn't fail a second time.
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        os.close(devnull)
        return 3
    except Exception as e:  # noqa: BLE001 - exit 1 would read as a finished scan
        try:
            message = clip(str(e))
        except Exception:  # noqa: BLE001 - a broken __str__ mustn't turn exit 3 into a traceback
            message = "?"
        sys.stderr.write("takehome-preflight: internal error (%s: %s); the report is incomplete, "
                         "so treat the folder as unscanned.\n" % (type(e).__name__, message))
        return 3
    if rep.unfinished:
        sys.stderr.write("takehome-preflight: %s\n" % safe_text(rep.unfinished))
    return rep.exit_code()


if __name__ == "__main__":
    sys.exit(main())

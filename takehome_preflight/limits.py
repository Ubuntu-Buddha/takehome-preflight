"""Every limit of the scanner, and the only two ways to use one.

A limit that is hit must show in the report, or the tool gives a silent yes. So the numbers live here,
code asks :func:`over` (which always lists what was cut as "read this yourself") or :func:`shown` (which
always says how many more there are), and a test fails if another module grows a limit of its own.
The time and memory limits are in guard.py: hitting one ends the scan with exit code 3.
"""
from __future__ import annotations

from typing import List, NamedTuple, Sequence


class Limit(NamedTuple):
    name: str
    value: int
    what: str       # what the report says when it is hit; %d is the limit
    why: str


def _limit(name: str, value: int, what: str, why: str) -> Limit:
    LIMITS[name] = made = Limit(name, value, what, why)
    return made


LIMITS = {}
FILE_BYTES = _limit("FILE_BYTES", 2_000_000, "only the first %d bytes of this file were read",
                    "It is larger than the size limit. Raise --max-file-size-kb, or read the rest yourself.")
FOLDER_DEPTH = _limit("FOLDER_DEPTH", 100, "folders nested more than %d deep were not opened",
                      "No real project nests this deep. Nothing below this folder was looked at.")
LINK_WALKS = _limit("LINK_WALKS", 300, "only the first %d links to folders were followed",
                    "The targets were read under their own names, but not under the names the links give them.")
LINK_BYTES = _limit("LINK_BYTES", 40_000_000, "links were followed for %d bytes, then no further",
                    "The targets were read under their own names, but not under the names the links give them.")
GIT_DEPTH = _limit("GIT_DEPTH", 20, "git settings that include each other were followed %d files deep",
                   "The files after that were not read.")
NESTING = _limit("NESTING", 20, "text nested more than %d levels deep was not taken apart",
                 "No real command or setting nests this deep.")
JSON_DEPTH = _limit("JSON_DEPTH", 200, "it nests more than %d levels deep",
                    "No real settings file nests this deep. Python's own reader stops at a depth that differs by version.")
CODE_LINE = _limit("CODE_LINE", 5000, "a line of more than %d characters was not followed",
                   "The code is packed into one long line, so what it loads and starts can't be listed "
                   "piece by piece. The patterns of the marks were still searched in it.")
CHOICES = _limit("CHOICES", 50, "a name that can stand for more than %d files was not followed further",
                 "The script sets the same variable or folder in many ways.")
# These two only shorten what is printed; the cut is always named in the text itself.
LINES_SHOWN = _limit("LINES_SHOWN", 5, "%d shown", "The rest is in --json.")
EVIDENCE = _limit("EVIDENCE", 220, "%d characters shown", "The line itself is in the file.")


def over(report, limit: Limit, amount: int, path: str, line: int = 0, runs: bool = True) -> bool:
    """Whether ``amount`` is past the limit. If so, the report lists it as something to read yourself."""
    if amount <= limit.value:
        return False
    report.gap(path, line, limit.what % limit.value, limit.why, runs=runs)
    return True


def cut(report, limit: Limit, data, path: str, line: int = 0, runs: bool = True):
    """``data`` up to the limit; what is dropped is reported by :func:`over`."""
    return data[:limit.value] if over(report, limit, len(data), path, line, runs) else data


def shown(limit: Limit, items: Sequence[str]) -> List[str]:
    """The first items, and how many more there are."""
    items = list(items)
    extra = len(items) - limit.value
    return items if extra <= 0 else items[:limit.value] + ["and %d more (all in --json)" % extra]

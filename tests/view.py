"""One flat list of everything a report holds, for tests that ask whether a rule spoke up about a file."""
import os
import tempfile
from typing import List, NamedTuple

from takehome_preflight.scanner import Report, scan_here
from takehome_preflight.table import ROWS

# The time limits in the tests are for an idle, recent machine. A slower or shared one sets TEST_TIME_FACTOR=4.
SLOW = max(1.0, float(os.environ.get("TEST_TIME_FACTOR", "1")))
UNREAD = "unread"      # the rule id of a "read this yourself" item


class Item(NamedTuple):
    rule: str
    path: str
    line: int
    title: str
    why: str
    evidence: str


def items(rep: Report) -> List[Item]:
    """What runs by itself, what to read yourself and the marks, in that order."""
    out = [Item(ROWS[s["key"]].rule, s["path"], s["line"], s["key"], s["when"], s["command"]) for s in rep.starts]
    out += [Item(UNREAD, g["path"], g["line"], g["what"], g["why"], g["evidence"]) for g in rep.gaps]
    return out + [Item(m["rule"], m["path"], (m["lines"] or [0])[0], m["title"], m["why"], m["evidence"]) for m in rep.marks]


Report.findings = property(items)      # what the tests kept from before the list was split in three ask for
Report.sorted_findings = items


def report(files, links=None, **options) -> Report:
    """Scan a folder made of ``files`` (path: text or bytes) and ``links`` (path: target)."""
    with tempfile.TemporaryDirectory() as root:
        for path, body in files.items():
            full = os.path.join(root, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as f:
                f.write(body if isinstance(body, bytes) else body.encode())
        for path, target in (links or {}).items():
            full = os.path.join(root, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            os.symlink(target.replace("/", os.sep), full)
        return scan_here(root, **options)

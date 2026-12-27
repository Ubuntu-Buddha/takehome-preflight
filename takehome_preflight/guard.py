"""The hard limit on a whole scan.

Python can't interrupt a regular expression that is running, so :func:`scan` does the work in a child
process and stops it when the time is up. Where the system has them (Linux; macOS in part), limits on
the child's memory and processor time apply as well. No shell is used, and the child runs only this
package. A scan that was stopped keeps the items found so far and can't look finished: its report
says so, names the file it was on, and its exit code is 3.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading

from .limits import FILE_BYTES
from .scanner import Report, scan_here

TIME_LIMIT = 300           # seconds for a whole scan
MEMORY_LIMIT = 2 << 30     # bytes, plus room for 40 times the file size limit

# Run with -I, so that neither the current folder nor the environment can add modules. The package is
# loaded from its own folder by path, so that nothing beside it can stand in for a standard module, and
# no other installed copy of it is used instead.
CHILD = """import sys, importlib.util as u; \
s = u.spec_from_file_location("takehome_preflight", sys.argv[1] + "/__init__.py", submodule_search_locations=[sys.argv[1]]); \
m = sys.modules["takehome_preflight"] = u.module_from_spec(s); s.loader.exec_module(m)
from takehome_preflight.guard import child; child()
"""


def scan(target: str, include_node_modules: bool = False, max_bytes: int = FILE_BYTES.value,
         time_limit: float = TIME_LIMIT) -> Report:
    """Scan a folder (or one file) without executing anything in it, for at most ``time_limit`` seconds.

    If the scan is stopped or dies, ``Report.unfinished`` says why and ``Report.exit_code()`` is 3.
    See :func:`takehome_preflight.scanner.scan_here` for the rest.
    """
    if not time_limit > 0:
        raise ValueError("time_limit must be more than 0 seconds")
    package_home = os.path.dirname(os.path.abspath(__file__))
    job = json.dumps({"target": os.fspath(target), "include_node_modules": include_node_modules,
                      "max_bytes": max_bytes, "time_limit": time_limit})
    rep = Report(target=target, root=os.path.realpath(target))
    state = {"at": "./", "end": None}

    def listen() -> None:
        for line in proc.stdout:
            try:
                msg = json.loads(line)
            except ValueError:      # cut off when the child was stopped
                return
            if "at" not in msg:
                state["end"] = msg
                continue
            state["at"] = msg["at"]
            rep.entries, rep.files_scanned = msg["entries"], msg["files_scanned"]
            for name, place, item in msg["news"]:
                getattr(rep, name)[place:place + 1] = [item]

    proc = subprocess.Popen([sys.executable, "-I", "-B", "-c", CHILD, package_home, job],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        reader = threading.Thread(target=listen, daemon=True)
        reader.start()
        reader.join(min(time_limit, threading.TIMEOUT_MAX))
        late = reader.is_alive()
    finally:
        proc.kill()
        proc.wait()
    reader.join()
    proc.stdout.close()

    end = state["end"] or {}
    if end.get("done"):
        return rep
    path = state["at"]
    why = ("it was stopped after the time limit of %g seconds" % time_limit if late else
           "the scanner failed (%s)" % end["failed"] if "failed" in end else
           "the scanner's process died, perhaps for lack of memory")
    rep.unfinished = "The scan did not finish: %s, while it was on %s." % (why, path)
    rep.gap(path, 0, "the scan did not finish", rep.unfinished + " Nothing after that was looked at. Files that stall a "
            "scanner are rarely an accident.")
    return rep


def child() -> None:
    """The child's side: run the job in ``sys.argv[2]`` and report on stdout, one JSON object a line."""
    job = json.loads(sys.argv[2])
    _limit(job.pop("time_limit"), MEMORY_LIMIT + 40 * job["max_bytes"])
    last = None

    def send(msg: dict) -> None:
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()

    def on_step(rep: Report, path: str) -> None:
        nonlocal last
        if path != last or rep.news:
            send({"at": path, "entries": rep.entries, "files_scanned": rep.files_scanned,
                  "news": [(name, place, getattr(rep, name)[place]) for name, place in sorted(rep.news)]})
            rep.news.clear()
            last = path

    try:
        on_step(scan_here(on_step=on_step, **job), "")
        send({"done": True})
    except BaseException as e:  # noqa: BLE001 - whatever it is, the parent has to hear of it
        send({"failed": type(e).__name__})


def _limit(seconds: float, memory: int) -> None:
    """Limits the system enforces itself, where there are any. Without them the parent's clock remains."""
    try:
        import resource
    except ImportError:     # Windows
        return
    # Processor time only matters if the parent is gone and can't stop this process.
    for name, amount in (("RLIMIT_AS", memory), ("RLIMIT_CPU", int(min(seconds, 1e9)) + 10)):
        try:
            kind = getattr(resource, name)
            hard = resource.getrlimit(kind)[1]
            resource.setrlimit(kind, (amount if hard == resource.RLIM_INFINITY else min(amount, hard), hard))
        except (AttributeError, ValueError, OSError):   # macOS refuses some of these
            pass

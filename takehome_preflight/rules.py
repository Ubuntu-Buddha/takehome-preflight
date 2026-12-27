"""The marks: patterns worth a look, by id. A mark never proves harm, and it can only raise the exit code.
``--list-triggers`` prints table.py, which is the other half of the ids.
"""
from __future__ import annotations

from typing import Dict

MARKS: Dict[str, str] = {
    "TP102": "Task that hides its terminal",
    "TP103": "Download or hidden text that is run in one command",
    "TP104": "Text hidden behind a long run of blanks",
    "TP107": "Dev container with broad access to your machine",
    "TP108": "Git repository without a working tree inside the folder",
    "TP116": "Commands that open a shell to another machine or wipe files",
    "TP205": "Dependency named like a Node built-in",
    "TP206": "npm or Yarn setting that changes where packages come from or what is checked",
    "TP208": "Committed node_modules folder",
    "TP210": "Rust packages from another address",
    "TP301": "Roundabout route to the Function constructor",
    "TP302": "eval, new Function, vm and other code from text",
    "TP303": "Network use and starting programs in one file",
    "TP304": "Web address hidden as base64, hex, escapes or character codes",
    "TP305": "Address or code decoded from a variable",
    "TP307": "Paste sites, link shorteners, tunnels and chat webhooks",
    "TP401": "Lines over 1000 characters in code",
    "TP402": "Large base64 or hex blocks",
    "TP403": "Names made by an obfuscator",
    "TP404": "Invisible or reordering Unicode characters",
    "TP405": "Text file with a NUL byte or a wrong Unicode mark",
    "TP501": "Program and script files",
    "TP502": "Archives",
    "TP503": "Link that points outside the folder",
    "TP504": "Binary file of an unknown kind",
    "TP505": "Compiled Python and pickle files",
    "TP506": "Contents that don't match the file's name",
}

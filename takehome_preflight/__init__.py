"""takehome-preflight: scan an interview take-home repo before you open or run it."""

__version__ = "0.1.0"

from .guard import scan  # noqa: E402,F401 - the entry point for programs; see its docstring

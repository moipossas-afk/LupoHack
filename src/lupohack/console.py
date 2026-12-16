"""Central, dependency-free visual language for LupoHack's terminal UI."""

from __future__ import annotations

import os
import re
import shutil
import sys
from typing import TextIO

from lupohack import __version__

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_PALETTE = {
    "amber": "\033[33m",
    "gold": "\033[1;33m",
    "white": "\033[97m",
    "silver": "\033[37m",
    "graphite": "\033[90m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "red": "\033[31m",
    "cyan": "\033[36m",
}
_JSON_TOKEN = re.compile(
    r'("(?:\\.|[^"\\])*"(?=\s*:))|'
    r'("(?:\\.|[^"\\])*")|'
    r"(\b(?:true|false|null)\b)|"
    r"(-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b)"
)

_WORDMARK = r"""
 _     _   _ ____   ___  _   _    _    ____ _  __
| |   | | | |  _ \ / _ \| | | |  / \  / ___| |/ /
| |   | | | | |_) | | | | | | | / _ \| |   | ' /
| |___| |_| |  __/| |_| | |_| |/ ___ \| |___| . \
|_____\___/|_|    \___/ \___//_/   \_\____|_|\_\
""".strip("\n").splitlines()

_FOX = r"""
       /\_/\
      /     \
     (  o o  )
      \  ^  /
       /___\
""".strip("\n").splitlines()


def color_enabled(stream: TextIO | None = None) -> bool:
    """Return whether ANSI color is appropriate for this output stream."""
    stream = stream or sys.stdout
    return bool(
        getattr(stream, "isatty", lambda: False)()
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM", "") != "dumb"
    )


def paint(text: object, color: str = "white", *, bold: bool = False, dim: bool = False) -> str:
    """Style UI text without emitting escapes when output is redirected or disabled."""
    value = str(text)
    if not color_enabled() or color not in _PALETTE:
        return value
    prefix = (_BOLD if bold else "") + (_DIM if dim else "") + _PALETTE[color]
    return f"{prefix}{value}{_RESET}"


def prompt_text(text: str) -> str:
    """Render an interactive prompt in the LupoHack amber/ivory palette."""
    if not color_enabled():
        return text
    return f"{_BOLD}{_PALETTE['amber']}L| {_PALETTE['white']}{text}{_RESET}"


def status_text(message: str, level: str = "info") -> str:
    """Format a short operational message with a consistent semantic label."""
    normalized = level.lower()
    color = {"success": "green", "warning": "yellow", "error": "red", "running": "cyan"}.get(
        normalized, "amber"
    )
    label = (
        normalized.upper() if normalized in {"success", "warning", "error", "running"} else "INFO"
    )
    return f"{paint(f'[{label}]', color, bold=True)} {message}"


def render_json(value: object) -> str:
    """Pretty-print JSON and colorize tokens only on interactive color terminals."""
    import json

    serialized = json.dumps(value, ensure_ascii=False, indent=2, default=str)
    if not color_enabled():
        return serialized

    def style_token(match: re.Match[str]) -> str:
        token = match.group(0)
        if match.group(1):
            return paint(token, "amber", bold=True)
        if match.group(2):
            return paint(token, "silver")
        return paint(token, "cyan")

    return _JSON_TOKEN.sub(style_token, serialized)


def section_title(title: str, subtitle: str | None = None, *, width: int | None = None) -> str:
    """Build a restrained, responsive ASCII section heading."""
    width = max(24, min(width or shutil.get_terminal_size((80, 24)).columns, 100))
    rows = [paint("=" * width, "graphite"), paint(f"  {title.upper()}  ", "amber", bold=True)]
    if subtitle:
        rows.append(paint(f"  {subtitle}", "silver"))
    rows.append(paint("-" * min(width, max(16, len(title) + 4)), "graphite"))
    return "\n".join(rows)


def render_banner(*, width: int | None = None, color: bool | None = None) -> str:
    """Render an original ASCII wordmark that fits narrow and non-color terminals."""
    terminal_width = width or shutil.get_terminal_size((80, 24)).columns
    if color is None:
        color = color_enabled()

    def styled(text: str, name: str, *, bold: bool = False, dim: bool = False) -> str:
        if not color:
            return text
        prefix = (_BOLD if bold else "") + (_DIM if dim else "") + _PALETTE[name]
        return f"{prefix}{text}{_RESET}"

    if terminal_width >= 62:
        rows = [styled(row, "amber", bold=True) for row in _WORDMARK]
        rows.extend(
            [
                styled("  / /  LUPOHACK  / /", "gold", bold=True),
                *[styled(row, "gold", bold=True) for row in _FOX],
                styled("  LupoHack | Local defensive security toolkit", "white", bold=True),
                styled("  UNIFIED CYBERSECURITY PLATFORM", "white", bold=True),
                styled(f"  VERSION {__version__}  |  AUTHORIZED USE ONLY", "silver"),
                styled("  + Local analysis   + Defensive diagnostics", "graphite", dim=True),
                "",
            ]
        )
    else:
        rows = [
            styled("LUPOHACK  //  " + __version__, "amber", bold=True),
            styled("Local defensive security toolkit", "white", bold=True),
            styled("UNIFIED CYBERSECURITY PLATFORM", "silver"),
            styled("AUTHORIZED USE ONLY", "silver"),
        ]
    return "\n".join(rows)

"""Sanitisation helpers for report output.

Logs contain local paths. Reports are meant to be shared in issue trackers,
so user names and home directories are replaced by default. Use
``--no-sanitize`` to keep the original paths in a private report.
"""

from __future__ import annotations

import re

_WIN_USER_RE = re.compile(r"(?i)\b([A-Za-z]:\\Users\\)[^\\\s\"']+")
_POSIX_HOME_RE = re.compile(r"(?i)(^|[\s\"'(])(/(?:home|Users)/)[^/\s\"']+")
_WIN_UNC_USER_RE = re.compile(r"(?i)(\\\\[^\\\s]+\\Users\\)[^\\\s\"']+")


def sanitize_text(text: str) -> str:
    """Replace user-specific path components with placeholders."""
    if not text:
        return text
    text = _WIN_USER_RE.sub(r"\1<USER>", text)
    text = _WIN_UNC_USER_RE.sub(r"\1<USER>", text)
    text = _POSIX_HOME_RE.sub(r"\1\2<USER>", text)
    return text

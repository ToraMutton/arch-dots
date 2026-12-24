"""Make untrusted text safe to show: no control characters, no secrets."""

from __future__ import annotations

import os
import re
import unicodedata
from urllib.parse import urlsplit

REDACTED = "[redacted]"

_SECRET_NAME = (r"(?:api[-_]?key|access[-_]?key|secret|token|passw(?:or)?d|passwd|pwd|auth(?:orization)?"
                r"|bearer|credential|private[-_]?key|cookie|session[-_]?id|signature|dsn)")
_REDACTIONS = [
    # URLs keep only scheme and host: user info, paths and queries can all carry secrets.
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,20}://)[^/\s@'\"]{1,512}@"), r"\1" + REDACTED + "@"),
    (re.compile(r"(?i)\b((?:https?|wss?|ftp)://[^/\s?#'\"`]{1,512})[/?#][^\s'\"`]{1,2048}"), r"\1/" + REDACTED),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 " + REDACTED),
    # Well-known token shapes
    (re.compile(r"\b(?:sk|pk|rk)[-_][A-Za-z0-9_-]{12,}|\bgh[pousr]_[A-Za-z0-9]{16,}|\bgithub_pat_\w{16,}"
                r"|\bglpat-[\w-]{12,}|\bxox[abeprs]-[\w-]{8,}|\b(?:AKIA|ASIA)[A-Z0-9]{12,}|\bAIza[\w-]{20,}"
                r"|\beyJ[\w-]{8,}\.[\w-]{4,}(?:\.[\w-]*)?|\bnpm_[A-Za-z0-9]{16,}|\bhf_[A-Za-z0-9]{16,}"), REDACTED),
    # name=value, name: value, --name value
    (re.compile(r"(?i)([\w-]{0,40}" + _SECRET_NAME + r"[\w-]{0,40}[\"']?\s{0,3}(?:=|:|\s)\s{0,3})"
                r"(\"[^\"\n]{1,512}\"?|'[^'\n]{1,512}'?|[^\s\"',;&|)]{1,512})"), r"\1" + REDACTED),
    # Long opaque values
    (re.compile(r"\b(?=[A-Za-z0-9_-]{0,64}[0-9])(?=[A-Za-z0-9_-]{0,64}[A-Za-z])[A-Za-z0-9_-]{32,}={0,2}"), REDACTED),
]


def clean(text: object, limit: int = 200) -> str:
    """Escape control, formatting and surrogate characters, then shorten."""
    out = []
    for char in str(text)[: limit * 2]:
        if char in "\t\n\r":
            out.append(" ")
        elif unicodedata.category(char) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
            code = ord(char)
            out.append(f"\\x{code:02x}" if code < 256 else f"\\u{{{code:x}}}")
        else:
            out.append(char)
    result = "".join(out).strip()
    return result if len(result) <= limit else result[: limit - 3] + "..."


def redact(text: object, limit: int = 160) -> str:
    """Remove anything that looks like a credential, then clean the rest."""
    value = str(text)[:4096]
    for pattern, replacement in _REDACTIONS:
        value = pattern.sub(replacement, value)
    return clean(value, limit)


def endpoint(url: object) -> str:
    """Reduce a URL to scheme and host. Paths and queries can carry secrets."""
    try:
        parts = urlsplit(str(url).strip())
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return "(unparseable URL)"
    if not host:
        return "(URL without a host)"
    return clean(f"{parts.scheme or '?'}://{host}{port}", 200)


_SAFE_ARG = re.compile(r"-{0,2}[A-Za-z0-9@][A-Za-z0-9@._/+:~-]{0,80}\Z|[~./][\w@./+~-]{0,120}\Z|--?\Z")
_SECRET_FLAG = re.compile(r"(?i)-{1,2}[\w-]*" + _SECRET_NAME + r"[\w-]*\Z|-H\Z|--header\Z|-u\Z|--user\Z|-e\Z|--env\Z")


def describe_argv(argv: list[str], limit: int = 120) -> str:
    """Show a command line, hiding every argument that is not plainly harmless."""
    shown: list[str] = []
    hide_next = False
    for index, raw in enumerate(argv[:40]):
        arg = str(raw)
        if hide_next:
            shown.append(REDACTED)
            hide_next = False
        elif "://" in arg:
            shown.append(endpoint(arg))
        elif _SECRET_FLAG.match(arg):
            shown.append(clean(arg, 40))
            hide_next = True
        elif arg.startswith("-") and "=" in arg:
            shown.append(clean(arg.split("=", 1)[0], 40) + "=" + REDACTED)
        elif index == 0 or _SAFE_ARG.match(arg):
            shown.append(redact(arg, 80))
        else:
            shown.append("[...]")
    return clean(" ".join(shown), limit)


def display_path(path: str | os.PathLike[str], home: str | os.PathLike[str]) -> str:
    text, base = os.fspath(path), os.fspath(home).rstrip("/")
    if base and (text == base or text.startswith(base + "/")):
        text = "~" + text[len(base):]
    return clean(text, 400)

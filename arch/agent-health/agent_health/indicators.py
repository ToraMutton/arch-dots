"""Known malicious sources and files, matched exactly and by type.

Matching rules:
  file_sha256  the SHA-256 of a complete file
  host         a complete hostname; subdomains and parent domains do not match
  github_repo  a complete owner/repository pair, compared case-insensitively
Names of skills and partial strings are never matched.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

_HOST = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\Z")
_REPO = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,38})/[a-z0-9._-]{1,100}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_SHAPES = {"host": _HOST, "github_repo": _REPO, "file_sha256": _SHA}


@dataclass(frozen=True)
class Indicator:
    type: str
    value: str
    confirmed: bool
    sources: tuple[str, ...]
    confirmed_on: str
    description: str


@dataclass(frozen=True)
class Source:
    """A normalised origin. label is what may be shown to the user."""

    type: str  # "github_repo", "host" or "other"
    value: str

    @property
    def label(self) -> str:
        return f"github.com/{self.value}" if self.type == "github_repo" else self.value


def normalise_source(text: object) -> Source | None:
    """Turn a recorded origin into a comparable value, dropping credentials and queries."""
    value = str(text or "").strip()[:2048]
    if not value:
        return None
    ssh = re.match(r"(?:[\w.-]{1,64}@)([\w.-]{1,253}):(?!//)(.*)", value)
    if ssh:
        value = f"ssh://{ssh[1]}/{ssh[2]}"
    elif "://" not in value:
        shorthand = value.removeprefix("github:").split("@")[0].split("#")[0].lower()
        parts = shorthand.split("/")
        if value[:1] in "./~" or len(parts) < 2 and "." not in parts[0]:
            return None  # local path or plain name
        if parts[0] != "github.com" and "." not in parts[0]:
            repo = "/".join(parts[:2]).removesuffix(".git")
            return Source("github_repo", repo) if _REPO.match(repo) else None
        value = "https://" + value
    try:
        parts_url = urlsplit(value.removeprefix("git+"))
        host = (parts_url.hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if host in ("github.com", "www.github.com", "raw.githubusercontent.com", "codeload.github.com"):
        path = [part for part in parts_url.path.lower().split("/") if part]
        repo = "/".join(path[:2]).removesuffix(".git")
        if _REPO.match(repo):
            return Source("github_repo", repo)
    return Source("host", host) if _HOST.match(host) else None


# Tokens that look like hostnames. Two-label names also need a URL scheme, because
# ordinary code such as "mops.to(device)" has the same shape.
_URL_HOST = re.compile(r"(?i)://(?:[^/\s@'\"]{1,200}@)?([a-z0-9.-]{3,253})")
_BARE_HOST = re.compile(r"(?i)(?<![\w.-])((?:[a-z0-9-]{1,63}\.){2,8}[a-z][a-z0-9-]{1,62})(?![\w-])")
_REPO_URL = re.compile(r"(?i)github(?:usercontent)?\.com[/:]([a-z0-9-]{1,39}/[a-z0-9._-]{1,100})")
_REPO_ARG = re.compile(r"(?i)\bskills(?:@[\w.-]{1,40})?\s{1,4}(?:add|install|i|use|a)\s{1,4}([a-z0-9-]{1,39}/[a-z0-9._-]{1,100})")


@dataclass
class IndicatorSet:
    entries: dict[tuple[str, str], Indicator] = field(default_factory=dict)
    references: dict[str, str] = field(default_factory=dict)
    updated: str = ""
    loaded: bool = False

    def merge(self, raw: dict) -> list[str]:
        """Add validated entries. Returns problems; valid entries are kept regardless."""
        problems: list[str] = []
        if raw.get("schema_version") != 1:
            return ["unsupported schema_version"]
        try:
            updated = dt.date.fromisoformat(raw.get("updated", "")).isoformat()
        except (TypeError, ValueError):
            return ["missing or invalid 'updated' date"]
        entries = raw.get("indicators")
        if not isinstance(entries, list):
            return ["'indicators' is not a list"]
        sources = raw.get("sources", {})
        if isinstance(sources, dict):
            for key, info in sources.items():
                if isinstance(info, dict) and isinstance(info.get("url"), str):
                    self.references[key] = info["url"]
        for number, entry in enumerate(entries, 1):
            try:
                kind, value = entry["type"], entry["value"].lower()
                cited = tuple(entry["sources"])
                confirmed_on = dt.date.fromisoformat(entry["confirmed_on"]).isoformat()
                if not _SHAPES[kind].match(value) or not cited or entry["confidence"] not in ("confirmed", "reported"):
                    raise ValueError
                if not all(isinstance(name, str) and (name in self.references or name.startswith("https://"))
                           for name in cited):
                    raise ValueError
                self.entries[kind, value] = Indicator(kind, value, entry["confidence"] == "confirmed", cited,
                                                      confirmed_on, str(entry["description"]))
            except (KeyError, TypeError, ValueError, AttributeError):
                problems.append(f"indicator #{number} is invalid")
        self.updated = max(self.updated, updated)
        self.loaded = True
        return problems

    def age_days(self, today: dt.date) -> int:
        return (today - dt.date.fromisoformat(self.updated)).days if self.updated else -1

    def file(self, sha256: str) -> Indicator | None:
        return self.entries.get(("file_sha256", sha256))

    def source(self, source: Source | None) -> Indicator | None:
        return self.entries.get((source.type, source.value)) if source else None

    def cite(self, indicator: Indicator) -> str:
        return ", ".join(self.references.get(name, name) for name in indicator.sources)

    def mentions(self, text: str) -> list[tuple[Indicator, int]]:
        """Exact host and repository names that occur in text, with their offsets."""
        found: dict[Indicator, int] = {}
        for pattern in (_URL_HOST, _BARE_HOST):
            for match in pattern.finditer(text):
                hit = self.entries.get(("host", match[1].lower().rstrip(".")))
                if hit:
                    found.setdefault(hit, match.start())
        for pattern in (_REPO_URL, _REPO_ARG):
            for match in pattern.finditer(text):
                hit = self.entries.get(("github_repo", match[1].lower().rstrip(".").removesuffix(".git")))
                if hit:
                    found.setdefault(hit, match.start())
        return list(found.items())

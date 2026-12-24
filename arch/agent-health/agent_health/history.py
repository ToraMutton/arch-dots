"""Optional shell history check. Only skill installs are extracted; nothing else is kept."""

from __future__ import annotations

import dataclasses
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .fsread import Limits, Reader, ReadProblem
from .indicators import normalise_source
from .model import Category
from .scan import Scan

_RUNNER = (r"(?:sudo\s{1,4})?(?:env\s{1,4})?(?:[A-Za-z_]\w{0,60}=\S{0,200}\s{1,4}){0,5}"
           r"(?:(?:npx|bunx|pnpx|npm\s{1,4}(?:exec|x)|pnpm\s{1,4}dlx|yarn\s{1,4}dlx|bun\s{1,4}x)\s{1,4}(?:-\S{0,60}\s{1,4}){0,5})?")
_INSTALLS = (
    re.compile(_RUNNER + r"skills(?:@[\w.-]{1,40})?\s{1,4}(?:add|install|i|a|use)\s{1,4}(.{1,500})"),
    re.compile(r"gemini\s{1,4}(?:skills?|extensions?)\s{1,4}install\s{1,4}(.{1,500})"),
)
_ZSH_PREFIX = re.compile(r": \d{1,12}:\d{1,8};")
_FISH_PREFIX = re.compile(r"- cmd: ")


@dataclass
class History:
    files: list[str] = field(default_factory=list)
    installs: int = 0
    unrecognised: int = 0  # local paths and anything that is not a known source form
    sources: dict[str, dict] = field(default_factory=dict)  # label -> {"count", "indicator"}


def _paths(scan: Scan) -> list[Path]:
    env, home = scan.env, scan.env.home
    data = env.vars.get("XDG_DATA_HOME", "")
    paths = [home / ".bash_history", home / ".zsh_history",
             (Path(data) if os.path.isabs(data) else home / ".local/share") / "fish/fish_history"]
    custom = env.vars.get("HISTFILE", "")
    if os.path.isabs(custom) and os.path.normpath(custom).startswith(str(home) + "/"):
        paths.append(Path(os.path.normpath(custom)))
    return list(dict.fromkeys(paths))


def check_history(scan: Scan) -> History:
    result = History()
    limits = dataclasses.replace(Limits(), max_text_bytes=scan.config.limits.max_file_bytes,
                                 max_file_bytes=scan.config.limits.max_file_bytes)
    for path in _paths(scan):
        with scan.check(Category.SKILLS, f"history {scan.show(path)}"):
            # A reader limited to exactly this file; linked history files are out of scope.
            reader = Reader(scan.env.home, [path.parent.resolve() / path.name] if path.parent.is_dir() else [], limits)
            try:
                info = reader.lstat(path)
                if info is None:
                    scan.checks.pop()  # nothing to check, so nothing passed
                    continue
                if path.is_symlink():
                    raise ReadProblem("INT-OUTSIDE", "a linked history file is not followed")
                reader.roots = [path.parent.resolve() / path.name]
                _, data = reader.load(path)
            except ReadProblem as problem:
                scan.problem(problem, path, category=Category.SKILLS)
                continue
            result.files.append(scan.show(path))
            _extract(scan, (data or b"").decode("utf-8", "replace"), path, result)
    return result


def _extract(scan: Scan, text: str, path: Path, result: History) -> None:
    for line in text.splitlines():
        if "skills" not in line and "gemini" not in line:
            continue
        line = _FISH_PREFIX.sub("", _ZSH_PREFIX.sub("", line.strip(), count=1), count=1)
        for segment in re.split(r"[;|]|&&", line):
            match = next(filter(None, (pattern.match(segment.strip()) for pattern in _INSTALLS)), None)
            if not match:
                continue
            result.installs += 1
            argument = next((word.strip("\"'") for word in match[1].split() if not word.startswith("-")), "")
            source = normalise_source(argument)
            if source is None:
                result.unrecognised += 1
                continue
            hit = scan.indicators.source(source)
            entry = result.sources.setdefault(source.label, {"count": 0, "indicator": ""})
            entry["count"] += 1
            if hit:
                entry["indicator"] = "confirmed" if hit.confirmed else "reported"
                scan.report("IOC-HISTORY" if hit.confirmed else "IOC-REPORTED", hit.description, path=path,
                            category=Category.SKILLS, evidence=[source.label, "Source: " + scan.indicators.cite(hit)],
                            title="" if hit.confirmed else "Shell history installs from a reported source")

"""Where things live: XDG directories, product overrides and the current project."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .fsread import Reader, ReadProblem

# A directory outside Git only counts as a project if it has one of these.
PROJECT_MARKERS = (".agents", ".claude", ".codex", ".gemini", ".zed", ".mcp.json", "AGENTS.md",
                   "CLAUDE.md", "GEMINI.md", ".rules")
MAX_PARENTS = 40


@dataclass
class Env:
    home: Path
    cwd: Path
    vars: Mapping[str, str] = field(default_factory=dict)
    uid: int = 0
    gid: int = 0
    system_root: Path = Path("/")  # tests point this at a temporary directory

    @classmethod
    def current(cls) -> Env:
        return cls(home=Path(os.path.abspath(Path.home())), cwd=Path(os.getcwd()), vars=dict(os.environ),
                   uid=os.getuid(), gid=os.getgid())

    def _dir(self, name: str, default: Path) -> Path:
        # The XDG specification requires relative values to be ignored; product
        # overrides are treated the same way because they would depend on the cwd.
        value = self.vars.get(name, "")
        return Path(os.path.normpath(value)) if os.path.isabs(value) else default

    def ignored_overrides(self) -> list[str]:
        names = ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "GEMINI_CLI_HOME")
        return [name for name in names if self.vars.get(name) and not os.path.isabs(self.vars[name])]

    @property
    def xdg_config(self) -> Path:
        return self._dir("XDG_CONFIG_HOME", self.home / ".config")

    @property
    def xdg_state(self) -> Path:
        return self._dir("XDG_STATE_HOME", self.home / ".local/state")

    @property
    def config_dir(self) -> Path:
        return self.xdg_config / "agent-health"

    @property
    def state_dir(self) -> Path:
        return self.xdg_state / "agent-health"

    @property
    def agents(self) -> Path:
        return self.home / ".agents"

    @property
    def claude(self) -> Path:
        return self._dir("CLAUDE_CONFIG_DIR", self.home / ".claude")

    @property
    def claude_json(self) -> Path:
        # CLAUDE_CONFIG_DIR moves this file into the directory as well.
        overridden = os.path.isabs(self.vars.get("CLAUDE_CONFIG_DIR", ""))
        return self.claude / ".claude.json" if overridden else self.home / ".claude.json"

    @property
    def codex(self) -> Path:
        return self._dir("CODEX_HOME", self.home / ".codex")

    @property
    def gemini(self) -> Path:
        # GEMINI_CLI_HOME replaces the home directory, not the .gemini directory.
        return self._dir("GEMINI_CLI_HOME", self.home) / ".gemini"

    @property
    def zed(self) -> Path:
        return self.xdg_config / "zed"

    def system(self, path: str) -> Path:
        return self.system_root / path.lstrip("/")

    def global_roots(self) -> list[Path]:
        return [self.agents, self.claude, self.claude_json, self.codex, self.gemini, self.zed,
                self.xdg_state / "skills", self.system("/etc/claude-code"), self.system("/etc/codex"),
                self.system("/etc/gemini-cli")]


@dataclass
class Project:
    root: Path
    start: Path
    git: bool

    def chain(self) -> list[Path]:
        """Directories from the root down to where the user is working."""
        relative = self.start.relative_to(self.root)
        directories = [self.root]
        for part in relative.parts:
            directories.append(directories[-1] / part)
        return directories


def find_project(env: Env, start: Path) -> Project | None:
    """Locate the project without ever looking at or above the home directory."""
    start = Path(os.path.realpath(start))
    home = Path(os.path.realpath(env.home))
    if start == home or start in home.parents:
        return None
    # lstat only: Reader's root list is irrelevant until something is opened.
    probe = Reader(env.home, [])
    for candidate in [start, *start.parents][:MAX_PARENTS]:
        if candidate == home or candidate in home.parents:
            break
        try:
            if probe.lstat(candidate / ".git") is not None:
                return Project(candidate, start, True)
        except ReadProblem:
            break
    for marker in PROJECT_MARKERS:
        try:
            if probe.lstat(start / marker) is not None:
                return Project(start, start, False)
        except ReadProblem:
            continue
    return None

"""Agent Skills in the cross-product .agents directories and the skills CLI lock files."""

from __future__ import annotations

from pathlib import Path

from ..env import Project
from ..scan import Scan
from ..trees import collect_skills, load_lock

ID, LABEL = "shared", "Agent Skills"


def global_lock(scan: Scan) -> Path:
    # The skills CLI prefers XDG_STATE_HOME when it is set.
    if scan.env.vars.get("XDG_STATE_HOME"):
        return scan.env.xdg_state / "skills/.skill-lock.json"
    return scan.env.agents / ".skill-lock.json"


def collect_global(scan: Scan) -> None:
    lock = global_lock(scan)
    load_lock(scan, lock)
    collect_skills(scan, scan.env.agents / "skills", ID, lock)


def collect_project(scan: Scan, project: Project) -> None:
    for directory in project.chain():
        lock = directory / "skills-lock.json"
        load_lock(scan, lock)
        collect_skills(scan, directory / ".agents/skills", ID, lock)

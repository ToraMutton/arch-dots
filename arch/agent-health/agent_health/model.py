"""Shared data model. Nothing in this module touches the file system."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class Severity(enum.Enum):
    """Result of a single check. SKIPPED is only used for deliberate exclusions."""

    PASS = "PASS"
    REVIEW = "REVIEW"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"
    SKIPPED = "SKIPPED"


class Overall(enum.Enum):
    HEALTHY = "HEALTHY"
    NEEDS_REVIEW = "NEEDS REVIEW"
    CRITICAL = "CRITICAL"
    INCOMPLETE = "INCOMPLETE"

    @property
    def exit_code(self) -> int:
        return {"HEALTHY": 0, "NEEDS REVIEW": 1, "CRITICAL": 2, "INCOMPLETE": 3}[self.value]


class Category(enum.Enum):
    SKILLS = "Skills"
    PERMISSIONS = "Permissions"
    MCP_ACP = "MCP / ACP"
    HOOKS = "Hooks"
    INSTRUCTIONS = "Instructions"
    INTEGRITY = "Integrity"


# Findings are listed in this order.
SEVERITY_ORDER = (Severity.CRITICAL, Severity.UNKNOWN, Severity.REVIEW)

GLOBAL = "global"
PROJECT = "project"


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    category: Category
    title: str
    reason: str
    recommendation: str
    product: str = ""
    scope: str = GLOBAL
    path: str = ""
    setting: str = ""
    evidence: list[str] = field(default_factory=list)


@dataclass
class Check:
    """One unit of work. It passes only if it completed and produced no finding."""

    category: Category
    name: str
    findings: list[Finding] = field(default_factory=list)


@dataclass
class FileRecord:
    """Identity of a tracked path. Contents are never stored."""

    path: str
    type: str  # "file" or "symlink"
    sha256: str = ""
    size: int = 0
    mode: int = 0
    uid: int = 0
    gid: int = 0
    target: str = ""
    category: Category = Category.INTEGRITY
    product: str = ""
    scope: str = GLOBAL
    owner_item: str = ""  # id of the skill or plugin that contains this file


@dataclass
class Item:
    """A logical entry such as a skill, MCP server or hook."""

    id: str
    kind: str
    category: Category
    name: str
    product: str
    scope: str
    path: str
    fingerprint: str
    summary: str = ""


def overall_status(findings: list[Finding]) -> Overall:
    severities = {finding.severity for finding in findings}
    if Severity.CRITICAL in severities:
        return Overall.CRITICAL
    if Severity.UNKNOWN in severities:
        return Overall.INCOMPLETE
    if Severity.REVIEW in severities:
        return Overall.NEEDS_REVIEW
    return Overall.HEALTHY

"""Run every check once and collect the result."""

from __future__ import annotations

import datetime as dt
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import baseline
from .config import Config, load_config
from .env import Env, Project
from .fsread import Reader, ReadProblem
from .history import History, check_history
from .indicators import IndicatorSet
from .model import GLOBAL, PROJECT, SEVERITY_ORDER, Category, Finding, Overall, Severity, overall_status
from .parsers import ParseProblem, parse_json, parse_toml
from .products import ALL
from .sanitize import clean
from .scan import Scan

BUNDLED_INDICATORS = Path(__file__).resolve().parent / "data/indicators.json"
_CHANGE_RULES = {"new": "INT-NEW", "changed": "INT-CHANGED", "removed": "INT-REMOVED"}


@dataclass
class Report:
    scan: Scan
    findings: list[Finding]
    snapshots: list[baseline.Snapshot]
    changes: list[tuple[str, baseline.Change]] = field(default_factory=list)
    history: History | None = None
    skipped: list[str] = field(default_factory=list)
    detected: list[str] = field(default_factory=list)
    seconds: float = 0.0

    @property
    def status(self) -> Overall:
        return overall_status(self.findings)

    def count(self, severity: Severity, category: Category | None = None) -> int:
        return sum(finding.severity is severity and category in (None, finding.category) for finding in self.findings)

    def passed(self, category: Category | None = None) -> int:
        return sum(not check.findings and category in (None, check.category) for check in self.scan.checks)

    def category_status(self, category: Category) -> Severity:
        for severity in SEVERITY_ORDER:
            if self.count(severity, category):
                return severity
        return Severity.PASS if self.passed(category) else Severity.SKIPPED


def _own_file(env: Env, path: Path) -> bytes | None:
    """Read one of Agent Health's own files. It may be a link, but must not be writable by others."""
    if not os.path.lexists(path):
        return None
    real = Path(os.path.realpath(path))
    record, data = Reader(env.home, [real]).load(real)
    if record.uid not in (0, env.uid) or record.mode & 0o002:
        raise ReadProblem("INT-CONFIG", "the file can be modified by other users and was ignored")
    if data is None:
        raise ReadProblem("INT-CONFIG", "the file is too large and was ignored")
    return data


def _load_config(env: Env) -> tuple[Config, list[str]]:
    try:
        data = _own_file(env, env.config_dir / "config.toml")
        return load_config(parse_toml(data), env.home) if data is not None else (Config(), [])
    except (ReadProblem, ParseProblem) as error:
        return Config(), [str(error)]


def _load_indicators(env: Env, bundled: Path) -> tuple[IndicatorSet, list[tuple[Path, str]]]:
    indicators, problems = IndicatorSet(), []
    for path in (bundled, env.config_dir / "indicators.json"):
        try:
            data = _own_file(env, path)
            if data is not None:
                problems += [(path, text) for text in indicators.merge(parse_json(data))]
            elif path == bundled:
                problems.append((path, "the bundled data file is missing"))
        except (ReadProblem, ParseProblem) as error:
            problems.append((path, str(error)))
    return indicators, problems


def run(env: Env, project: Project | None, *, history: bool = False, today: dt.date | None = None,
        bundled: Path = BUNDLED_INDICATORS) -> Report:
    started = time.monotonic()
    config, config_problems = _load_config(env)
    indicators, indicator_problems = _load_indicators(env, bundled)
    scopes = [(GLOBAL, None)] + ([(PROJECT, project.root)] if project else [])
    accepted: dict[str, baseline.Snapshot | None] = {}
    damaged: dict[str, str] = {}
    for scope, root in scopes:
        try:
            accepted[scope] = baseline.load(baseline.state_path(env.state_dir, scope, root), scope, str(root or ""))
        except baseline.StateProblem as error:
            accepted[scope], damaged[scope] = None, str(error)

    scan = Scan(env, config, indicators, project, accepted, today)
    config_path = env.config_dir / "config.toml"
    if config_problems or os.path.lexists(config_path):
        with scan.check(Category.INTEGRITY, "Agent Health configuration"):
            for text in config_problems:
                scan.report("INT-CONFIG", text, path=config_path)
    with scan.check(Category.INTEGRITY, "indicator data"):
        if indicator_problems:
            for path, text in indicator_problems[:20]:
                scan.report("IOC-DATA", text, path=path)
    report = Report(scan, scan.findings, [])

    for product in ALL:
        if product.ID in config.disabled_products:
            report.skipped.append(product.LABEL)
            continue
        directory = env.agents if product.ID == "shared" else getattr(env, product.ID)
        if os.path.lexists(directory):
            report.detected.append(product.LABEL)
        for scope, _ in scopes:
            scan.scope = scope
            with scan.check(Category.INTEGRITY, f"{product.LABEL} ({scope})"):
                if scope == PROJECT and project:
                    product.collect_project(scan, project)
                elif scope == GLOBAL:
                    product.collect_global(scan)
    scan.scope = GLOBAL
    if history:
        report.history = check_history(scan)

    for scope, root in scopes:
        scan.scope = scope
        current = baseline.build(scan, scope)
        report.snapshots.append(current)
        with scan.check(Category.INTEGRITY, f"baseline ({scope})"):
            _compare(scan, report, scope, root, current, damaged.get(scope))
    scan.scope = GLOBAL
    _limitations(scan, report)
    order = {severity: index for index, severity in enumerate(SEVERITY_ORDER)}
    report.findings = sorted(scan.findings, key=lambda finding: order[finding.severity])
    report.seconds = time.monotonic() - started
    return report


def _compare(scan: Scan, report: Report, scope: str, root: Path | None, current: baseline.Snapshot, damage: str | None) -> None:
    if damage:
        scan.report("INT-STATE", damage, path=baseline.state_path(scan.env.state_dir, scope, root))
        return
    accepted = scan.baselines[scope]
    if accepted is None:
        if current.files or current.items:
            scan.report("INT-NO-BASELINE", f"Changes in the {scope} scope cannot be detected until you accept a baseline.")
        return
    for change in baseline.compare(accepted, current, scan):
        report.changes.append((scope, change))
        subject = f"{baseline.title(change)}{': ' + change.name if change.name else ''}"
        scan.report(_CHANGE_RULES[change.kind], f"{subject}. Compared with the baseline accepted on {accepted.accepted_at[:10]}.",
                    path=change.path, product=change.product, category=change.category, title=baseline.title(change),
                    setting=change.name if change.what not in ("file", "skill", "permissions") else "",
                    evidence=[clean(line, 160) for line in change.details])


def _limitations(scan: Scan, report: Report) -> None:
    env, indicators = scan.env, scan.indicators
    for name in env.ignored_overrides():
        scan.note(f"{name} is a relative path and was ignored; the default location was checked instead.")
    if report.skipped:
        scan.note("Skipped by configuration: " + ", ".join(report.skipped) + ".")
    if indicators.loaded:
        age = indicators.age_days(scan.today)
        if age > scan.config.stale_after_days:
            scan.note(f"Indicator data is {age} days old ({indicators.updated}). Newer malicious sources are not recognised.")
        if age < 0:
            scan.note("Indicator data is dated in the future; check the system clock.")
        scan.note("No indicator match means only that nothing matched the local list, not that an item is safe.")
    if scan.acknowledged:
        scan.note(f"{scan.acknowledged} source or endpoint finding(s) are hidden because you accepted the unchanged items.")

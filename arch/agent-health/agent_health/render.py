"""Turn a report into terminal text or JSON."""

from __future__ import annotations

import datetime as dt
import json
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass

from . import __version__
from .audit import Report
from .env import Env
from .model import GLOBAL, SEVERITY_ORDER, Category, Finding, Overall, Severity
from .sanitize import clean

JSON_SCHEMA = 1
_COLORS = {Severity.PASS: "32", Severity.REVIEW: "33", Severity.CRITICAL: "31;1", Severity.UNKNOWN: "1", Severity.SKIPPED: "2"}
_OVERALL = {Overall.HEALTHY: ("Healthy", Severity.PASS), Overall.NEEDS_REVIEW: ("Needs review", Severity.REVIEW),
            Overall.CRITICAL: ("Critical", Severity.CRITICAL), Overall.INCOMPLETE: ("Incomplete", Severity.UNKNOWN)}
_ICONS = {Severity.PASS: ("✓", "+"), Severity.REVIEW: ("!", "!"), Severity.CRITICAL: ("✗", "x"),
          Severity.UNKNOWN: ("?", "?"), Severity.SKIPPED: ("–", "-")}
_COMPACT_GROUPS = 8


@dataclass
class Style:
    color: bool = False
    unicode: bool = True
    width: int = 80

    @property
    def rule(self) -> str:
        return ("─" if self.unicode else "-") * max(10, min(self.width - 4, 60))

    @property
    def separator(self) -> str:
        return " · " if self.unicode else " | "

    def paint(self, text: str, code: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.color else text

    def severity(self, text: str, severity: Severity) -> str:
        return self.paint(text, _COLORS[severity])

    def icon(self, severity: Severity) -> str:
        return self.severity(_ICONS[severity][0 if self.unicode else 1], severity)


def text_width(text: str) -> int:
    return sum(0 if unicodedata.combining(char) else 2 if unicodedata.east_asian_width(char) in "WF" else 1 for char in text)


def wrap(text: str, width: int) -> list[str]:
    """Wrap at spaces, and inside long words such as paths. Nothing is dropped."""
    lines, line = [], ""
    for word in text.split(" "):
        candidate = f"{line} {word}" if line else word
        if text_width(candidate) <= width:
            line = candidate
            continue
        if line:
            lines.append(line)
        line = ""
        for char in word:
            if text_width(line + char) > width:
                lines.append(line)
                line = ""
            line += char
    return lines + ([line] if line or not lines else [])


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def category_summary(report: Report, category: Category) -> str:
    status = report.category_status(category)
    items = report.scan.items.values()
    kinds = {Category.SKILLS: (("skill", "plugin"), "installed"), Category.MCP_ACP: (("mcp", "acp"), "configured"),
             Category.HOOKS: (("hook",), "configured")}
    parts = []
    if category in kinds:
        names, verb = kinds[category]
        found = len({(item.kind, item.path, item.id) for item in items if item.kind in names})
        if found:
            parts.append(f"{found} {verb}")
        elif status in (Severity.PASS, Severity.SKIPPED):
            return "None found"
    if status is Severity.SKIPPED and not parts:
        return "Nothing to check"
    for severity, label in ((Severity.CRITICAL, "critical"), (Severity.REVIEW, "to review"), (Severity.UNKNOWN, "not checked")):
        count = report.count(severity, category)
        if count:
            parts.append(f"{count} {label}")
    if status is Severity.PASS:
        baseline = any(report.scan.baselines.values())
        parts.append({Category.PERMISSIONS: "No risky configuration found",
                      Category.INSTRUCTIONS: "No changes" if baseline else "No findings",
                      Category.INTEGRITY: "Defined checks passed"}.get(category, "no findings" if parts else "No findings"))
    return ", ".join(parts)


def platform_name(env: Env) -> str:
    try:
        with open(env.system("/etc/os-release"), encoding="utf-8", errors="replace") as handle:
            for line in handle.read(16384).splitlines():
                if line.startswith("NAME="):
                    return clean(line[5:].strip().strip("\"'"), 40) or "Linux"
    except OSError:
        pass
    return "Linux"


def _baseline_text(report: Report) -> str:
    accepted = {scope: snapshot.accepted_at[:10] if snapshot else "not accepted" for scope, snapshot in report.scan.baselines.items()}
    if len(set(accepted.values())) == 1:
        value = next(iter(accepted.values()))
        return f"Accepted {value}" if value[0].isdigit() else "Not accepted yet"
    return ", ".join(f"{scope} {value}" for scope, value in accepted.items())


def render(report: Report, style: Style, *, detail: bool = False) -> str:
    scan = report.scan
    out: list[str] = [""]
    label, severity = _OVERALL[report.status]
    scope = "Global" + (f" + {scan.show(scan.project.root)}" if scan.project else "")
    out += ["  " + style.paint("Agent Health", "1"), "  " + style.rule]
    for name, value in (("Status", style.severity(label, severity)), ("Platform", platform_name(scan.env)),
                        ("Scope", scope), ("Baseline", _baseline_text(report))):
        if name == "Status":
            out.append(f"  {name:<10} {value}")
        else:
            out += _field(name, value, style)
    out.append("")
    counts = [("Passed", report.passed(), Severity.PASS), ("Review", report.count(Severity.REVIEW), Severity.REVIEW),
              ("Critical", report.count(Severity.CRITICAL), Severity.CRITICAL)]
    if report.count(Severity.UNKNOWN):
        counts.append(("Unknown", report.count(Severity.UNKNOWN), Severity.UNKNOWN))
    cells = [style.severity(f"{name} {count}", kind) if count else f"{name} {count}" for name, count, kind in counts]
    if style.width >= 54:
        out.append("  " + "    ".join(cells))
    else:
        out += ["  " + cell for cell in cells]
    out.append("")
    for category in Category:
        status = report.category_status(category)
        summary = category_summary(report, category)
        if style.width < 46:
            out += [f"  {style.icon(status)} {category.value}", *_hanging("", summary, style, 4)]
            continue
        lines = wrap(summary, style.width - 19)
        out.append(f"  {style.icon(status)} {category.value:<14} {lines[0]}")
        out += [" " * 19 + line for line in lines[1:]]

    if report.findings:
        out += ["", "  " + style.paint("Findings", "1"), "  " + style.rule]
        out += _detailed(report, style) if detail else _compact(report, style)
    if report.history is not None:
        out += _history(report, style)
    if detail:
        out += _coverage(report, style)
    notes = scan.notes
    if notes and detail:
        out += ["", "  " + style.paint("Limitations", "1"), "  " + style.rule]
        for note in notes:
            out += _hanging("- ", note, style)
    out.append("")
    footer = ["Read-only", "Offline", f"{report.seconds:.2f}s"]
    if scan.indicators.updated:
        footer.append(f"Indicators {scan.indicators.updated}")
    out += ["  " + style.paint(line, "2") for line in wrap(style.separator.join(footer), style.width - 2)]
    if not detail and (notes or report.findings):
        hint = f"Run with --detail for evidence, advice and {_plural(len(notes), 'limitation')}."
        out += ["  " + style.paint(line, "2") for line in wrap(hint, style.width - 2)]
    out.append("")
    return "\n".join(out)


def _field(name: str, value: str, style: Style) -> list[str]:
    lines = wrap(value, max(style.width - 13, 16))
    return [f"  {name:<10} {lines[0]}"] + [" " * 13 + line for line in lines[1:]]


def _hanging(prefix: str, text: str, style: Style, indent: int = 2) -> list[str]:
    lines = wrap(text, max(style.width - indent - len(prefix), 16))
    return [" " * indent + prefix + lines[0]] + [" " * (indent + len(prefix)) + line for line in lines[1:]]


def _tag(finding: Finding, style: Style) -> str:
    return style.severity(f"[{finding.severity.value}]", finding.severity)


def _heading(finding: Finding, style: Style, suffix: str = "") -> list[str]:
    offset = len(finding.severity.value) + 3
    lines = wrap(finding.title + suffix, max(style.width - 2 - offset, 16))
    return [f"  {_tag(finding, style)} {lines[0]}"] + [" " * (2 + offset) + line for line in lines[1:]]


def _where(finding: Finding) -> str:
    return " ".join(filter(None, (finding.path, f"({finding.setting})" if finding.setting else ""))) or finding.reason


def _compact(report: Report, style: Style) -> list[str]:
    groups: dict[tuple, list[Finding]] = {}
    for finding in report.findings:
        groups.setdefault((finding.severity, finding.title), []).append(finding)
    out: list[str] = []
    for index, group in enumerate(groups.values()):
        # Critical findings are never folded away.
        if index >= _COMPACT_GROUPS and group[0].severity is not Severity.CRITICAL:
            rest = [entry for entry in list(groups.values())[index:]]
            count = sum(len(entry) for entry in rest)
            out += ["", *_hanging("", f"{_plural(count, 'more finding')} in {_plural(len(rest), 'other group')}, listed by --detail", style)]
            break
        out += [""] if index else []
        out += _heading(group[0], style, f" ({len(group)})" if len(group) > 1 else "")
        limit = len(group) if group[0].severity is Severity.CRITICAL else 3 if len(group) == 3 else 2
        for finding in group[:limit]:
            out += _hanging("", _where(finding), style, 11)
        if len(group) > limit:
            out += _hanging("", f"and {len(group) - limit} more", style, 11)
    return out


def _detailed(report: Report, style: Style) -> list[str]:
    out: list[str] = []
    for index, finding in enumerate(report.findings):
        out += [""] if index else []
        out += _heading(finding, style)
        rows = [("Rule", f"{finding.rule_id} ({finding.category.value}, {finding.scope}{', ' + finding.product if finding.product else ''})"),
                ("Where", finding.path), ("Setting", finding.setting), ("Why", finding.reason),
                *[("Evidence" if number == 0 else "", line) for number, line in enumerate(finding.evidence)],
                ("Action", finding.recommendation)]
        for name, value in rows:
            if value:
                out += _hanging(f"{name:<9}", value, style, 4)
    return out


def _history(report: Report, style: Style) -> list[str]:
    history = report.history
    assert history is not None
    out = ["", "  " + style.paint("Skill installs in shell history", "1"), "  " + style.rule]
    if not history.files:
        return out + ["  No history file found"]
    out += _hanging("", f"{_plural(history.installs, 'install command')} in {', '.join(history.files)}", style)
    for source, entry in sorted(history.sources.items(), key=lambda pair: (not pair[1]["indicator"], pair[0])):
        state = {"confirmed": "KNOWN MALICIOUS", "reported": "reported"}.get(entry["indicator"], "not listed")
        out += _hanging("- ", f"{source} x{entry['count']} ({state})", style)
    if history.unrecognised:
        out.append(f"  - {history.unrecognised} from local paths or unrecognised sources")
    return out


def _coverage(report: Report, style: Style) -> list[str]:
    scan = report.scan
    files = sum(record.type == "file" for record in scan.files.values())
    out = ["", "  " + style.paint("Coverage", "1"), "  " + style.rule]
    out += _field("Products", ", ".join(report.detected) or "none detected", style)
    if report.skipped:
        out += _field("Skipped", ", ".join(report.skipped), style)
    out += _field("Files", f"{files} hashed or evaluated", style)
    out += _field("Indicators", f"{len(scan.indicators.entries)} entries, updated {scan.indicators.updated}"
                  if scan.indicators.loaded else "not available", style)
    return out


def to_json(report: Report) -> str:
    scan = report.scan
    project = scan.project

    def tallies(category: Category | None = None) -> dict:
        return {"passed": report.passed(category)} | {severity.value.lower(): report.count(severity, category)
                                                     for severity in sorted(SEVERITY_ORDER, key=lambda entry: entry.value)}

    document = {
        "schema_version": JSON_SCHEMA,
        "tool": {"name": "agent-health", "version": __version__},
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "duration_ms": round(report.seconds * 1000),
        "status": report.status.value,
        "exit_code": report.status.exit_code,
        "scope": {"global": True, "project": scan.show(project.root) if project else None},
        "summary": tallies(),
        "categories": [{"name": category.value, "status": "N/A" if report.category_status(category) is Severity.SKIPPED
                        else report.category_status(category).value, **tallies(category)} for category in Category],
        "findings": [{"rule_id": finding.rule_id, "severity": finding.severity.value, "category": finding.category.value,
                      "title": finding.title, "product": finding.product or None, "scope": finding.scope,
                      "path": finding.path or None, "setting": finding.setting or None, "reason": finding.reason,
                      "evidence": finding.evidence, "recommendation": finding.recommendation}
                     for finding in report.findings],
        "baseline": {scope: {"accepted_at": snapshot.accepted_at} if snapshot else None
                     for scope, snapshot in scan.baselines.items()},
        "indicators": {"updated": scan.indicators.updated or None, "entries": len(scan.indicators.entries)},
        "products": {"detected": report.detected, "skipped": report.skipped},
        "limitations": scan.notes,
    }
    if report.history is not None:
        history = report.history
        document["history"] = {"files": history.files, "install_commands": history.installs, "unrecognised": history.unrecognised,
                               "sources": [{"source": source, **entry, "indicator": entry["indicator"] or None}
                                           for source, entry in sorted(history.sources.items())]}
    return json.dumps(document, indent=2, ensure_ascii=True)


def render_snapshot(snapshots: Iterable, style: Style, show) -> str:
    out: list[str] = [""]
    for scope, path, snapshot, problem in snapshots:
        out += ["  " + style.paint(f"Baseline: {scope}", "1"), "  " + style.rule]
        out += _field("File", show(path), style)
        if problem:
            out += _field("State", f"damaged ({problem})", style) + [""]
            continue
        if snapshot is None:
            out += _field("State", "not accepted yet", style) + [""]
            continue
        if scope != GLOBAL:
            out += _field("Project", show(snapshot.root), style)
        out += _field("Accepted", snapshot.accepted_at, style)
        out += _field("Files", str(len(snapshot.files)), style)
        for item in sorted(snapshot.items.values(), key=lambda entry: (entry["kind"], entry["name"])):
            summary = f"  {item['summary']}" if item["summary"] else ""
            out += _hanging("- ", clean(f"{item['kind']:<11} {item['name']}{summary}", 300), style)
        out.append("")
    return "\n".join(out)

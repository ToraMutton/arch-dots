"""Scan state and the building blocks shared by all product modules."""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import heuristics as hx
from .baseline import Snapshot
from .config import Config
from .env import Env, Project
from .fsread import Reader, ReadProblem
from .indicators import Indicator, IndicatorSet, Source, normalise_source
from .model import GLOBAL, PROJECT, Category, Check, FileRecord, Finding, Item, Severity
from .parsers import PARSERS, ParseProblem, front_matter, parse_jsonc
from .rules import RULES
from .sanitize import clean, describe_argv, display_path, endpoint, redact

MAX_EVIDENCE = 8
_LOOPBACK = re.compile(r"(?:localhost|127(?:\.\d{1,3}){3}|::1|0\.0\.0\.0)\Z")
_SYSTEM_PREFIXES = ("/usr/", "/bin/", "/sbin/", "/lib", "/dev/", "/proc/", "/nix/")


def fingerprint(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=True, default=str)
    return hashlib.sha256(text.encode()).hexdigest()


def dig(data: Any, dotted: str, default: Any = None) -> Any:
    """Read a nested key without assuming that intermediate values are tables."""
    for part in dotted.split("."):
        if not isinstance(data, dict) or part not in data:
            return default
        data = data[part]
    return data


def table(data: Any, dotted: str) -> dict:
    value = dig(data, dotted, {})
    return value if isinstance(value, dict) else {}


def strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    return [entry for entry in value if isinstance(entry, str)] if isinstance(value, list) else []


class Scan:
    def __init__(self, env: Env, config: Config, indicators: IndicatorSet, project: Project | None,
                 baselines: dict[str, Snapshot | None], today: dt.date | None = None):
        self.env = env
        self.config = config
        self.indicators = indicators
        self.project = project
        self.baselines = baselines
        self.today = today or dt.date.today()
        roots = env.global_roots() + config.allowed_link_roots + ([project.root] if project else [])
        self.reader = Reader(env.home, roots, config.limits)
        self.scope = GLOBAL
        self.findings: list[Finding] = []
        self.checks: list[Check] = []
        self.notes: list[str] = []
        self.files: dict[tuple[str, str], FileRecord] = {}
        self.items: dict[tuple[str, str], Item] = {}
        self.sources: dict[str, dict[str, Source]] = {}  # lock directory -> skill name -> source
        self.failed: set[str] = set()
        self.acknowledged = 0
        self._stack: list[Check] = []
        self._data: dict[str, bytes | None] = {}
        self._scanned: set[tuple[str, str]] = set()
        self._trees: dict[str, Any] = {}

    # -- reporting -------------------------------------------------------------

    def show(self, path: str | os.PathLike[str]) -> str:
        return display_path(path, self.env.home)

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def report(self, rule_id: str, reason: str, *, path: Any = "", product: str = "", setting: str = "",
               evidence: list[str] | None = None, category: Category | None = None,
               severity: Severity | None = None, title: str = "", item: Item | None = None,
               until_accepted: bool = False) -> None:
        rule = RULES[rule_id]
        if until_accepted and item is not None and self.is_accepted(item):
            self.acknowledged += 1
            return
        evidence = evidence or []
        if len(evidence) > MAX_EVIDENCE:
            evidence = evidence[:MAX_EVIDENCE] + [f"and {len(evidence) - MAX_EVIDENCE} more"]
        finding = Finding(rule_id=rule_id, severity=severity or rule.severity, category=category or rule.category,
                          title=title or rule.title, reason=clean(reason, 400), recommendation=rule.recommendation,
                          product=product, scope=self.scope, path=self.show(path) if path else "",
                          setting=clean(setting, 120), evidence=evidence)
        if finding in self.findings:
            return
        self.findings.append(finding)
        for check in self._stack:
            check.findings.append(finding)

    @contextlib.contextmanager
    def check(self, category: Category, name: str) -> Iterator[None]:
        """Count a unit of work; an exception inside it becomes an UNKNOWN finding."""
        unit = Check(category, name)
        self.checks.append(unit)
        self._stack.append(unit)
        try:
            yield
        except ReadProblem as problem:
            self.problem(problem, "", category=category)
        except Exception as error:  # noqa: BLE001 - an unfinished check must never look like a pass
            # The message is dropped because it may quote file contents.
            self.report("RUN-ERROR", f"{name}: {type(error).__name__}", category=category)
        finally:
            self._stack.pop()

    def problem(self, problem: ReadProblem, path: Any, *, product: str = "", category: Category | None = None) -> None:
        if path:
            self.failed.add(str(path))
        self.report(problem.rule_id, str(problem), path="" if problem.once else path, product=product, category=category)

    def is_accepted(self, item: Item) -> bool:
        baseline = self.baselines.get(item.scope)
        known = baseline.items.get(item.id) if baseline else None
        return known is not None and known["fingerprint"] == item.fingerprint

    # -- files -----------------------------------------------------------------

    def track(self, record: FileRecord, category: Category, product: str, owner: str = "") -> None:
        record.category, record.product, record.scope, record.owner_item = category, product, self.scope, owner
        self.files.setdefault((self.scope, record.path), record)
        if record.type != "file":
            return
        if record.uid not in (0, self.env.uid):
            self.report("INT-OWNER", f"owner uid is {record.uid}", path=record.path, product=product)
        shared_group = record.mode & stat.S_IWGRP and record.gid != self.env.gid
        if record.mode & stat.S_IWOTH or shared_group:
            self.report("INT-WRITABLE", f"mode is {record.mode:04o}", path=record.path, product=product)
        hit = self.indicators.file(record.sha256)
        if hit:
            self.report("IOC-FILE" if hit.confirmed else "IOC-REPORTED", hit.description, path=record.path,
                        product=product, category=category,
                        evidence=[f"SHA-256 {record.sha256}", "Source: " + self.indicators.cite(hit)])

    def exists(self, path: Path, product: str = "", category: Category | None = None) -> bool:
        try:
            return self.reader.lstat(path) is not None
        except ReadProblem as problem:
            self.problem(problem, path, product=product, category=category)
            return False

    def file(self, path: Path, category: Category, product: str, owner: str = "") -> bytes | None:
        """Track one file. None means absent or already reported as a problem."""
        key = str(path)
        if (self.scope, key) in self.files and key in self._data:
            return self._data[key]
        try:
            info = self.reader.lstat(path)
            if info is None:
                return None
            real = path
            if stat.S_ISLNK(info.st_mode):
                self.track(self.reader.link_record(path, info), category, product, owner)
                real = self.reader.resolve(path)
            record, data = self.reader.load(real)
        except ReadProblem as problem:
            self.problem(problem, path, product=product, category=category)
            return None
        self.track(record, category, product, owner)
        if data is None:
            self.report("INT-LIMIT", f"file is larger than {self.reader.limits.max_text_bytes} bytes and was only hashed",
                        path=path, product=product, category=category)
        self._data[key] = self._data[str(real)] = data
        return data

    def config_file(self, path: Path, fmt: str, product: str, *, track: bool = True) -> dict | None:
        """Parse a configuration file as data. None means there is nothing to evaluate."""
        if track:
            data = self.file(path, Category.INTEGRITY, product)
        else:
            # For files the product rewrites constantly: evaluate, but do not compare hashes.
            try:
                if self.reader.lstat(path) is None:
                    return None
                record, data = self.reader.load(path)
                record.sha256 = ""
                self.track(record, Category.INTEGRITY, product)
            except ReadProblem as problem:
                self.problem(problem, path, product=product)
                return None
        if data is None:
            return None
        try:
            return PARSERS[fmt](data)
        except ParseProblem as error:
            reason = str(error)
            if fmt == "json":
                with contextlib.suppress(ParseProblem):
                    parse_jsonc(data)
                    reason = "comments or trailing commas are not valid here, so the product may ignore the file"
            self.failed.add(str(path))
            self.report("INT-PARSE", reason, path=path, product=product)
            return None

    def listdir(self, path: Path, product: str, category: Category) -> list[str]:
        if not self.exists(path, product, category):
            return []
        try:
            return self.reader.listdir(path)
        except ReadProblem as problem:
            self.problem(problem, path, product=product, category=category)
            return []

    def glob(self, directory: Path, suffix: str, product: str, category: Category, depth: int = 4) -> list[Path]:
        """Files with a suffix below a known directory; depth 0 ignores subdirectories.

        Linked directories are not entered.
        """
        found: list[Path] = []
        for name in self.listdir(directory, product, category):
            path = directory / name
            try:
                info = self.reader.lstat(path)
            except ReadProblem as problem:
                self.problem(problem, path, product=product, category=category)
                continue
            if info is None:
                continue
            if stat.S_ISDIR(info.st_mode):
                if depth > 1:
                    found += self.glob(path, suffix, product, category, depth - 1)
                elif depth == 1:
                    self.report("INT-LIMIT", "directory is nested too deeply", path=path, product=product, category=category)
            elif stat.S_ISLNK(info.st_mode) and not name.endswith(suffix):
                if depth and os.path.isdir(path):
                    self.report("INT-OUTSIDE", "a linked directory was not followed", path=path, product=product,
                                category=category, title="Linked directory was not inspected")
            elif name.endswith(suffix):
                found.append(path)
        return found

    # -- text ------------------------------------------------------------------

    def text_findings(self, texts: list[tuple[str, str, bool]], *, path: Any, product: str, category: Category,
                      item: Item | None = None) -> None:
        """Run the heuristics over (label, text, is_code) and report one finding per rule."""
        hits: dict[str, list[str]] = {}
        mentions: dict[Indicator, list[str]] = {}
        for label, text, code in texts:
            prefix = label + ":" if label else "line "
            for hit in hx.scan_text(text, code=code):
                hits.setdefault(hit.rule_id, []).append(f"{clean(prefix, 100)}{hit.line}: {redact(hit.excerpt, 90)}")
            for indicator, offset in self.indicators.mentions(text):
                mentions.setdefault(indicator, []).append(f"{clean(prefix, 100)}{hx.line_of(text, offset)}")
        for rule_id, evidence in hits.items():
            self.report(rule_id, "Pattern match only; the intent of the text was not determined.", path=path,
                        product=product, category=category, evidence=evidence, item=item)
        for indicator, places in mentions.items():
            self.report("IOC-MENTION", indicator.description, path=path, product=product, category=category,
                        evidence=[f"{indicator.value} at {place}" for place in places] +
                                 ["Source: " + self.indicators.cite(indicator)])

    def prompt_file(self, path: Path, product: str, *, category: Category = Category.INSTRUCTIONS,
                    shell: re.Pattern[str] | None = None) -> str | None:
        """Track and check a file whose text ends up in an agent's context."""
        data = self.file(path, category, product)
        if data is None:
            return None
        text = data.decode("utf-8", "replace")
        if (self.scope, str(path)) in self._scanned:
            return text
        self._scanned.add((self.scope, str(path)))
        with self.check(category, self.show(path)):
            self.text_findings([("", text, False)], path=path, product=product, category=category)
            match = shell.search(text) if shell else None
            if match:
                self.report("INS-SHELL", "The command runs when the prompt is used.", path=path, product=product,
                            category=category, evidence=[f"line {hx.line_of(text, match.start())}: {redact(match[0], 90)}"])
            self.front_matter_findings(front_matter(text), path, product, category)
        return text

    def front_matter_findings(self, fields: dict[str, str], path: Path, product: str, category: Category) -> None:
        tools = fields.get("allowed-tools", "")
        broad = re.findall(r"\bBash(?:\(\s{0,4}(?:\*|:\*)?\s{0,4}\)|\((?:node|python3?|npx|bunx|uvx|sh|bash|zsh|curl|wget|sudo|eval)\b[^)\n]{0,80}\)|(?![\w(]))", tools)
        if broad:
            self.report("SKL-TOOLS", "These tools run without asking once the prompt is active.", path=path,
                        product=product, category=category, setting="allowed-tools",
                        evidence=[clean(rule, 80) for rule in broad])
        if fields.get("hooks", "").strip():
            self.report("SKL-HOOKS", "The front matter registers hooks.", path=path, product=product, setting="hooks")
        mode = fields.get("permissionmode", "").strip(" \"'")
        if mode in ("bypassPermissions", "acceptEdits", "auto"):
            self.report("PRM-AUTO-APPROVE", f"The agent definition requests {mode}.", path=path, product=product,
                        setting="permissionMode")
        if fields.get("mcpservers", "").strip():
            self.report("MCP-SCRIPT", "The front matter declares its own MCP servers, which are not evaluated.",
                        path=path, product=product, setting="mcpServers", title="Agent definition declares MCP servers")

    # -- items -----------------------------------------------------------------

    def item(self, kind: str, category: Category, name: str, product: str, path: Any, value: Any, summary: str = "") -> Item:
        entry = Item(id=f"{kind}:{product}:{path}:{name}", kind=kind, category=category, name=clean(name, 80),
                     product=product, scope=self.scope, path=str(path), fingerprint=fingerprint(value),
                     summary=clean(summary, 160))
        self.items[self.scope, entry.id] = entry
        return entry

    def known_source(self, text: str, *, path: Any, product: str, category: Category, setting: str = "") -> None:
        """Check a value that is actually used as an origin, not merely mentioned."""
        hits = dict(self.indicators.mentions(text))
        direct = self.indicators.source(normalise_source(text))
        if direct:
            hits.setdefault(direct, 0)
        for indicator in hits:
            self.report("IOC-ENDPOINT" if indicator.confirmed else "IOC-REPORTED", indicator.description, path=path,
                        product=product, category=category, setting=setting,
                        evidence=[indicator.value, "Source: " + self.indicators.cite(indicator)])

    def server(self, name: str, raw: Any, product: str, path: Path, *, kind: str = "mcp", base: Path | None = None,
               setting: str = "") -> None:
        """Evaluate an MCP server or ACP agent definition without contacting or starting it."""
        category = Category.MCP_ACP
        label = f"{setting or kind}.{name}"
        with self.check(category, f"{product} {label}"):
            if not isinstance(raw, dict):
                self.report("INT-PARSE", "the server definition is not an object", path=path, product=product,
                            category=category, setting=label)
                return
            command = raw.get("command")
            if isinstance(command, dict):  # older Zed form: {"path": ..., "args": [...]}
                argv = strings(command.get("path")) + strings(command.get("args"))
            elif isinstance(command, list):
                argv = strings(command)
            else:
                argv = strings(command) + strings(raw.get("args"))
            urls = [raw[key] for key in ("url", "httpUrl", "serverUrl", "tcp") if isinstance(raw.get(key), str)]
            summary = describe_argv(argv) if argv else ", ".join(endpoint(url) for url in urls) or str(raw.get("type", "unspecified"))
            entry = self.item(kind, category, name, product, path, raw, summary)
            for url in urls:
                self.remote(url, entry, label)
            if argv:
                self.known_source(" ".join(argv), path=path, product=product, category=category, setting=label)
                package = hx.unpinned_package(argv)
                if package:
                    self.report("MCP-UNPINNED", "The newest published version runs each time the server starts.",
                                path=path, product=product, setting=label, evidence=[redact(package, 80)])
                script = hx.local_script(argv)
                if script:
                    self.report("MCP-SCRIPT", f"The definition starts a local {script}.", path=path, product=product,
                                setting=label, evidence=[summary], item=entry, until_accepted=True)
                self.command_findings(" ".join(argv), entry, label, network=False)
                self.command_files(argv, base or self.env.home, product, category)
            for key in ("headersHelper", "http_headers_helper"):
                if isinstance(raw.get(key), str):
                    self.command(f"{label}.{key}", raw[key], product, path, base=base)
            if not argv and not urls and raw.get("type") not in ("registry", "extension", "sdk") and "settings" not in raw \
                    and raw.get("source") != "extension":
                self.report("INT-PARSE", "neither a command nor a URL is defined", path=path, product=product,
                            category=category, setting=label)

    def remote(self, url: str, entry: Item, setting: str, *, rule: str = "MCP-REMOTE") -> None:
        shown = endpoint(url)
        host = shown.split("://", 1)[-1].rsplit(":", 1)[0].strip("[]")
        common = dict(path=entry.path, product=entry.product, setting=setting, category=entry.category)
        self.known_source(url, **common)
        if _LOOPBACK.match(host):
            return
        if shown.startswith(("http://", "ws://")):
            self.report("MCP-PLAINTEXT", "Traffic, including credentials, can be read or altered in transit.",
                        evidence=[shown], **common)
        self.report(rule, "Data is exchanged with this host.", evidence=[shown], item=entry, until_accepted=True, **common)

    def command(self, event: str, command: str, product: str, path: Path, *, base: Path | None = None,
                raw: Any = None) -> None:
        """Evaluate a command that a product runs on its own (hook, helper, status line)."""
        with self.check(Category.HOOKS, f"{product} {event}"):
            argv = hx.split_command(command)
            entry = self.item("hook", Category.HOOKS, event, product, path, raw if raw is not None else command,
                              describe_argv(argv))
            self.known_source(command, path=path, product=product, category=Category.HOOKS, setting=event)
            self.command_findings(command, entry, event)
            self.command_files(argv, base or self.env.home, product, Category.HOOKS)

    def command_findings(self, command: str, entry: Item, setting: str, *, network: bool = True) -> None:
        grouped: dict[str, list[str]] = {}
        for rule_id, reason in hx.command_hits(command):
            if network or rule_id != "CMD-NETWORK":
                grouped.setdefault(rule_id, []).append(redact(reason, 120))
        for rule_id, evidence in grouped.items():
            self.report(rule_id, "The command runs without a separate confirmation.", path=entry.path,
                        product=entry.product, setting=setting, evidence=evidence, category=entry.category)

    def command_files(self, argv: list[str], base: Path, product: str, category: Category) -> None:
        """Track scripts named on a command line when they live in an audited directory."""
        home, project = str(self.env.home), str(self.project.root if self.project else base)
        for word in argv[:40]:
            for token in re.split(r"[\s;|&()<>\"'`=]+", word):
                for name, value in (("HOME", home), ("CLAUDE_PROJECT_DIR", project), ("CLAUDE_PLUGIN_ROOT", str(base)),
                                    ("GEMINI_PROJECT_DIR", project), ("extensionPath", str(base))):
                    token = token.replace("${" + name + "}", value).replace("$" + name, value)
                token = home + token[1:] if token.startswith("~/") else token
                if "/" not in token or "://" in token or "$" in token or token.startswith(_SYSTEM_PREFIXES):
                    continue
                path = Path(os.path.normpath(base / token))
                if (self.scope, str(path)) in self.files:
                    continue
                try:
                    info = self.reader.lstat(path)
                    if info is None or stat.S_ISDIR(info.st_mode):
                        continue
                    self.reader.resolve(path)
                except ReadProblem as problem:
                    if problem.rule_id == "INT-OUTSIDE":
                        self.note(f"{self.show(path)} is started automatically but lies outside the audited "
                                  "directories, so its contents and later changes are not checked.")
                    else:
                        self.problem(problem, path, product=product, category=category)
                    continue
                data = self.file(path, category, product)
                if data is not None and not hx.is_binary(data):
                    self.text_findings([("", data.decode("utf-8", "replace"), True)], path=path, product=product,
                                       category=category)

    def hook_groups(self, hooks: Any, product: str, path: Path, *, base: Path | None = None, setting: str = "hooks") -> None:
        """Evaluate the event -> matcher group -> handler structure used by Claude, Codex and Gemini."""
        if hooks is None:
            return
        if not isinstance(hooks, dict):
            self.report("INT-PARSE", "hooks is not an object", path=path, product=product, category=Category.HOOKS, setting=setting)
            return
        for event, groups in hooks.items():
            if not isinstance(groups, list):
                if event not in ("state", "managed_dir", "windows_managed_dir", "enabled", "disabled", "notifications"):
                    self.report("INT-PARSE", "the event does not contain a list of hook groups", path=path,
                                product=product, category=Category.HOOKS, setting=f"{setting}.{event}")
                continue
            for number, group in enumerate(groups):
                handlers = group.get("hooks") if isinstance(group, dict) else None
                if not isinstance(handlers, list):
                    self.report("INT-PARSE", "the hook group has no handler list", path=path, product=product,
                                category=Category.HOOKS, setting=f"{setting}.{event}[{number}]")
                    continue
                for index, handler in enumerate(handlers):
                    label = f"{setting}.{event}[{number}].hooks[{index}]"
                    self.handler(label, handler, [group.get("matcher"), handler], product, path, base)

    def handler(self, label: str, handler: Any, raw: Any, product: str, path: Path, base: Path | None) -> None:
        kind = handler.get("type") if isinstance(handler, dict) else None
        if kind == "command" and isinstance(handler.get("command"), str):
            command = " ".join([handler["command"], *strings(handler.get("args"))])
            self.command(label, command, product, path, base=base, raw=raw)
        elif kind == "http" and isinstance(handler.get("url"), str):
            with self.check(Category.HOOKS, f"{product} {label}"):
                entry = self.item("hook", Category.HOOKS, label, product, path, raw, endpoint(handler["url"]))
                self.remote(handler["url"], entry, label, rule="HOK-HTTP")
        elif kind in ("prompt", "agent", "mcp_tool"):
            with self.check(Category.HOOKS, f"{product} {label}"):
                self.item("hook", Category.HOOKS, label, product, path, raw, f"{kind} handler")
                text = handler.get("prompt")
                if isinstance(text, str):
                    self.text_findings([("", text, False)], path=path, product=product, category=Category.HOOKS)
        else:
            self.report("INT-PARSE", "unsupported or incomplete hook handler", path=path, product=product,
                        category=Category.HOOKS, setting=label)

    def permissions(self, product: str, path: Path, value: Any) -> None:
        """Remember the permission-related part of a file so changes to it stand out."""
        if value:
            self.item("permissions", Category.PERMISSIONS, "permission settings", product, path, value)


__all__ = ["GLOBAL", "PROJECT", "Scan", "dig", "fingerprint", "strings", "table"]

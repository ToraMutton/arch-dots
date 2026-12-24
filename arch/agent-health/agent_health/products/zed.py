"""Zed. Based on zed.dev/docs (agent settings, tool permissions, sandboxing, external agents, MCP, worktree trust)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..env import Project
from ..model import Category
from ..sanitize import clean, redact
from ..scan import Scan, dig, strings, table

ID, LABEL = "zed", "Zed"

ACTIONS = {"confirm", "allow", "deny"}
_MATCH_ALL = {"", ".", ".*", ".+", "^", "^.*", "^.*$", "^.+$"}
# Zed uses the first of these that exists in a project.
PROJECT_RULES = (".rules", ".cursorrules", ".windsurfrules", ".clinerules", ".github/copilot-instructions.md", "AGENT.md",
                 "AGENTS.md", "CLAUDE.md", "GEMINI.md")


def collect_global(scan: Scan) -> None:
    path = scan.env.zed / "settings.json"
    data = scan.config_file(path, "jsonc", ID)
    if data is not None:
        _file(scan, path, data, scan.env.home)
    _tasks(scan, scan.env.zed / "tasks.json", scan.env.home)
    scan.prompt_file(scan.env.zed / "AGENTS.md", ID)


def collect_project(scan: Scan, project: Project) -> None:
    for directory in project.chain():
        path = directory / ".zed/settings.json"
        data = scan.config_file(path, "jsonc", ID)
        if data is not None:
            _file(scan, path, data, directory, project=True)
        _tasks(scan, directory / ".zed/tasks.json", directory)
    for name in PROJECT_RULES:
        if scan.exists(project.root / name, ID):
            scan.prompt_file(project.root / name, ID)
            break


def _file(scan: Scan, path: Path, data: dict, base: Path, *, project: bool = False) -> None:
    common = dict(path=path, product=ID)
    agent = table(data, "agent")
    scan.permissions(ID, path, {key: value for key, value in (
        ("tool_permissions", agent.get("tool_permissions")), ("sandbox_permissions", agent.get("sandbox_permissions")),
        ("always_allow_tool_actions", agent.get("always_allow_tool_actions")),
        ("trust_all_worktrees", dig(data, "session.trust_all_worktrees"))) if value is not None})
    with scan.check(Category.PERMISSIONS, f"{LABEL} {scan.show(path)}"):
        _permissions(scan, data, project, common)
    for name, server in table(data, "context_servers").items():
        scan.server(name, server, ID, path, base=base, setting="context_servers")
    agents = table(data, "agent_servers")
    for name, server in agents.items():
        if isinstance(server, dict) and "command" not in server:
            # Registry agents and per-agent overrides carry no command of their own.
            server = {"type": "registry", **server}
        scan.server(name, server, ID, path, kind="acp", base=base, setting="agent_servers")
        mode = dig(server, "default_mode")
        if isinstance(mode, str) and mode.lower().replace("-", "").replace("_", "") in ("bypasspermissions", "yolo", "fullaccess", "acceptedits"):
            scan.report("PRM-AUTO-APPROVE", "The external agent starts in a mode that skips approvals.",
                        setting=f"agent_servers.{name}.default_mode", evidence=[clean(mode, 40)], **common)
    if agents:
        scan.note("Zed's sandbox and tool permissions cover Zed Agent only. External (ACP) agents run as separate "
                  "processes with their own settings, so they are not assumed to be sandboxed.")


def _permissions(scan: Scan, data: dict, project: bool, common: dict[str, Any]) -> None:
    permissions, sandbox = table(data, "agent.tool_permissions"), table(data, "agent.sandbox_permissions")
    default = permissions.get("default")
    legacy = dig(data, "agent.always_allow_tool_actions") is True and default is None
    tools = table(permissions, "tools")
    for label, value in [("default", default)] + [(f"tools.{name}.default", dig(tool, "default")) for name, tool in tools.items()]:
        if value is not None and value not in ACTIONS:
            scan.report("PRM-UNRECOGNISED", "Undocumented value.", setting=f"agent.tool_permissions.{label}", evidence=[redact(value, 60)], **common)
    terminal = table(tools, "terminal")
    # Any stricter terminal rule means commands are not approved unconditionally.
    open_terminal = terminal.get("default", "allow" if default == "allow" or legacy else "confirm") == "allow" \
        and not terminal.get("always_confirm") and not terminal.get("always_deny")
    unsandboxed = sandbox.get("allow_unsandboxed") is True
    reported = False
    if default == "allow" and unsandboxed and open_terminal and not project:
        scan.report("PRM-UNRESTRICTED", "Zed Agent approves every tool call and terminal commands are not sandboxed.",
                    setting="agent.tool_permissions + agent.sandbox_permissions",
                    evidence=["agent.tool_permissions.default = allow", "agent.sandbox_permissions.allow_unsandboxed = true"], **common)
        reported = True
    elif default == "allow" or legacy:
        key = "always_allow_tool_actions" if legacy else "tool_permissions.default"
        scan.report("PRM-AUTO-APPROVE", "Zed Agent tools run without asking unless a specific rule says otherwise.",
                    setting=f"agent.{key}", **common)
    elif terminal.get("default") == "allow":
        scan.report("PRM-AUTO-APPROVE", "Terminal commands run without asking.", setting="agent.tool_permissions.tools.terminal.default", **common)
    if unsandboxed and not reported:
        scan.report("PRM-NO-SANDBOX", "Terminal commands of Zed Agent run without isolation.",
                    setting="agent.sandbox_permissions.allow_unsandboxed", **common)
    if sandbox.get("allow_fs_write_all") is True:
        scan.report("PRM-NO-SANDBOX", "Sandboxed commands can write almost everywhere.", setting="agent.sandbox_permissions.allow_fs_write_all", **common)
    if sandbox.get("allow_all_hosts") is True or "*" in strings(sandbox.get("network_hosts")):
        scan.report("PRM-NETWORK", "Sandboxed tools can reach every host.", setting="agent.sandbox_permissions", **common)
    wide = [entry for entry in strings(sandbox.get("write_paths")) if entry.rstrip("/") in ("", "~", str(scan.env.home), "/home", "/etc")]
    if wide:
        scan.report("PRM-BROAD-RULE", "The sandbox may write to a very large directory.", setting="agent.sandbox_permissions.write_paths",
                    evidence=[scan.show(entry) for entry in wide], **common)
    for name, tool in tools.items():
        patterns = dig(tool, "always_allow")
        for entry in patterns if isinstance(patterns, list) else []:
            pattern = dig(entry, "pattern")
            if isinstance(pattern, str) and pattern.strip() in _MATCH_ALL:
                scan.report("PRM-BROAD-RULE", "The pattern matches every input.", setting=f"agent.tool_permissions.tools.{name}.always_allow",
                            evidence=[redact(pattern or "(empty pattern)", 60)], **common)
    if dig(data, "session.trust_all_worktrees") is True:
        scan.report("PRM-TRUST", "Every opened project may start its own language and MCP servers.", setting="session.trust_all_worktrees", **common)
    if project and (permissions or sandbox):
        scan.note("Zed applies project settings only after the worktree is trusted.")


def _tasks(scan: Scan, path: Path, base: Path) -> None:
    """tasks.json is a JSONC array; only tasks with automatic hooks run on their own."""
    from ..parsers import ParseProblem, parse_jsonc
    raw = scan.file(path, Category.HOOKS, ID)
    if raw is None:
        return
    with scan.check(Category.HOOKS, f"{LABEL} {scan.show(path)}"):
        try:
            # The shared parser expects an object, so wrap the array.
            tasks = parse_jsonc(b'{"tasks":' + (raw.removeprefix(b"\xef\xbb\xbf") if raw.strip() else b"[]") + b"\n}").get("tasks")
        except ParseProblem as error:
            scan.report("INT-PARSE", str(error), path=path, product=ID, category=Category.HOOKS)
            return
        if not isinstance(tasks, list):
            scan.report("INT-PARSE", "top level is not an array", path=path, product=ID, category=Category.HOOKS)
            return
        for number, task in enumerate(tasks):
            if isinstance(task, dict) and task.get("hooks") and isinstance(task.get("command"), str):
                command = " ".join([task["command"], *strings(task.get("args"))])
                scan.command(f"tasks[{number}]", command, ID, path, base=base, raw=task)

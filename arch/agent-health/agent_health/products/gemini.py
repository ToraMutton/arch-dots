"""Gemini CLI. Based on geminicli.com/docs (configuration, policy engine, hooks, MCP, extensions, trusted folders)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from ..env import Project
from ..heuristics import GEMINI_SHELL
from ..indicators import normalise_source
from ..model import Category
from ..sanitize import clean, redact
from ..scan import Scan, dig, strings, table
from ..trees import collect_plugin, collect_skills

ID, LABEL = "gemini", "Gemini CLI"

MODES = {"default", "auto_edit", "plan"}
_SHELL_TOOLS = {"*", "run_shell_command", "ShellTool"}
_SHELLS = {"sh", "bash", "zsh", "env", "sudo", "python", "python3", "node", "npx", "uvx", "curl", "wget", "rm", "eval"}


def _system_file(scan: Scan, variable: str, name: str) -> Path:
    value = scan.env.vars.get(variable, "")
    return Path(value) if os.path.isabs(value) else scan.env.system("/etc/gemini-cli") / name


def collect_global(scan: Scan) -> None:
    env, base = scan.env, scan.env.gemini
    settings: dict[str, Any] = {}
    seen = False
    # Lowest precedence first; system settings override user settings.
    for path in (_system_file(scan, "GEMINI_CLI_SYSTEM_DEFAULTS_PATH", "system-defaults.json"), base / "settings.json",
                 _system_file(scan, "GEMINI_CLI_SYSTEM_SETTINGS_PATH", "settings.json")):
        data = scan.config_file(path, "jsonc", ID)
        if data is not None:
            seen = True
            _file(scan, path, data, env.home)
            for key in ("tools.sandbox", "context.fileName"):
                if dig(data, key) is not None:
                    settings[key] = dig(data, key)
    for directory in (base / "policies", env.system("/etc/gemini-cli/policies")):
        _policies(scan, directory, settings.get("tools.sandbox"))

    trust = Path(env.vars.get("GEMINI_CLI_TRUSTED_FOLDERS_PATH") or base / "trustedFolders.json")
    folders = scan.config_file(trust, "json", ID)
    if folders:
        with scan.check(Category.PERMISSIONS, f"{LABEL} trusted folders"):
            home = str(env.home)
            wide = [f"{scan.show(key)}: {clean(value, 30)}" for key, value in folders.items()
                    if os.path.normpath(key) in ("/", home, "/home", "/tmp") and "NOT" not in str(value).upper()]
            if wide:
                scan.report("PRM-TRUST", "Trust is stored for a very large directory.", path=trust, product=ID, evidence=wide)

    collect_skills(scan, base / "skills", ID)
    for name in _context_names(settings):
        scan.prompt_file(base / name, ID)
    _prompts(scan, base)
    _extensions(scan, base / "extensions")
    if seen:
        scan.note("Gemini CLI: yolo mode, --sandbox and GEMINI_SANDBOX are set per session or in .env files. "
                  ".env files can hold secrets and are never read.")
        scan.note("Gemini CLI: the documentation disagrees on whether folder trust is enabled by default, so an unset "
                  "security.folderTrust.enabled is not judged.")


def collect_project(scan: Scan, project: Project) -> None:
    for directory in project.chain():
        path = directory / ".gemini/settings.json"
        data = scan.config_file(path, "jsonc", ID)
        if data is not None:
            _file(scan, path, data, directory, project=True)
        collect_skills(scan, directory / ".gemini/skills", ID)
        _prompts(scan, directory / ".gemini")
        for name in _context_names({"context.fileName": dig(data, "context.fileName")}):
            scan.prompt_file(directory / name, ID)
    if scan.exists(project.root / ".gemini/policies", ID):
        scan.note("Gemini CLI: workspace policies are documented as not functional yet and were not evaluated.")


def _context_names(settings: dict) -> list[str]:
    names = strings(settings.get("context.fileName")) or ["GEMINI.md"]
    return [name for name in names[:20] if name and ".." not in name.split("/") and not name.startswith("/")]


def _file(scan: Scan, path: Path, data: dict, base: Path, *, project: bool = False) -> None:
    common = dict(path=path, product=ID)
    scan.permissions(ID, path, {key: value for key, value in (
        ("approval", dig(data, "general.defaultApprovalMode")), ("security", {**table(data, "security"), "auth": None}),
        ("sandbox", dig(data, "tools.sandbox")), ("sandboxNetwork", dig(data, "tools.sandboxNetworkAccess")),
        ("sandboxPaths", dig(data, "tools.sandboxAllowedPaths")), ("allowed", dig(data, "tools.allowed")),
        ("hooksConfig", data.get("hooksConfig")), ("mcp", data.get("mcp"))) if value not in (None, {"auth": None})})
    with scan.check(Category.PERMISSIONS, f"{LABEL} {scan.show(path)}"):
        mode = dig(data, "general.defaultApprovalMode")
        if mode == "auto_edit":
            scan.report("PRM-AUTO-APPROVE", "File edits run without asking.", setting="general.defaultApprovalMode",
                        evidence=["general.defaultApprovalMode = auto_edit"], **common)
        elif mode is not None and mode not in MODES:
            scan.report("PRM-UNRECOGNISED", "Undocumented value.", setting="general.defaultApprovalMode", evidence=[redact(mode, 60)], **common)
        if dig(data, "tools.sandbox") is False:
            scan.report("PRM-NO-SANDBOX", "Tools run without isolation.", setting="tools.sandbox", **common)
        if dig(data, "tools.sandboxNetworkAccess") is True:
            scan.report("PRM-NETWORK", "Sandboxed tools can use the network.", setting="tools.sandboxNetworkAccess", **common)
        home = str(scan.env.home)
        wide = [entry for entry in strings(dig(data, "tools.sandboxAllowedPaths"))
                if os.path.normpath(entry.replace("~", home, 1)) in ("/", home, "/home", "/etc")]
        if wide:
            scan.report("PRM-BROAD-RULE", "The sandbox exposes a very large directory.", setting="tools.sandboxAllowedPaths",
                        evidence=[scan.show(entry) for entry in wide], **common)
        broad = [entry for entry in strings(dig(data, "tools.allowed")) if _broad_tool(entry)]
        if broad:
            scan.report("PRM-BROAD-RULE", "These tools skip confirmation.", setting="tools.allowed",
                        evidence=[redact(entry, 80) for entry in broad], **common)
        if dig(data, "security.folderTrust.enabled") is False:
            scan.report("PRM-TRUST", "Project settings, hooks and MCP servers load from any folder.",
                        setting="security.folderTrust.enabled", **common)
    for name, server in table(data, "mcpServers").items():
        scan.server(name, server, ID, path, base=base, setting="mcpServers")
        if dig(server, "trust") is True:
            scan.report("MCP-TRUSTED", "trust = true skips every confirmation for this server.", setting=f"mcpServers.{name}.trust", **common)
    scan.hook_groups(data.get("hooks"), ID, path, base=base)
    for key in ("tools.discoveryCommand", "tools.callCommand", "mcp.serverCommand"):
        if isinstance(dig(data, key), str):
            scan.command(key, dig(data, key), ID, path, base=base)
    if project and dig(data, "general.defaultApprovalMode") == "auto_edit":
        scan.note("Gemini CLI applies project settings only in trusted folders when folder trust is enabled.")


def _broad_tool(entry: str) -> bool:
    name, _, argument = entry.partition("(")
    argument = argument.rstrip(")").strip()
    return name.strip() in _SHELL_TOOLS and (argument in ("", "*") or argument.split()[0] in _SHELLS and len(argument.split()) == 1)


def _policies(scan: Scan, directory: Path, sandbox: Any, *, extension: bool = False) -> None:
    for path in scan.glob(directory, ".toml", ID, Category.PERMISSIONS, 0):
        data = scan.config_file(path, "toml", ID)
        if data is None:
            continue
        with scan.check(Category.PERMISSIONS, f"{LABEL} {scan.show(path)}"):
            rules = data.get("rule", [])
            if not isinstance(rules, list):
                scan.report("INT-PARSE", "rule is not an array of tables", path=path, product=ID, category=Category.PERMISSIONS)
                continue
            for number, rule in enumerate(rules):
                if not isinstance(rule, dict) or rule.get("decision") not in ("allow", "deny", "ask_user"):
                    scan.report("PRM-UNRECOGNISED", "The rule has no documented decision.", path=path, product=ID, setting=f"rule[{number}]")
                    continue
                if rule["decision"] != "allow" or extension:
                    continue  # allow rules from extensions are ignored by Gemini CLI
                _policy_rule(scan, path, number, rule, sandbox)


def _policy_rule(scan: Scan, path: Path, number: int, rule: dict, sandbox: Any) -> None:
    common = dict(path=path, product=ID, setting=f"rule[{number}]")
    tools = strings(rule.get("toolName"))
    prefixes = strings(rule.get("commandPrefix"))
    regex = rule.get("commandRegex")
    narrowed = any(key in rule for key in ("argsPattern", "mcpName", "subagent", "toolAnnotations"))
    everything = "*" in tools or not tools and not prefixes and regex is None
    any_command = everything or "run_shell_command" in tools and not prefixes and regex is None
    if any_command and not narrowed:
        # An "ask_user" rule with a higher priority could still intervene, so
        # only the explicit combination with a disabled sandbox is conclusive.
        if everything and sandbox is False and not rule.get("modes"):
            scan.report("PRM-UNRESTRICTED", "Every tool is allowed and the sandbox is off.",
                        evidence=["decision = allow for every tool", "tools.sandbox = false"], **common)
        else:
            scan.report("PRM-BROAD-RULE", "Every shell command is allowed without asking.", **common)
    elif regex in (".*", ".+", "") or any(prefix.strip() in _SHELLS for prefix in prefixes):
        scan.report("PRM-BROAD-RULE", "The rule allows arbitrary commands.", evidence=[redact(value, 60) for value in prefixes or [regex]], **common)


def _prompts(scan: Scan, base: Path) -> None:
    for path in scan.glob(base / "commands", ".toml", ID, Category.INSTRUCTIONS):
        scan.prompt_file(path, ID, shell=GEMINI_SHELL)
    for path in scan.glob(base / "agents", ".md", ID, Category.INSTRUCTIONS, 0):
        scan.prompt_file(path, ID)


def _extensions(scan: Scan, directory: Path) -> None:
    for name in scan.listdir(directory, ID, Category.SKILLS):
        root = directory / name
        if not scan.exists(root / "gemini-extension.json", ID):
            continue
        with scan.check(Category.SKILLS, f"extension {name}"):
            real = scan.reader.resolve(root)
            origin = scan.config_file(real / ".gemini-extension-install.json", "json", ID)
            collect_plugin(scan, name, real, ID, normalise_source(dig(origin, "source")))
            manifest = scan.config_file(real / "gemini-extension.json", "json", ID)
            for server, definition in table(manifest, "mcpServers").items():
                scan.server(server, definition, ID, real / "gemini-extension.json", base=real, setting=f"extension {name}")
            hooks = scan.config_file(real / "hooks/hooks.json", "json", ID)
            scan.hook_groups(dig(hooks, "hooks"), ID, real / "hooks/hooks.json", base=real)
            _policies(scan, real / "policies", None, extension=True)

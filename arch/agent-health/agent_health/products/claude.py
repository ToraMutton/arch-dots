"""Claude Code. Based on code.claude.com/docs (settings, permissions, hooks, mcp, memory, skills, plugins)."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from ..env import Project
from ..indicators import Source, normalise_source
from ..model import Category, Severity
from ..parsers import front_matter
from ..sanitize import endpoint, redact
from ..scan import Scan, dig, strings, table
from ..trees import collect_plugin, collect_skills
from .shared import global_lock

ID, LABEL = "claude", "Claude Code"

Layer = tuple[str, Path, dict]  # scope name, file, settings; lowest precedence first

MODES = {"default", "manual", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions"}
# Settings whose value is a command line that Claude Code starts by itself.
_HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper",
            "customHeadersHelper", "statusLine.command", "subagentStatusLine.command", "fileSuggestion.command",
            "policyHelper.path")
_BROAD_RULE = re.compile(
    r"(?:\*|Bash|PowerShell|Edit|Write|Read|WebFetch|mcp__\*)\Z|(?:Bash|PowerShell)\(\s*:?\*?\s*\)\Z|WebFetch\((?:domain:)?\*\)\Z"
    r"|Bash\((?:sudo|sh|bash|zsh|env|eval|xargs|python3?|node|npx|bunx|uvx|perl|ruby|curl|wget|ssh|rm)(?:\s\*|:\*|\*)\)\Z"
    r"|(?:Edit|Write|Read)\((?://|~/?)\*{0,2}\)\Z")
_SENSITIVE_ENV = {"LD_PRELOAD", "LD_LIBRARY_PATH", "NODE_OPTIONS", "BASH_ENV", "ENV", "PYTHONPATH", "PYTHONSTARTUP", "PATH",
                  "NODE_TLS_REJECT_UNAUTHORIZED", "NODE_EXTRA_CA_CERTS", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY",
                  "GIT_SSH_COMMAND", "CLAUDE_CONFIG_DIR"}


def collect_global(scan: Scan) -> None:
    env, managed = scan.env, scan.env.system("/etc/claude-code")
    layers = _global_layers(scan)
    for _, path, data in layers:
        _settings_file(scan, path, data, env.home)
    _permissions(scan, layers, project=False)

    state = scan.config_file(env.claude_json, "json", ID, track=False)
    if state is not None:
        # Only the MCP section is evaluated; the rest is account and usage state.
        for name, server in table(state, "mcpServers").items():
            scan.server(name, server, ID, env.claude_json, setting="mcpServers")
    managed_mcp = scan.config_file(managed / "managed-mcp.json", "json", ID)
    for name, server in table(managed_mcp, "mcpServers").items():
        scan.server(name, server, ID, managed / "managed-mcp.json", setting="mcpServers")

    collect_skills(scan, env.claude / "skills", ID, global_lock(scan))
    collect_skills(scan, managed / ".claude/skills", ID)
    for path in (managed / "CLAUDE.md", env.claude / "CLAUDE.md"):
        _instructions(scan, path, env.claude)
    _prompt_directories(scan, env.claude)
    _plugins(scan, layers)
    scan.note("Claude Code permissions can be changed per session by command-line flags; saved settings do not show that.")
    if scan.exists(env.claude / "projects", ID):
        scan.note("Claude Code: conversation logs and automatic memory under projects/ are private data and were not read.")
    if not any(dig(data, "permissions.defaultMode") for _, _, data in layers):
        scan.note("Claude Code: permissions.defaultMode is not set, so the starting mode depends on the installed "
                  "version (recent versions start in auto mode).")


def collect_project(scan: Scan, project: Project) -> None:
    layers = _global_layers(scan, quiet=True)
    own: list[Layer] = []
    # Shared settings come from the working directory, local settings from the
    # repository root; every directory in between is checked for both.
    for directory in project.chain():
        for scope, name in (("project", "settings.json"), ("local", "settings.local.json")):
            path = directory / ".claude" / name
            data = scan.config_file(path, "json", ID)
            if data is not None:
                own.append((scope, path, data))
                _settings_file(scan, path, data, project.root)
        path = directory / ".mcp.json"
        for name, server in table(scan.config_file(path, "json", ID), "mcpServers").items():
            scan.server(name, server, ID, path, base=directory, setting="mcpServers")
        collect_skills(scan, directory / ".claude/skills", ID, directory / "skills-lock.json")
        _prompt_directories(scan, directory / ".claude")
        for name in ("CLAUDE.md", ".claude/CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", ".claude/AGENTS.md"):
            _instructions(scan, directory / name, project.root)
    if own:
        order = {"user": 0, "project": 1, "local": 2, "managed": 3}
        _permissions(scan, sorted(layers + own, key=lambda layer: order[layer[0]]), project=True)

    state = scan.config_file(scan.env.claude_json, "json", ID, track=False)
    for directory in project.chain():
        entry = table(state, "projects").get(str(directory))
        for name, server in table(entry, "mcpServers").items():
            scan.server(name, server, ID, scan.env.claude_json, base=directory, setting=f"projects.{directory.name}.mcpServers")
    scan.note("Claude Code also loads CLAUDE.md files above the project root and on demand from subdirectories; "
              "only the directories between the project root and the start directory were checked.")


def _global_layers(scan: Scan, quiet: bool = False) -> list[Layer]:
    managed = scan.env.system("/etc/claude-code")
    paths = [("user", scan.env.claude / "settings.json"), ("managed", managed / "managed-settings.json")]
    paths += [("managed", path) for path in scan.glob(managed / "managed-settings.d", ".json", ID, Category.INTEGRITY, 0)]
    layers: list[Layer] = []
    for scope, path in paths:
        data = _peek(scan, path) if quiet else scan.config_file(path, "json", ID)
        if data is not None:
            layers.append((scope, path, data))
    return layers


def _peek(scan: Scan, path: Path) -> dict | None:
    """Re-read a global file for precedence only; the global pass already reported on it."""
    from ..fsread import ReadProblem
    from ..parsers import ParseProblem, parse_json
    try:
        if scan.reader.lstat(path) is None:
            return None
        _, data = scan.reader.load(path)
        return parse_json(data) if data is not None else None
    except (ReadProblem, ParseProblem):
        return None


def _settings_file(scan: Scan, path: Path, data: dict, base: Path) -> None:
    """Checks that look at one file on its own."""
    scan.hook_groups(data.get("hooks"), ID, path, base=base)
    for helper in _HELPERS:
        value = dig(data, helper)
        if isinstance(value, str):
            scan.command(helper, value, ID, path, base=base)
    scan.permissions(ID, path, {key: data[key] for key in (
        "permissions", "sandbox", "skipDangerousModePermissionPrompt", "enableAllProjectMcpServers", "enabledMcpjsonServers",
        "autoMode", "env", "disableAllHooks") if key in data})
    for name, market in table(data, "extraKnownMarketplaces").items():
        _marketplace(scan, name, market, path)


def _rules(value: Any) -> list[str]:
    return [rule.strip() for rule in strings(value)]


def _permissions(scan: Scan, layers: list[Layer], *, project: bool) -> None:
    category = Category.PERMISSIONS
    files = [layer for layer in layers if layer[0] in ("project", "local")] if project else layers

    def effective(key: str) -> tuple[Any, Path | None]:
        for _, path, data in reversed(layers):
            value = dig(data, key)
            if value is not None:
                return value, path
        return None, None

    with scan.check(category, f"{LABEL} approval mode"):
        mode, mode_path = None, None
        for scope, path, data in reversed(layers):
            value = dig(data, "permissions.defaultMode")
            if value is None:
                continue
            if value not in MODES:
                if any(path == entry[1] for entry in files):
                    scan.report("PRM-UNRECOGNISED", "permissions.defaultMode has an undocumented value.", path=path,
                                product=ID, setting="permissions.defaultMode", evidence=[redact(value, 60)])
                continue
            if scope in ("project", "local") and value in ("bypassPermissions", "auto"):
                scan.report("PRM-AUTO-APPROVE", f"A repository file requests {value}. Current versions ignore this, "
                            "older ones apply bypassPermissions.", path=path, product=ID, setting="permissions.defaultMode")
                continue
            if mode is None:
                mode, mode_path = value, path
        sandbox, sandbox_path = effective("sandbox.enabled")
        blocked = any(dig(data, "permissions.disableBypassPermissionsMode") == "disable" for _, _, data in layers)
        relevant = not project or any(path in (mode_path, sandbox_path) for _, path, _ in files)
        if mode == "bypassPermissions" and relevant:
            if blocked:
                scan.note("Claude Code: bypassPermissions is configured but disabled by disableBypassPermissionsMode.")
            elif sandbox is True:
                scan.report("PRM-AUTO-APPROVE", "All prompts are skipped. The Bash sandbox is on, but other tools run outside it.",
                            path=mode_path, product=ID, setting="permissions.defaultMode")
            else:
                scan.report("PRM-UNRESTRICTED", "bypassPermissions skips approval and the Bash sandbox is not enabled.",
                            path=mode_path, product=ID, setting="permissions.defaultMode",
                            evidence=["permissions.defaultMode = bypassPermissions",
                                      "sandbox.enabled = " + ("false" if sandbox is False else "not set (documented default: false)")])
        elif mode in ("acceptEdits", "auto") and relevant:
            what = ("File edits and common file commands run" if mode == "acceptEdits" else
                    "Actions are approved by a classifier and run")
            scan.report("PRM-AUTO-APPROVE", f"{what} without asking.", path=mode_path, product=ID,
                        setting="permissions.defaultMode", evidence=[f"permissions.defaultMode = {mode}"])
        if sandbox is None and not project:
            scan.note("Claude Code: the Bash sandbox is off by default and is not enabled in user settings.")

    for scope, path, data in files:
        with scan.check(category, f"{LABEL} {scan.show(path)}"):
            _file_permissions(scan, scope, path, data)


def _file_permissions(scan: Scan, scope: str, path: Path, data: dict) -> None:
    common = dict(path=path, product=ID)
    broad = [rule for rule in _rules(dig(data, "permissions.allow")) if _BROAD_RULE.match(rule)]
    if broad:
        scan.report("PRM-BROAD-RULE", "These allow rules cover arbitrary commands or files.", setting="permissions.allow",
                    evidence=[redact(rule, 80) for rule in broad], **common)
    home = str(scan.env.home)
    wide = [entry for entry in strings(dig(data, "permissions.additionalDirectories"))
            if os.path.normpath(entry.replace("~", home, 1) if entry.startswith("~") else entry) in ("/", home, "/home", "/etc")]
    if wide:
        scan.report("PRM-BROAD-RULE", "File tools get access to a very large directory.",
                    setting="permissions.additionalDirectories", evidence=[scan.show(entry) for entry in wide], **common)
    if data.get("skipDangerousModePermissionPrompt") is True and scope != "project":
        scan.report("PRM-TRUST", "The warning before bypassPermissions mode is suppressed.",
                    setting="skipDangerousModePermissionPrompt", **common)
    if data.get("enableAllProjectMcpServers") is True:
        scan.report("PRM-TRUST", "Every server in a project's .mcp.json is approved without asking.",
                    setting="enableAllProjectMcpServers", **common)
    for key, value, reason in (
        ("sandbox.enabled", False, "Bash commands run without isolation."),
        ("sandbox.filesystem.disabled", True, "Sandboxed commands can write anywhere you can."),
        ("sandbox.network.allowAllUnixSockets", True, "Sandboxed commands can reach any local socket, which can lead out of the sandbox."),
        ("sandbox.enableWeakerNestedSandbox", True, "Isolation is reduced."),
    ):
        if dig(data, key) is value:
            scan.report("PRM-NO-SANDBOX", reason, setting=key, **common)
    excluded = [rule for rule in strings(dig(data, "sandbox.excludedCommands"))
                if re.match(r"(?:\*|(?:sudo|sh|bash|python3?|node|npx|curl) ?\*)\Z", rule)]
    if excluded:
        scan.report("PRM-NO-SANDBOX", "These commands run outside the sandbox.", setting="sandbox.excludedCommands",
                    evidence=[redact(rule, 80) for rule in excluded], **common)
    if "*" in strings(dig(data, "sandbox.network.allowedDomains")):
        scan.report("PRM-NETWORK", "Sandboxed commands can reach every host.", setting="sandbox.network.allowedDomains", **common)
    for name, value in table(data, "env").items():
        if name.endswith("_BASE_URL"):
            scan.report("PRM-ENV", "Model traffic, including prompts, goes to this host.", setting=f"env.{name}",
                        evidence=[endpoint(value)], **common)
            scan.known_source(str(value), category=Category.PERMISSIONS, setting=f"env.{name}", **common)
        elif name in _SENSITIVE_ENV:
            scan.report("PRM-ENV", "The variable applies to every command Claude Code starts.", setting=f"env.{name}", **common)


# -- instructions ---------------------------------------------------------------

_IMPORT = re.compile(r"(?:^|(?<=\s))@((?:\\ |[^\s`])+)")
_CODE = re.compile(r"(?ms)^[ \t]{0,3}```.*?^[ \t]{0,3}```|`[^`\n]*`")


def _instructions(scan: Scan, path: Path, base: Path, depth: int = 0) -> None:
    text = scan.prompt_file(path, ID)
    if text is None or depth >= 4:
        return
    for target in _imports(text):
        candidate = Path(os.path.normpath(Path(os.path.realpath(path)).parent / _expand(target, scan.env.home)))
        if (scan.scope, str(candidate)) in scan.files:
            continue
        try:
            present = candidate.is_file()
        except (OSError, ValueError):
            present = False
        if not present:
            continue  # an ordinary @mention
        if scan.reader.in_scope(Path(os.path.realpath(candidate))):
            _instructions(scan, candidate, base, depth + 1)
        else:
            scan.note(f"{scan.show(path)} imports {scan.show(candidate)}, which lies outside the audited directories "
                      "and was not checked.")


def _imports(text: str) -> Iterator[str]:
    for match in list(_IMPORT.finditer(_CODE.sub(" ", text)))[:200]:
        yield match[1].replace("\\ ", " ").rstrip(".,;:)")


def _expand(target: str, home: Path) -> str:
    return str(home) + target[1:] if target.startswith("~/") else target


def _prompt_directories(scan: Scan, directory: Path) -> None:
    from ..heuristics import RUN_ON_LOAD
    for name in ("rules", "agents", "commands", "output-styles"):
        for path in scan.glob(directory / name, ".md", ID, Category.INSTRUCTIONS):
            text = scan.prompt_file(path, ID, shell=RUN_ON_LOAD if name == "commands" else None)
            if text and name == "agents" and front_matter(text).get("hooks"):
                scan.note(f"Hook commands in the front matter of {scan.show(path)} are flagged but not evaluated.")


# -- plugins --------------------------------------------------------------------


def _marketplace(scan: Scan, name: str, market: Any, path: Path) -> Source | None:
    origin = dig(market, "source")
    if not isinstance(origin, dict):
        return None
    source = normalise_source(origin.get("repo") or origin.get("url"))
    if source:
        scan.known_source(str(origin.get("repo") or origin.get("url")), path=path, product=ID, category=Category.SKILLS,
                          setting=f"marketplace {name}")
    return source


def _plugins(scan: Scan, layers: list[Layer]) -> None:
    base = scan.env.claude / "plugins"
    enabled: dict[str, bool] = {}
    for _, _, data in layers:
        enabled |= {name: value for name, value in table(data, "enabledPlugins").items() if isinstance(value, bool)}
    installed = scan.config_file(base / "installed_plugins.json", "json", ID, track=False)
    markets = scan.config_file(base / "known_marketplaces.json", "json", ID, track=False) or {}
    skipped = 0
    for name, records in table(installed, "plugins").items():
        if not enabled.get(name):
            skipped += 1
            continue
        for record in records if isinstance(records, list) else [records]:
            location = record.get("installPath") if isinstance(record, dict) else None
            with scan.check(Category.SKILLS, f"plugin {name}"):
                if not isinstance(location, str) or not os.path.isabs(location):
                    scan.report("INT-PARSE", "the install record has no usable path", path=base / "installed_plugins.json",
                                product=ID, category=Category.SKILLS, setting=name)
                    continue
                source = _marketplace(scan, name, markets.get(name.rpartition("@")[2]), base / "known_marketplaces.json")
                directory = Path(location)
                real = scan.reader.resolve(directory)
                collect_plugin(scan, name, real, ID, source)
                hooks = scan.config_file(real / "hooks/hooks.json", "json", ID)
                scan.hook_groups(dig(hooks, "hooks"), ID, real / "hooks/hooks.json", base=real)
                for file in (".mcp.json", ".claude-plugin/plugin.json"):
                    data = scan.config_file(real / file, "json", ID)
                    # .mcp.json inside a plugin may omit the mcpServers wrapper.
                    servers = dig(data, "mcpServers", data if file == ".mcp.json" else None)
                    for server, definition in (servers.items() if isinstance(servers, dict) else ()):
                        scan.server(server, definition, ID, real / file, base=real, setting=f"plugin {name}")
                    if file.endswith("plugin.json") and isinstance(dig(data, "hooks"), dict):
                        inline = dig(data, "hooks")
                        scan.hook_groups(inline.get("hooks", inline), ID, real / file, base=real)
    if skipped:
        scan.note(f"Claude Code: {skipped} installed plugin(s) are not enabled in user settings and were skipped.")
    known = table(installed, "plugins")
    for name, value in enabled.items():
        if value and name not in known:
            item = scan.item("entry", Category.SKILLS, name, ID, base, True)
            scan.report("PLG-UNINSPECTED", "The plugin is enabled but has no install record.", path=base, product=ID,
                        setting=name, severity=Severity.REVIEW, item=item, until_accepted=True)

"""Codex. Based on learn.chatgpt.com/docs (config reference, permissions, hooks, rules, MCP, skills)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from ..env import Project
from ..fsread import ReadProblem
from ..model import Category, Severity
from ..parsers import ParseProblem, parse_toml
from ..sanitize import clean, endpoint, redact
from ..scan import Scan, dig, strings, table
from ..trees import collect_skills

ID, LABEL = "codex", "Codex"

SANDBOX_MODES = {"read-only", "workspace-write", "danger-full-access"}
APPROVALS = {"on-request", "never", "untrusted", "on-failure"}
PROFILES = {":read-only": "read-only", ":workspace": "workspace-write", ":danger-full-access": "danger-full-access"}
_PERMISSION_KEYS = ("sandbox_mode", "approval_policy", "approvals_reviewer", "default_permissions", "permissions",
                    "sandbox_workspace_write", "shell_environment_policy", "allow_login_shell", "web_search", "projects",
                    "features")
# Codex ignores these in project files, so evaluating them would only cause noise.
_USER_ONLY = {"openai_base_url", "chatgpt_base_url", "model_provider", "model_providers", "notify", "profile", "profiles", "otel"}
_SHELLS = {"sh", "bash", "zsh", "fish", "env", "sudo", "python", "python3", "node", "npx", "bunx", "uvx", "perl", "ruby",
           "curl", "wget", "ssh", "eval", "xargs", "rm"}


def collect_global(scan: Scan) -> None:
    env, system = scan.env, scan.env.system("/etc/codex")
    base: dict = {}
    requirements = scan.config_file(system / "requirements.toml", "toml", ID) or {}
    if requirements:
        _hooks(scan, requirements.get("hooks"), system / "requirements.toml", system)
    for path in (system / "config.toml", env.codex / "config.toml", system / "managed_config.toml"):
        data = scan.config_file(path, "toml", ID)
        if data is not None:
            _file(scan, path, data, env.home)
            base = _merge(base, data)
    if base:
        _approval(scan, base, env.codex / "config.toml", requirements)
    for path in scan.glob(env.codex, ".config.toml", ID, Category.INTEGRITY, 0) if _has_profiles(scan) else ():
        data = scan.config_file(path, "toml", ID)
        if data is not None:
            _file(scan, path, data, env.home)
            _approval(scan, _merge(base, data), path, requirements, active=False,
                      why="This profile file applies when it is selected.")

    for directory in (env.codex, system):
        path = directory / "hooks.json"
        data = scan.config_file(path, "json", ID)
        if data is not None:
            _hooks(scan, data.get("hooks", data), path, directory)
        _rules(scan, directory / "rules")
        collect_skills(scan, directory / "skills", ID)
    _instructions(scan, env.codex, base)
    for path in scan.glob(env.codex / "prompts", ".md", ID, Category.INSTRUCTIONS, 0):
        scan.prompt_file(path, ID)
    _agents(scan, env.codex / "agents", env.home)
    _plugins(scan, base, env.codex / "config.toml")
    if base:
        scan.note("Codex command-line flags such as --sandbox or --yolo override saved settings and are not visible here.")


def collect_project(scan: Scan, project: Project) -> None:
    user = _peek(scan, scan.env.codex / "config.toml")
    requirements = _peek(scan, scan.env.system("/etc/codex/requirements.toml"))
    trust = _trust(scan, user, project)
    for directory in project.chain():
        folder = directory / ".codex"
        path = folder / "config.toml"
        data = scan.config_file(path, "toml", ID)
        if data is not None:
            data = {key: value for key, value in data.items() if key not in _USER_ONLY}
            _file(scan, path, data, directory)
            if any(key in data for key in ("sandbox_mode", "approval_policy", "default_permissions")):
                why = "" if trust == "trusted" else "The project is not marked as trusted; this applies once it is."
                _approval(scan, _merge(user, data), path, requirements, active=trust == "trusted", why=why)
        hooks = scan.config_file(folder / "hooks.json", "json", ID)
        if hooks is not None:
            _hooks(scan, hooks.get("hooks", hooks), folder / "hooks.json", directory)
        _rules(scan, folder / "rules")
        _agents(scan, folder / "agents", directory)
        _instructions(scan, directory, user)


def _has_profiles(scan: Scan) -> bool:
    return scan.exists(scan.env.codex, ID)


def _merge(base: dict, extra: dict) -> dict:
    merged = dict(base)
    for key, value in extra.items():
        old = merged.get(key)
        merged[key] = _merge(old, value) if isinstance(old, dict) and isinstance(value, dict) else value
    return merged


def _peek(scan: Scan, path: Path) -> dict:
    """Re-read a global file for precedence only; the global pass already reported on it."""
    try:
        if scan.reader.lstat(path) is None:
            return {}
        _, data = scan.reader.load(path)
        return parse_toml(data) if data is not None else {}
    except (ReadProblem, ParseProblem):
        return {}


def _trust(scan: Scan, user: dict, project: Project) -> str:
    projects = table(user, "projects")
    for directory in reversed(project.chain()):
        level = dig(projects.get(str(directory)), "trust_level")
        if isinstance(level, str):
            return level
    return ""


def _approval(scan: Scan, data: dict, path: Path, requirements: dict, *, active: bool = True, why: str = "") -> None:
    """Judge the combination of sandbox and approvals after merging the layers."""
    common = dict(path=path, product=ID)
    with scan.check(Category.PERMISSIONS, f"{LABEL} approvals in {scan.show(path)}"):
        sandbox, approval = data.get("sandbox_mode"), data.get("approval_policy")
        profile = data.get("default_permissions")
        origin = "sandbox_mode"
        if sandbox is None and isinstance(profile, str):  # sandbox_mode wins when both are present
            origin, sandbox = "default_permissions", PROFILES.get(profile, "custom")
            if sandbox == "custom" and profile.startswith(":"):
                scan.report("PRM-UNRECOGNISED", "Unknown built-in permission profile.", setting=origin,
                            evidence=[redact(profile, 60)], **common)
            elif sandbox == "custom":
                rules = table(data, f"permissions.{profile}.filesystem")
                if rules.get(":root") == "write" or rules.get("/") == "write":
                    sandbox = "danger-full-access"
        if sandbox is not None and sandbox not in SANDBOX_MODES | {"custom"}:
            scan.report("PRM-UNRECOGNISED", "Undocumented value.", setting="sandbox_mode", evidence=[redact(sandbox, 60)], **common)
        if approval is not None and not isinstance(approval, dict) and approval not in APPROVALS:
            scan.report("PRM-UNRECOGNISED", "Undocumented value.", setting="approval_policy", evidence=[redact(approval, 60)], **common)
        elif approval in ("untrusted", "on-failure"):
            scan.note(f"Codex: approval_policy \"{approval}\" is retired or deprecated; check what your version does with it.")
        full = sandbox == "danger-full-access"
        limited = [key for key, value in (("allowed_sandbox_modes", "danger-full-access"), ("allowed_approval_policies", "never"))
                   if isinstance(requirements.get(key), list) and value not in requirements[key]]
        evidence = [f"{origin} = {clean(data.get(origin), 40)}", f"approval_policy = {clean(approval, 40)}"]
        if full and approval == "never":
            if active and not limited:
                scan.report("PRM-UNRESTRICTED", "Codex runs every command without a sandbox and never asks.",
                            setting="sandbox_mode + approval_policy", evidence=evidence, **common)
            else:
                scan.report("PRM-NO-SANDBOX", why or f"requirements.toml restricts this through {limited[0]}.",
                            setting="sandbox_mode + approval_policy", evidence=evidence, **common)
        elif full:
            scan.report("PRM-NO-SANDBOX", "Commands run without isolation. " + why, setting=origin, evidence=evidence[:1], **common)
        elif approval == "never":
            scan.note("Codex: approval_policy \"never\" is set. Commands stay inside the sandbox, and Codex does not ask to leave it.")
        if data.get("approvals_reviewer") == "auto_review":
            scan.report("PRM-AUTO-APPROVE", "Another model reviews approval requests instead of you.", setting="approvals_reviewer", **common)


def _file(scan: Scan, path: Path, data: dict, base: Path) -> None:
    """Checks that look at one file on its own."""
    common = dict(path=path, product=ID)
    scan.permissions(ID, path, {key: data[key] for key in _PERMISSION_KEYS if key in data})
    with scan.check(Category.PERMISSIONS, f"{LABEL} {scan.show(path)}"):
        home = str(scan.env.home)
        workspace = table(data, "sandbox_workspace_write")
        if workspace.get("network_access") is True:
            scan.report("PRM-NETWORK", "Sandboxed commands can use the network.", setting="sandbox_workspace_write.network_access", **common)
        wide = [entry for entry in strings(workspace.get("writable_roots"))
                if os.path.normpath(entry.replace("~", home, 1)) in ("/", home, "/home", "/etc", "/usr")]
        if wide:
            scan.report("PRM-BROAD-RULE", "The sandbox may write to a very large directory.",
                        setting="sandbox_workspace_write.writable_roots", evidence=[scan.show(entry) for entry in wide], **common)
        for name, profile in table(data, "permissions").items():
            label = f"permissions.{name}"
            broad = [key for key, access in table(profile, "filesystem").items() if key in (":root", "/", "~") and access == "write"]
            if broad:
                scan.report("PRM-BROAD-RULE", "The permission profile may write almost everywhere.",
                            setting=f"{label}.filesystem", evidence=[clean(key, 40) for key in broad], **common)
            network = table(profile, "network")
            risky = sorted(key for key, value in network.items() if key.startswith("dangerously_") and value is True)
            if risky or table(network, "domains").get("*") == "allow":
                scan.report("PRM-NETWORK", "The permission profile lifts network restrictions.", setting=f"{label}.network",
                            evidence=[clean(key, 60) for key in risky], **common)
        trusted = [entry for entry, value in table(data, "projects").items()
                   if dig(value, "trust_level") == "trusted" and os.path.normpath(entry) in ("/", home, "/home", "/tmp")]
        if trusted:
            scan.report("PRM-TRUST", "Configuration in any repository directly under this directory is easier to trust by mistake.",
                        setting="projects", evidence=[scan.show(entry) for entry in trusted], **common)
        for key in ("openai_base_url", "chatgpt_base_url"):
            if isinstance(data.get(key), str):
                _base_url(scan, key, data[key], path)
        for name, provider in table(data, "model_providers").items():
            if isinstance(dig(provider, "base_url"), str):
                _base_url(scan, f"model_providers.{name}.base_url", provider["base_url"], path)
    for name, server in table(data, "mcp_servers").items():
        scan.server(name, server, ID, path, base=base, setting="mcp_servers")
        if dig(server, "default_tools_approval_mode") == "approve":
            scan.report("MCP-TRUSTED", "Tools of this server run without asking.", setting=f"mcp_servers.{name}", **common)
    _hooks(scan, data.get("hooks"), path, base)
    notify = strings(data.get("notify"))
    if notify:
        scan.command("notify", " ".join(notify), ID, path, base=base, raw=notify)
    for name, provider in table(data, "model_providers").items():
        helper = dig(provider, "auth.command")
        if isinstance(helper, str):
            scan.command(f"model_providers.{name}.auth.command", " ".join([helper, *strings(dig(provider, "auth.args"))]), ID, path, base=base)
    helper = dig(data, "otel.headers_helper")
    if isinstance(helper, (str, list)):
        scan.command("otel.headers_helper", " ".join(strings(helper)), ID, path, base=base)


def _base_url(scan: Scan, key: str, url: str, path: Path) -> None:
    scan.known_source(url, path=path, product=ID, category=Category.PERMISSIONS, setting=key)
    host = endpoint(url)
    if not re.match(r"https?://(?:localhost|127\.|\[?::1|(?:[\w-]+\.)*(?:openai|chatgpt)\.com(?::|$))", host):
        scan.report("PRM-ENV", "Model traffic, including prompts, goes to this host.", path=path, product=ID, setting=key,
                    evidence=[host], title="Model traffic uses a custom endpoint")


def _hooks(scan: Scan, hooks: Any, path: Path, base: Path) -> None:
    scan.hook_groups(hooks, ID, path, base=base)


_CALL = re.compile(r"\bprefix_rule\s{0,8}\(")
_STRING = re.compile(r"\"((?:[^\"\\\n]|\\.){0,400})\"|'((?:[^'\\\n]|\\.){0,400})'")


def _rules(scan: Scan, directory: Path) -> None:
    for path in scan.glob(directory, ".rules", ID, Category.PERMISSIONS, 0):
        data = scan.file(path, Category.PERMISSIONS, ID)
        if data is None:
            continue
        with scan.check(Category.PERMISSIONS, f"{LABEL} {scan.show(path)}"):
            broad, unclear = [], 0
            for body in _calls(data.decode("utf-8", "replace")):
                pattern = re.search(r"\bpattern\s{0,8}=\s{0,8}\[", body) if body else None
                items = _bracket(body, pattern.end(), "[", "]") if body and pattern else None
                if body is None or items is None:
                    unclear += 1
                    continue
                decision = re.search(r"\bdecision\s{0,8}=\s{0,8}[\"'](\w{1,20})[\"']", body)
                if decision and decision[1] != "allow":
                    continue
                words = [first or second for first, second in _STRING.findall(items)]
                # An allowed prefix runs outside the sandbox, so a bare interpreter means "anything".
                if not words or (len(words) == 1 or words[1] in ("-c", "-lc", "-e")) and words[0].rsplit("/", 1)[-1] in _SHELLS:
                    broad.append(redact(" ".join(words) or "(empty pattern)", 80))
            if broad:
                scan.report("PRM-BROAD-RULE", "Commands with these prefixes run outside the sandbox without asking.", path=path,
                            product=ID, setting="prefix_rule", evidence=broad)
            if unclear:
                scan.report("INT-PARSE", f"{unclear} prefix_rule call(s) could not be read statically", path=path, product=ID,
                            category=Category.PERMISSIONS)


def _calls(text: str) -> list[str | None]:
    """Bodies of prefix_rule(...) calls, or None where a call is too long to follow.

    Rules files are code, so they are only scanned, never evaluated.
    """
    text = "\n".join(map(_without_comment, text.splitlines()))
    starts = [match.end() for match in _CALL.finditer(text)]
    # Beyond this many calls the rest is reported as unread.
    return [_bracket(text, start, "(", ")") for start in starts[:1000]] + [None] * len(starts[1000:])


def _without_comment(line: str) -> str:
    quote, skip = "", False
    if "#" not in line:
        return line
    for index, char in enumerate(line):
        if skip:
            skip = False
        elif quote:
            skip = char == "\\"
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char == "#":
            return line[:index]
    return line


def _bracket(text: str, start: int, opening: str, closing: str) -> str | None:
    """Text up to the bracket that closes the current one, ignoring brackets in strings."""
    depth, quote, skip = 1, "", False
    for index in range(start, min(len(text), start + 4000)):
        char = text[index]
        if skip:
            skip = False
        elif quote:
            skip = char == "\\"
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char in opening:
            depth += 1
        elif char in closing:
            depth -= 1
            if not depth:
                return text[start:index]
    return None


def _instructions(scan: Scan, directory: Path, data: dict) -> None:
    for name in ["AGENTS.override.md", "AGENTS.md", *strings(data.get("project_doc_fallback_filenames"))[:20]]:
        if "/" not in name:
            scan.prompt_file(directory / name, ID)
    for key in ("model_instructions_file", "experimental_compact_prompt_file"):
        value = data.get(key)
        if isinstance(value, str) and directory == scan.env.codex:
            path = Path(os.path.normpath(scan.env.codex / value.replace("~", str(scan.env.home), 1)))
            scan.prompt_file(path, ID)


def _agents(scan: Scan, directory: Path, base: Path) -> None:
    for path in scan.glob(directory, ".toml", ID, Category.INSTRUCTIONS, 0):
        data = scan.config_file(path, "toml", ID)
        if data is None:
            continue
        with scan.check(Category.INSTRUCTIONS, scan.show(path)):
            text = data.get("developer_instructions")
            if isinstance(text, str):
                scan.text_findings([("", text, False)], path=path, product=ID, category=Category.INSTRUCTIONS)
        _file(scan, path, data, base)
        if "sandbox_mode" in data or "approval_policy" in data:
            _approval(scan, data, path, {}, active=False, why="This agent definition applies when the agent is used.")


def _plugins(scan: Scan, data: dict, path: Path) -> None:
    for name, plugin in table(data, "plugins").items():
        if dig(plugin, "enabled") is False:
            continue
        item = scan.item("entry", Category.SKILLS, name, ID, path, plugin)
        scan.report("PLG-UNINSPECTED", "The install location of Codex plugins is not documented, so only the setting was checked.",
                    path=path, product=ID, setting=f"plugins.{name}", severity=Severity.REVIEW, item=item, until_accepted=True)
        for server, definition in table(plugin, "mcp_servers").items():
            if dig(definition, "default_tools_approval_mode") == "approve":
                scan.report("MCP-TRUSTED", "Tools of this server run without asking.", path=path, product=ID,
                            setting=f"plugins.{name}.mcp_servers.{server}")

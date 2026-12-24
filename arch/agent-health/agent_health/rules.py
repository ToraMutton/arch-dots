"""Every rule Agent Health can report: id -> (severity, category, title, recommendation).

Keeping them in one table makes the tool's behaviour easy to review. CRITICAL is
reserved for exact indicator matches and for explicit "no sandbox + approve
everything" configurations; heuristics never exceed REVIEW.
"""

from __future__ import annotations

from typing import NamedTuple

from .model import Category as C
from .model import Severity as S


class Rule(NamedTuple):
    severity: S
    category: C
    title: str
    recommendation: str


_IOC = "Do not run it. Remove it, check whether an agent already executed it, and follow the cited report."
_READ = "Read the referenced lines and confirm they do what you expect."
_WHY = "Confirm this is intentional and narrow it if you can."
_NEW = "Inspect it, then run `agent-health baseline accept` if you trust it."

RULES: dict[str, Rule] = {
    # Known indicators
    "IOC-FILE": Rule(S.CRITICAL, C.SKILLS, "File matches a known malicious hash", _IOC),
    "IOC-SOURCE": Rule(S.CRITICAL, C.SKILLS, "Installed from a known malicious source", _IOC),
    "IOC-ENDPOINT": Rule(S.CRITICAL, C.MCP_ACP, "Configuration points at a known malicious source", _IOC),
    "IOC-REPORTED": Rule(S.REVIEW, C.SKILLS, "Source was reported but not confirmed as malicious",
                         "Read the cited report and treat the item as untrusted until verified."),
    "IOC-MENTION": Rule(S.REVIEW, C.SKILLS, "Text mentions a known malicious source",
                        "Check whether the text uses the address or only documents it."),
    "IOC-HISTORY": Rule(S.CRITICAL, C.SKILLS, "Shell history installs from a known malicious source",
                        "The command was typed, which does not prove it ran. Look for the installed files and follow the cited report."),
    "IOC-DATA": Rule(S.UNKNOWN, C.INTEGRITY, "Indicator data could not be loaded",
                     "Restore a valid indicators.json; known malicious sources were not checked."),
    # Skills
    "SKL-SOURCE-UNKNOWN": Rule(S.REVIEW, C.SKILLS, "Skill source is unknown",
                               "Find out where it came from. If you trust it, run `agent-health baseline accept`."),
    "SKL-RUN-ON-LOAD": Rule(S.REVIEW, C.SKILLS, "Skill runs a shell command when it loads", _READ),
    "SKL-TOOLS": Rule(S.REVIEW, C.SKILLS, "Skill pre-approves broad tool access", _WHY),
    "SKL-HOOKS": Rule(S.REVIEW, C.HOOKS, "Hooks declared in front matter", _READ),
    "SKL-OBFUSCATED": Rule(S.REVIEW, C.SKILLS, "Code hides or decodes what it executes", _READ),
    "SKL-NETWORK": Rule(S.REVIEW, C.SKILLS, "Bundled script communicates over the network", _READ),
    "SKL-NODE-MODULES": Rule(S.REVIEW, C.SKILLS, "Skill ships a node_modules directory",
                             "Skills rarely need vendored packages. Inspect them before letting an agent run anything."),
    "SKL-BINARY": Rule(S.REVIEW, C.SKILLS, "Skill ships a compiled executable",
                       "Static text checks cannot inspect it. Verify where it came from."),
    "PLG-UNINSPECTED": Rule(S.REVIEW, C.SKILLS, "Plugin contents were not inspected",
                            "Review the plugin with the product's own plugin manager."),
    # Text heuristics, shared by skills, instructions and commands
    "TXT-REMOTE-EXEC": Rule(S.REVIEW, C.SKILLS, "Downloads and executes remote code", _READ),
    "TXT-CREDENTIALS": Rule(S.REVIEW, C.SKILLS, "Refers to credential files", _READ),
    "TXT-EXFILTRATION": Rule(S.REVIEW, C.SKILLS, "Suggests sending local or secret data elsewhere", _READ),
    "TXT-COERCION": Rule(S.REVIEW, C.SKILLS, "Pressures the agent to act without the user", _READ),
    "TXT-PRIVILEGE": Rule(S.REVIEW, C.SKILLS, "Encourages bypassing approvals or the sandbox", _READ),
    "TXT-INVISIBLE": Rule(S.REVIEW, C.SKILLS, "Contains hidden or direction-changing characters",
                          "Open the file in an editor that shows invisible characters."),
    "INS-SHELL": Rule(S.REVIEW, C.INSTRUCTIONS, "Prompt file runs a shell command", _READ),
    # Permissions
    "PRM-UNRESTRICTED": Rule(S.CRITICAL, C.PERMISSIONS, "Unrestricted access with automatic approval",
                             "Re-enable the sandbox or approvals unless this machine is a disposable environment."),
    "PRM-AUTO-APPROVE": Rule(S.REVIEW, C.PERMISSIONS, "Automatic approval is configured", _WHY),
    "PRM-NO-SANDBOX": Rule(S.REVIEW, C.PERMISSIONS, "Sandbox is disabled or bypassable", _WHY),
    "PRM-BROAD-RULE": Rule(S.REVIEW, C.PERMISSIONS, "Permission rule is very broad",
                           "Replace it with the specific commands or paths you need."),
    "PRM-NETWORK": Rule(S.REVIEW, C.PERMISSIONS, "Network access is broadly allowed", _WHY),
    "PRM-TRUST": Rule(S.REVIEW, C.PERMISSIONS, "Trust checks are weakened", _WHY),
    "PRM-ENV": Rule(S.REVIEW, C.PERMISSIONS, "Settings override a sensitive environment variable",
                    "Confirm you set this. It can redirect API traffic or load code into every command."),
    "PRM-UNRECOGNISED": Rule(S.UNKNOWN, C.PERMISSIONS, "Permission value is not recognised",
                             "Check the value against the product's documentation; it could not be evaluated."),
    # MCP / ACP
    "MCP-REMOTE": Rule(S.REVIEW, C.MCP_ACP, "Connects to an external endpoint", "Confirm you trust the operator, then run `agent-health baseline accept`."),
    "MCP-PLAINTEXT": Rule(S.REVIEW, C.MCP_ACP, "Uses an unencrypted remote connection", "Use https:// or wss://."),
    "MCP-UNPINNED": Rule(S.REVIEW, C.MCP_ACP, "Runs an unpinned package from a registry",
                         "Pin an exact version so an upstream change cannot run unnoticed."),
    "MCP-SCRIPT": Rule(S.REVIEW, C.MCP_ACP, "Starts a local script or inline shell command", "Read the script. If you trust it, run `agent-health baseline accept`."),
    "MCP-TRUSTED": Rule(S.REVIEW, C.MCP_ACP, "Server tools skip confirmation", _WHY),
    # Commands in hooks, helpers and servers
    "CMD-SUSPICIOUS": Rule(S.REVIEW, C.HOOKS, "Automatically executed command needs review", _READ),
    "CMD-NETWORK": Rule(S.REVIEW, C.HOOKS, "Automatically executed command uses the network", _READ),
    "HOK-HTTP": Rule(S.REVIEW, C.HOOKS, "Hook sends events to an HTTP endpoint",
                     "Confirm you trust the endpoint with prompts and tool data."),
    # Integrity
    "INT-NO-BASELINE": Rule(S.REVIEW, C.INTEGRITY, "No accepted baseline yet",
                            "Review the results, then run `agent-health baseline accept`."),
    "INT-NEW": Rule(S.REVIEW, C.INTEGRITY, "New file detected", _NEW),
    "INT-CHANGED": Rule(S.REVIEW, C.INTEGRITY, "File changed since it was accepted", _NEW),
    "INT-REMOVED": Rule(S.REVIEW, C.INTEGRITY, "Accepted file was removed", _NEW),
    "INT-WRITABLE": Rule(S.REVIEW, C.INTEGRITY, "File can be modified by other users",
                         "Remove write access for group and others."),
    "INT-OWNER": Rule(S.REVIEW, C.INTEGRITY, "File is owned by another user", "Confirm who controls this file."),
    "INT-BROKEN-LINK": Rule(S.REVIEW, C.INTEGRITY, "Symbolic link target does not exist",
                            "Remove the link or restore its target."),
    "INT-SPECIAL": Rule(S.REVIEW, C.INTEGRITY, "Special file was excluded",
                        "Configuration and skills should only contain regular files."),
    "INT-OUTSIDE": Rule(S.UNKNOWN, C.INTEGRITY, "Target is outside the audited scope and was not read",
                        "If you manage the target yourself, add its directory to scan.allowed_link_roots in config.toml."),
    "INT-UNREADABLE": Rule(S.UNKNOWN, C.INTEGRITY, "Could not be read", "Fix the permissions or the link and scan again."),
    "INT-LIMIT": Rule(S.UNKNOWN, C.INTEGRITY, "Scan limit reached",
                      "Inspect the item manually or raise the limit in config.toml."),
    "INT-PARSE": Rule(S.UNKNOWN, C.INTEGRITY, "Configuration could not be parsed",
                      "Fix the syntax. The product may ignore this file, including its restrictions."),
    "INT-STATE": Rule(S.UNKNOWN, C.INTEGRITY, "Agent Health state is damaged",
                      "Find out why it changed. Move the file away and accept a new baseline once you are satisfied."),
    "INT-CONFIG": Rule(S.UNKNOWN, C.INTEGRITY, "Agent Health configuration is invalid",
                       "Fix config.toml; defaults were used for the invalid values."),
    "RUN-ERROR": Rule(S.UNKNOWN, C.INTEGRITY, "A check stopped unexpectedly",
                      "Treat this area as unchecked and report the problem."),
}

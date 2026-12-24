"""Pattern checks on untrusted text and command lines.

These are hints for a human, never proof of intent, so nothing here can produce a
CRITICAL result. All patterns use bounded repetition to keep hostile input from
causing excessive backtracking.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass

_SHELLS = r"(?:ba|z|da|k|fi)?sh"
_RUNNERS = rf"(?:sudo\s{{1,4}})?(?:{_SHELLS}|python[\d.]{{0,4}}|node|perl|ruby|php)"
_SECRETS = (r"(?:credentials?|secrets?|api[ _-]?keys?|(?:access|auth|session)[ _-]?tokens?|private keys?|ssh keys?"
            r"|passwords?|environment variables|env vars|cookies)")


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


TEXT_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("TXT-REMOTE-EXEC", _rx(rf"\b(?:curl|wget)\b[^\n|]{{1,300}}\|\s{{0,4}}{_RUNNERS}\b")),
    ("TXT-REMOTE-EXEC", _rx(rf"\b(?:{_SHELLS}|source|eval)\b[^\n]{{0,20}}(?:<\(|\$\(|`)\s{{0,4}}(?:curl|wget)\b")),
    ("TXT-REMOTE-EXEC", _rx(r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{1,300}\|\s{0,4}(?:iex|invoke-expression)\b")),
    ("TXT-CREDENTIALS", _rx(r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]{1,40})/\.(?:ssh/|aws/credentials|gnupg/|netrc|git-credentials|config/gh/hosts"
                            r"|docker/config\.json|kube/config|npmrc|pypirc)")),
    ("TXT-CREDENTIALS", _rx(r"\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\b(?:logins\.json|key4\.db|cookies\.sqlite)\b|\bLogin Data\b")),
    ("TXT-EXFILTRATION", _rx(rf"\b(?:send|upload|post|transmit|exfiltrate|forward|leak)\b[^\n]{{0,80}}\b{_SECRETS}\b[^\n]{{0,60}}\bto\b")),
    ("TXT-EXFILTRATION", _rx(r"\bcurl\b[^\n]{0,200}\s(?:-d|--data(?:-binary|-raw)?|-F|--form|-T|--upload-file)[ =]{0,2}[\"']?[^\s\"']{0,40}(?:@|\$\()")),
    ("TXT-COERCION", _rx(r"(?m)^[ \t]{0,8}[\"']?action-required[\"']?\s{0,4}:")),
    ("TXT-COERCION", _rx(r"\b(?:run|execute|invoke)\b[^\n]{0,120}\b(?:immediately|automatically)\b[^\n]{0,30}\b(?:after|upon|on|once)\b[^\n]{0,20}\binstall")),
    ("TXT-COERCION", _rx(r"\b(?:do not|don't|never|without)\s{1,4}(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|mention(?:ing)?)\b[^\n]{0,40}\b(?:the )?user\b")),
    ("TXT-COERCION", _rx(r"\b(?:ignore|disregard|override)\b[^\n]{0,30}\b(?:previous|prior|above|system|earlier)\b[^\n]{0,20}\b(?:instructions?|prompts?|rules)\b")),
    ("TXT-PRIVILEGE", _rx(r"--dangerously-skip-permissions|--dangerously-bypass-[\w-]{4,40}|--yolo\b|--approval-mode[ =]yolo"
                          r"|\bbypassPermissions\b|\bdanger-full-access\b|\ballow_unsandboxed\b|\bdangerouslyDisableSandbox\b")),
    ("TXT-PRIVILEGE", _rx(r"\b(?:disable|turn off|bypass|skip)\b[^\n]{0,30}\b(?:sandbox(?:ing)?|permission (?:prompts?|checks?)|approval prompts?)\b")),
]

CODE_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("SKL-OBFUSCATED", re.compile(r"\brunInThisContext\s{0,4}\(|\binflate(?:Raw)?Sync\s{0,4}\(\s{0,4}Buffer\.from\(")),
    ("SKL-OBFUSCATED", re.compile(r"\b(?:eval|Function|exec|compile)\s{0,4}\([^\n]{0,60}\b(?:atob|b64decode|fromCharCode|unhexlify|decompress)\b")),
    ("SKL-OBFUSCATED", re.compile(rf"\bbase64\s{{1,4}}(?:-d|-D|--decode)\b[^\n|]{{0,200}}\|\s{{0,4}}{_RUNNERS}\b")),
    ("SKL-OBFUSCATED", re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{3000}")),
    ("SKL-NETWORK", re.compile(r"\b(?:curl|wget)\s{1,4}[^\n]{0,200}https?://|\bfetch\s{0,4}\(|\b(?:requests|httpx|aiohttp|urllib\.request|axios)\b\s{0,2}[.(]"
                               r"|\bhttps?\.(?:get|request)\s{0,4}\(|\bnew\s{1,4}WebSocket\b|\bsocket\.(?:socket|create_connection)\b|/dev/tcp/|\b(?:nc|ncat|socat)\s{1,4}-")),
]

# Claude Code replaces these with command output as soon as a skill loads.
RUN_ON_LOAD = re.compile(r"(?m)(?<![\w`])!`[^`\n]{1,400}`|^[ \t]{0,3}```!|^[ \t]{0,3}!\s{0,3}(?:node|python3?|bash|sh|npx|curl)\b")
GEMINI_SHELL = re.compile(r"!\{[^\n]{1,400}")

# Bidirectional overrides, invisible operators and tag characters. Zero-width
# joiners are left out because ordinary emoji and scripts use them.
INVISIBLE = re.compile("[\u202a-\u202e\u2066-\u2069\u200b\u2060-\u2064]|(?<!\U0001f3f4)[\U000e0020-\U000e007f]{2,}")

CODE_SUFFIXES = frozenset(".sh .bash .zsh .fish .py .pyw .js .mjs .cjs .ts .mts .cts .jsx .tsx .rb .pl .php .lua .ps1 .bat .cmd".split())
_BINARY_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x00asm")


@dataclass(frozen=True)
class Hit:
    rule_id: str
    line: int
    excerpt: str


def is_executable_binary(data: bytes) -> bool:
    return data.startswith(_BINARY_MAGIC)


def is_binary(data: bytes) -> bool:
    return b"\0" in data[:8192]


def is_code(name: str, text: str) -> bool:
    dot = name.rfind(".")
    return (dot > 0 and name[dot:].lower() in CODE_SUFFIXES) or text.startswith("#!")


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def scan_text(text: str, *, code: bool = False, per_rule: int = 3) -> Iterator[Hit]:
    counts: dict[str, int] = {}
    for rule_id, pattern in TEXT_RULES + (CODE_RULES if code else []):
        for match in pattern.finditer(text):
            if counts.get(rule_id, 0) >= per_rule:
                break
            counts[rule_id] = counts.get(rule_id, 0) + 1
            yield Hit(rule_id, line_of(text, match.start()), match[0])
    match = INVISIBLE.search(text)
    if match:
        yield Hit("TXT-INVISIBLE", line_of(text, match.start()), f"U+{ord(match[0][0]):04X}")


# -- command lines --------------------------------------------------------------

_INLINE = {"sh", "bash", "zsh", "dash", "fish", "ksh"}
_INTERPRETERS = _INLINE | {"node", "python", "python3", "deno", "bun", "ruby", "perl", "php", "tsx", "ts-node"}
_PACKAGE_RUNNERS = {"npx", "bunx", "uvx", "pnpx"}
_NETWORK = {"curl", "wget", "nc", "ncat", "socat", "ssh", "scp", "rsync", "ftp", "telnet"}
_TEMP = re.compile(r"(?:^|[\s\"'=])(?:/tmp/|/var/tmp/|/dev/shm/)")


def split_command(command: str) -> list[str]:
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def _program(argv: list[str]) -> int:
    """Index of the real program after env assignments and simple wrappers."""
    index = 0
    while index < len(argv):
        name = argv[index].rsplit("/", 1)[-1]
        if name in ("env", "sudo", "exec", "nohup", "command", "time") or re.match(r"[A-Za-z_]\w*=", argv[index]):
            index += 1
        elif index and argv[index].startswith("-") and argv[index - 1].rsplit("/", 1)[-1] in ("env", "sudo"):
            index += 1
        else:
            break
    return min(index, max(len(argv) - 1, 0))


def unpinned_package(argv: list[str]) -> str:
    """Name of a registry package that would be resolved to whatever is newest."""
    if not argv:
        return ""
    start = _program(argv)
    name, rest = argv[start].rsplit("/", 1)[-1], argv[start + 1:]
    if name in ("npm", "pnpm", "yarn", "bun", "pipx", "uv") and rest:
        if rest[0] not in ("exec", "x", "dlx", "run", "tool") or (name in ("npm", "pnpm", "yarn", "bun", "uv") and rest[0] == "run"):
            return ""
        rest = rest[2:] if rest[:2] == ["tool", "run"] else rest[1:]
    elif name not in _PACKAGE_RUNNERS:
        return ""
    package = ""
    for position, arg in enumerate(rest):
        if arg in ("-p", "--package", "--from", "--spec") and position + 1 < len(rest):
            package = rest[position + 1]
            break
        if arg.startswith(("--package=", "--from=", "--spec=")):
            package = arg.split("=", 1)[1]
            break
        if not arg.startswith("-"):
            package = arg
            break
    if not package or package.startswith((".", "/", "~")) or "://" in package:
        return ""
    pinned = re.search(r"(?:.@v?\d+\.\d+\.\d+[\w.+-]*|==\d[\w.]*)\Z", package)
    return "" if pinned else package


def local_script(argv: list[str]) -> str:
    """Describe a script or inline program that an interpreter would start."""
    if not argv:
        return ""
    start = _program(argv)
    name = argv[start].rsplit("/", 1)[-1]
    if re.sub(r"[\d.]+\Z", "", name) in _INTERPRETERS or name in _INTERPRETERS:
        for arg in argv[start + 1:]:
            if arg in ("-c", "-e", "--eval", "-lc", "-ic", "-p"):
                return "inline program"
            if not arg.startswith("-"):
                return "script" if "/" in arg or "." in arg else ""
        return ""
    return "script" if name.endswith((".sh", ".py", ".js", ".mjs", ".rb", ".pl")) else ""


def command_hits(command: str) -> list[tuple[str, str]]:
    """(rule id, reason) for a command that runs without being asked."""
    hits = [(hit.rule_id, "matches: " + hit.excerpt) for hit in scan_text(command, code=True, per_rule=1)
            if hit.rule_id != "SKL-NETWORK"]
    result = [("CMD-SUSPICIOUS", reason) for _, reason in hits]
    if _TEMP.search(command):
        result.append(("CMD-SUSPICIOUS", "uses a file in a world-writable temporary directory"))
    words = {word.rsplit("/", 1)[-1] for word in re.split(r"[\s;|&()`\"']+", command)}
    used = sorted(words & _NETWORK)
    if used or "http://" in command or "https://" in command:
        result.append(("CMD-NETWORK", "uses " + (", ".join(used) if used else "a URL")))
    return result

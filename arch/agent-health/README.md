# Agent Health

`agent-health` checks the local configuration of AI coding agents and tells you what changed and what deserves a look. It covers Claude Code, Codex, Gemini CLI, Zed and shared Agent Skills.

It is a static check with fixed rules. It never edits what it checks, starts nothing, uses no network and needs no root access.

**`Healthy` means that the defined checks passed. It does not mean that your system is secure.**

## Requirements

- Linux with `/proc`
- Python 3.11 or newer as `/usr/bin/python3` (no other packages)

## Install

With GNU Stow, from the directory that contains `agent-health/`:

```sh
stow --no-folding -t ~ agent-health
```

Or with a plain link:

```sh
mkdir -p ~/.local/bin
ln -s "$PWD/agent-health/.local/bin/agent-health" ~/.local/bin/agent-health
```

`~/.local/bin` must be in your `PATH`. Keep the source directory, because the link points into it.

### First run

1. Optional: copy `examples/config.toml` to `~/.config/agent-health/config.toml`. **If your agent configuration consists of links into a dotfiles repository, set `allowed_link_roots`.** Otherwise those files are not read and the result is `Incomplete`.
2. Run `agent-health --detail` and review the findings.
3. Run `agent-health baseline accept` when you agree with the current state.

### Uninstall

```sh
stow --no-folding -D -t ~ agent-health    # or: rm ~/.local/bin/agent-health
rm -r ~/.config/agent-health ~/.local/state/agent-health    # your settings and baselines
```

## Usage

```sh
agent-health                    # summary of global and current project settings
agent-health --detail           # evidence, advice, coverage and limitations
agent-health --json             # machine-readable
agent-health --history          # also look for skill installs in shell history
agent-health --global-only      # skip the project
agent-health --project ~/work/app
agent-health --no-color         # NO_COLOR works too
agent-health baseline show
agent-health baseline accept
```

| Exit status | Result | Meaning |
|---|---|---|
| 0 | `HEALTHY` | Every check passed |
| 1 | `NEEDS REVIEW` | Something needs a human decision |
| 2 | `CRITICAL` | Known malicious content, or no sandbox combined with automatic approval of everything |
| 3 | `INCOMPLETE` | A required check could not be completed |
| 64 | | Usage error |
| 130 | | Interrupted |

If several apply, the order is `CRITICAL`, `INCOMPLETE`, `NEEDS REVIEW`, `HEALTHY`.

`baseline show` exits with 0 if every baseline exists, 1 if one is missing and 3 if one is damaged. `baseline accept` exits with 1 if you cancel.

## What is checked

| Area | Checks |
|---|---|
| Skills | Origin (skills CLI lock file or Git remote), file hashes, install and load commands, obfuscation, network access, vendored packages, compiled files; enabled Claude Code plugins and Gemini CLI extensions |
| Permissions | Approval mode, sandbox, broad allow rules, network access, trust settings, redirected model traffic |
| MCP / ACP | Remote endpoints, unencrypted connections, unpinned packages, local scripts, servers that skip confirmation |
| Hooks | Hooks, status lines, credential helpers and other commands that run by themselves |
| Instructions | `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, rules, commands and agent definitions: remote code, credentials, pressure on the agent, invisible characters |
| Integrity | Changes against the baseline, owner, write permissions, links, special files, unreadable or broken files |

The global scope covers `~/.claude`, `~/.claude.json`, `~/.codex`, `~/.gemini`, `~/.config/zed`, `~/.agents` and the matching directories in `/etc`. `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME` and the XDG variables are respected.

The project scope starts at the Git root and ends at the directory you are in. Without Git, the current directory counts as a project if it contains agent configuration. The home directory is never treated as a project.

### Severity

| Severity | Used for |
|---|---|
| `PASS` | The check finished and found nothing |
| `REVIEW` | Changes, unknown origins, broad permissions and suspicious patterns |
| `CRITICAL` | An exact match with a confirmed malicious source, endpoint or file hash; or saved settings that clearly remove the sandbox and approve everything |
| `UNKNOWN` | Something could not be read, parsed or evaluated |

Pattern matches are hints and never become `CRITICAL`. Text that only mentions a malicious address is a `REVIEW`. Every rule is listed in [`agent_health/rules.py`](agent_health/rules.py).

## Baseline

The baseline records what you reviewed. A normal scan never creates or changes it.

`agent-health baseline accept` shows all findings and changes, and you have to type `accept`. It then scans again. If anything changed in the meantime, nothing is saved and you are asked about the new state. It refuses to save while there are `CRITICAL` or `UNKNOWN` findings, and it needs an interactive terminal.

After you accept, findings about unknown origins, external endpoints and local server scripts stay hidden until the item changes. Warnings about content and permissions remain visible.

The files are stored in `~/.local/state/agent-health` (`global.json` and one file per project), readable only by you. They contain paths, SHA-256 hashes, owners, modes and shortened descriptions, but no file contents and no secrets. The checksum in each file detects damage. It cannot stop a program that runs under your account from rewriting the baseline.

## Known malicious sources

`agent_health/data/indicators.json` lists sources from published reports on the malicious skills found on skills.sh in December 2026. Each entry names its reports. `confirmed` entries can cause a `CRITICAL` result. `reported` entries cause a `REVIEW`.

The tool never downloads updates. To add entries yourself:

1. Read a report from a publisher you trust.
2. Copy `examples/indicators.json` to `~/.config/agent-health/indicators.json` and replace the fictional entries.
3. Set `updated` and `confirmed_on`, and cite the report in `sources`.
4. Run `agent-health`. Invalid entries are reported as `UNKNOWN`.

| `type` | `value` | Matching |
|---|---|---|
| `github_repo` | `owner/repository` | The exact pair, ignoring case |
| `host` | `host.example` | The exact host name, without subdomains |
| `file_sha256` | 64 hexadecimal digits | The complete file |

Your entries are added to the bundled ones. The date is shown in every result, and old data is listed as a limitation.

## Privacy and safety

- Files are treated as data. Nothing in them is imported, evaluated or started.
- Credential files and `.env` files are never opened. Conversation logs are not read.
- Output shows only the host of a URL and hides values that look like secrets. Control characters are escaped.
- Links are followed only into the audited directories and `allowed_link_roots`.
- File count, size and depth are limited. Reaching a limit is `UNKNOWN`.
- `--history` prints only the sources of skill installs. Nothing from the history is stored.

## Limitations

- The tool sees saved settings only. Command-line flags and changes inside a running session are invisible.
- Pattern checks miss reworded or well-hidden instructions, and they report harmless text at times.
- A new malicious skill is not recognised until it is in the indicator data.
- Zed's sandbox covers Zed Agent only. External (ACP) agents are never assumed to be sandboxed.
- Codex plugins are listed but not inspected, because their location is not documented.
- `CLAUDE.md` files above the project root or in directories below the current one are not read.
- `.git` directories inside skills are not inspected.
- Redaction works by pattern, so check a report before you share it.
- The rules follow the products' documentation as of December 2026. An unknown approval or sandbox value is reported as `UNKNOWN`, but a new setting may go unnoticed.

`--detail` lists the limitations that apply to your scan.

## Development

```sh
python3 -B -m unittest discover -s tests -t .
```

The tests use temporary directories and fictional data. They never read your own configuration.

To support another product, add a module to `agent_health/products/`, then list it in `products/__init__.py` and in `PRODUCTS` in `config.py`.

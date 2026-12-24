"""Command line entry point."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path
from typing import NoReturn, TextIO

from . import __version__, audit, baseline
from .env import Env, Project, find_project
from .model import GLOBAL, PROJECT, Overall, Severity
from .render import Style, render, render_snapshot, to_json, wrap
from .sanitize import clean, display_path

EXIT_USAGE = 64  # argparse's default of 2 would look like a CRITICAL result
EXIT_INTERRUPTED = 130

DESCRIPTION = "Check the local configuration of AI coding agents. Read-only and offline."
EPILOG = """exit status:
  0   HEALTHY         every check passed
  1   NEEDS REVIEW    something needs a human decision
  2   CRITICAL        known malicious content or unrestricted permissions
  3   INCOMPLETE      a required check could not be completed
  64  usage error
  130 interrupted

A result of HEALTHY means that the defined checks passed, not that the system is secure."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {clean(message, 300)}\n")


def _parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False, argument_default=argparse.SUPPRESS)
    scope = common.add_mutually_exclusive_group()
    scope.add_argument("--global-only", action="store_true", help="skip project files")
    scope.add_argument("--project", metavar="PATH", help="check this project instead of the current directory")
    common.add_argument("--no-color", action="store_true", help="disable colors (also: NO_COLOR)")

    parser = _Parser(prog="agent-health", description=DESCRIPTION, epilog=EPILOG, parents=[common],
                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--detail", action="store_true", help="show evidence, advice, coverage and limitations")
    parser.add_argument("--json", action="store_true", help="print machine-readable output")
    parser.add_argument("--history", action="store_true", help="also look for skill installs in shell history")
    parser.add_argument("--version", action="version", version=f"agent-health {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    group = commands.add_parser("baseline", help="show or accept the known-good state")
    actions = group.add_subparsers(dest="action", metavar="ACTION", required=True)
    actions.add_parser("show", parents=[common], help="show what was accepted")
    actions.add_parser("accept", parents=[common], help="review the current state and accept it")
    return parser


def _style(env: Env, out: TextIO, no_color: bool) -> Style:
    terminal = out.isatty()
    term = env.vars.get("TERM", "")
    try:
        "─✓✗–·".encode(out.encoding or "ascii")
        unicode = term not in ("dumb", "linux")
    except (UnicodeEncodeError, LookupError):
        unicode = False
    color = terminal and not no_color and not env.vars.get("NO_COLOR") and term != "dumb"
    width = shutil.get_terminal_size((80, 24)).columns if terminal else 100
    return Style(color=color, unicode=unicode, width=max(30, min(width, 100)))


def _project(env: Env, options: argparse.Namespace, parser: argparse.ArgumentParser) -> Project | None:
    if getattr(options, "global_only", False):
        return None
    explicit = getattr(options, "project", None)
    if explicit is None:
        return find_project(env, env.cwd)
    start = Path(os.path.realpath(env.cwd / os.path.expanduser(explicit)))
    home = Path(os.path.realpath(env.home))
    if not start.is_dir():
        parser.error("--project must be an existing directory")
    if start == home or start in home.parents:
        parser.error("--project must not be the home directory or one of its parents")
    return find_project(env, start) or Project(start, start, False)


def _show(env: Env, project: Project | None, style: Style, out: TextIO) -> int:
    entries, code = [], 0
    for scope, root in [(GLOBAL, None)] + ([(PROJECT, project.root)] if project else []):
        path = baseline.state_path(env.state_dir, scope, root)
        snapshot, problem = None, ""
        try:
            snapshot = baseline.load(path, scope, str(root or ""))
        except baseline.StateProblem as error:
            problem = str(error)
        code = max(code, 3 if problem else 0 if snapshot else 1)
        entries.append((scope, path, snapshot, problem))
    print(render_snapshot(entries, style, lambda path: display_path(path, env.home)), file=out)
    return code


def _accept(env: Env, project: Project | None, style: Style, stdin: TextIO, out: TextIO) -> int:
    if not (stdin.isatty() and out.isatty()):
        print("baseline accept needs an interactive terminal, because a person has to review the changes.", file=sys.stderr)
        return EXIT_USAGE

    def say(text: str = "") -> None:
        for line in wrap(text, style.width - 2):
            print(f"  {line}".rstrip(), file=out)

    report = audit.run(env, project)
    while True:
        print(render(report, style, detail=True), file=out)
        if report.status in (Overall.CRITICAL, Overall.INCOMPLETE):
            say("Not accepted: critical findings and incomplete checks must be resolved first. Nothing was saved.")
            return report.status.exit_code
        pending = _pending(report)
        if not pending:
            say("The current state already matches the accepted baseline. Nothing was saved.")
            return 0
        say("Changes to accept:")
        for line in pending:
            say(line)
        say()
        reviews = report.count(Severity.REVIEW)
        if reviews:
            say("Warnings about content and permissions keep being reported after you accept. Only change, source and "
                "endpoint findings disappear, and they return when the item changes.")
        print("  Type 'accept' to record this state, anything else to cancel: ", end="", file=out, flush=True)
        if stdin.readline().strip() != "accept":
            say("Cancelled. Nothing was saved.")
            return 1
        # What was reviewed must be what is saved, so everything is read again.
        latest = audit.run(env, project)
        if [entry.digest() for entry in latest.snapshots] == [entry.digest() for entry in report.snapshots] \
                and latest.findings == report.findings:
            break
        say("Something changed while you were reviewing. Please review the new state.")
        report = latest
    try:
        written = baseline.save_all(env.state_dir, latest.snapshots)
    except baseline.StateProblem as error:
        print(f"agent-health: {error}", file=sys.stderr)
        return 3
    for path in written:
        say(f"Saved {display_path(path, env.home)}")
    return 0


def _pending(report: audit.Report) -> list[str]:
    lines = []
    for snapshot in report.snapshots:
        accepted = report.scan.baselines.get(snapshot.scope)
        if accepted is None:
            lines.append(f"- {snapshot.scope}: first baseline with {len(snapshot.files)} files and {len(snapshot.items)} entries")
            for item in snapshot.items.values():
                lines.append(clean(f"    {item['kind']}: {item['name']} ({display_path(item['path'], report.scan.env.home)})", 300))
        elif accepted.digest() != snapshot.digest():
            changes = [change for scope, change in report.changes if scope == snapshot.scope]
            lines += [clean(f"- {snapshot.scope}: {baseline.title(change)} {change.name} "
                            f"({display_path(change.path, report.scan.env.home)})", 300) for change in changes]
            if not changes:
                lines.append(f"- {snapshot.scope}: entries that are no longer used are dropped")
    return lines


def main(argv: list[str] | None = None, *, env: Env | None = None, stdin: TextIO | None = None, out: TextIO | None = None) -> int:
    out, stdin = out or sys.stdout, stdin or sys.stdin
    if hasattr(out, "reconfigure"):
        out.reconfigure(errors="backslashreplace")
    parser = _parser()
    options = parser.parse_args(argv)
    try:
        env = env or Env.current()
        project = _project(env, options, parser)
        style = _style(env, out, getattr(options, "no_color", False))
        if options.command == "baseline":
            if options.detail or options.json or options.history:
                parser.error("--detail, --json and --history do not apply to baseline commands")
            return _show(env, project, style, out) if options.action == "show" else _accept(env, project, style, stdin, out)
        report = audit.run(env, project, history=options.history)
        print(to_json(report) if options.json else render(report, style, detail=options.detail), file=out, flush=True)
        return report.status.exit_code
    except KeyboardInterrupt:
        print("\nagent-health: interrupted", file=sys.stderr)
        return EXIT_INTERRUPTED
    except BrokenPipeError:
        # The reader (for example `head`) went away; avoid a second error at shutdown.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return Overall.INCOMPLETE.exit_code
    except Exception as error:  # noqa: BLE001 - a crash must not look like a result
        # The message may contain file contents, so only the type is shown.
        print(f"agent-health: internal error ({type(error).__name__}); the scan is incomplete", file=sys.stderr)
        return Overall.INCOMPLETE.exit_code

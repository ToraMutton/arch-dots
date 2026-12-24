"""Fixtures. Everything lives in a temporary directory; the real home and /etc are never used.

All skills, hosts and hashes are fictional and harmless. Hosts use reserved
domains (.example, .invalid, .test).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from agent_health import audit, cli
from agent_health.env import Env, find_project

TODAY = dt.date(2026, 12, 24)
BAD_FILE = b"harmless fixture standing in for a listed file\n"
BAD_SHA = hashlib.sha256(BAD_FILE).hexdigest()


def indicators(**changes) -> dict:
    def entry(kind: str, value: str, confidence: str = "confirmed") -> dict:
        return {"type": kind, "value": value, "confidence": confidence, "sources": ["fixture"],
                "confirmed_on": "2026-12-20", "description": "Fictional entry for tests"}
    return {"schema_version": 1, "updated": "2026-12-20",
            "sources": {"fixture": {"publisher": "Tests", "url": "https://reports.example/fictional"}},
            "indicators": [entry("host", "bad-skills.invalid"), entry("github_repo", "fictional-bad-org/skills"),
                           entry("github_repo", "fictional-odd-org/skills", "reported"), entry("file_sha256", BAD_SHA)]} | changes


class Terminal(io.StringIO):
    """Text stream that claims to be a terminal and can run a hook before answering."""

    encoding = "utf-8"

    def __init__(self, text: str = "", tty: bool = True, before=None):
        super().__init__(text)
        self._tty, self._before = tty, before or []

    def isatty(self) -> bool:
        return self._tty

    def readline(self, *args) -> str:
        if self._before:
            self._before.pop(0)()
        return super().readline(*args)


class Case(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory(prefix="agent-health-test-")
        self.addCleanup(directory.cleanup)
        self.base = Path(os.path.realpath(directory.name))
        self.home = self.base / "home"
        self.home.mkdir()
        (self.base / "root/etc").mkdir(parents=True)
        self.bundled = self.write(self.base / "indicators.json", indicators())
        self.vars: dict[str, str] = {"TERM": "xterm-256color"}
        self.cwd = self.home
        original = audit.BUNDLED_INDICATORS
        audit.run.__kwdefaults__["bundled"] = self.bundled
        self.addCleanup(audit.run.__kwdefaults__.__setitem__, "bundled", original)

    @property
    def env(self) -> Env:
        return Env(home=self.home, cwd=self.cwd, vars=self.vars, uid=os.getuid(), gid=os.getgid(), system_root=self.base / "root")

    def write(self, path: Path | str, content, mode: int = 0o644) -> Path:
        path = self.home / path
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, dict | list):
            content = json.dumps(content)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
        path.chmod(mode)
        return path

    def skill(self, name: str = "demo", body: str = "Formats notes.\n", root: str = ".agents/skills", **files) -> Path:
        directory = self.home / root / name
        self.write(directory / "SKILL.md", f"---\nname: {name}\ndescription: fixture\n---\n{body}")
        for label, content in files.items():
            self.write(directory / label, content)
        return directory

    def lock(self, **sources: str) -> None:
        self.write(".agents/.skill-lock.json", {"version": 3, "skills": {
            name: {"source": source, "sourceType": "github"} for name, source in sources.items()}})

    def project(self) -> Path:
        root = self.home / "work/app"
        (root / ".git").mkdir(parents=True, exist_ok=True)
        self.cwd = root
        return root

    def scan(self, **options) -> audit.Report:
        return audit.run(self.env, find_project(self.env, self.cwd), today=TODAY, **options)

    def rules(self, report: audit.Report | None = None) -> set[str]:
        return {finding.rule_id for finding in (report or self.scan()).findings}

    def find(self, rule: str, report: audit.Report | None = None):
        found = [finding for finding in (report or self.scan()).findings if finding.rule_id == rule]
        self.assertTrue(found, f"{rule} was not reported")
        return found[0]

    def cli(self, *args: str, stdin: str = "", tty: bool = True, before=None) -> tuple[int, str]:
        out = Terminal(tty=tty)
        code = cli.main(list(args), env=self.env, stdin=Terminal(stdin, tty, before), out=out)
        return code, out.getvalue()

    def accept(self) -> None:
        code, text = self.cli("baseline", "accept", stdin="accept\n")
        self.assertEqual(code, 0, text)
        self.assertIn("Saved", text)

    def state_files(self) -> dict[str, bytes]:
        directory = self.env.state_dir
        return {str(path): path.read_bytes() for path in directory.rglob("*") if path.is_file()} if directory.exists() else {}

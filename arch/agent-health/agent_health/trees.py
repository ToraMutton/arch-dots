"""Skills and plugins: directories whose entire contents an agent may use."""

from __future__ import annotations

import stat
from dataclasses import dataclass, field
from pathlib import Path

from . import heuristics as hx
from .fsread import ReadProblem
from .indicators import Source, normalise_source
from .model import Category, FileRecord, Item
from .parsers import front_matter
from .sanitize import clean, redact
from .scan import Scan, fingerprint

_GROUP_DEPTH = 2  # skills may be grouped, e.g. skills/.system/<name>/SKILL.md


@dataclass
class Tree:
    root: Path
    records: list[FileRecord] = field(default_factory=list)
    texts: list[tuple[str, str, bool]] = field(default_factory=list)
    binaries: list[str] = field(default_factory=list)
    vendored: list[str] = field(default_factory=list)

    def digest(self) -> str:
        base = str(self.root)
        return fingerprint(sorted([record.path[len(base):], record.type, record.sha256 or record.target]
                                  for record in self.records))


def collect_skills(scan: Scan, directory: Path, product: str, lock: Path | None = None) -> None:
    """Find skill folders in one of the documented locations."""
    try:
        info = scan.reader.lstat(directory)
        if info is not None and stat.S_ISLNK(info.st_mode):
            scan.track(scan.reader.link_record(directory, info), Category.SKILLS, product)
    except ReadProblem as problem:
        scan.problem(problem, directory, product=product, category=Category.SKILLS)
        return
    _descend(scan, directory, product, lock, _GROUP_DEPTH)


def _descend(scan: Scan, directory: Path, product: str, lock: Path | None, depth: int) -> None:
    for name in scan.listdir(directory, product, Category.SKILLS):
        if name in (".git", ".trash", "node_modules"):
            continue
        path = directory / name
        try:
            info = scan.reader.lstat(path)
            if info is None:
                continue
            if stat.S_ISLNK(info.st_mode):
                scan.track(scan.reader.link_record(path, info), Category.SKILLS, product)
            elif not stat.S_ISDIR(info.st_mode):
                continue
            # Resolved paths make the same folder recognisable through different links.
            real = scan.reader.resolve(path)
            if real in directory.resolve().parents or real == directory.resolve():
                continue  # points back up; its contents are being visited already
            info = scan.reader.lstat(real)
            if info is None or not stat.S_ISDIR(info.st_mode):
                continue
            manifest = scan.reader.lstat(real / "SKILL.md")
        except ReadProblem as problem:
            scan.problem(problem, path, product=product, category=Category.SKILLS)
            continue
        if manifest is not None:
            with scan.check(Category.SKILLS, f"skill {scan.show(path)}"):
                _skill(scan, name, path, real, product, lock)
        elif depth > 0:
            _descend(scan, path, product, lock, depth - 1)


def _skill(scan: Scan, name: str, path: Path, real: Path, product: str, lock: Path | None) -> None:
    key = f"{scan.scope}:{real}"
    if key in scan._trees:
        return  # the same folder linked from another agent's directory
    source = scan.sources.get(str(lock), {}).get(name) if lock else None
    source = source or git_origin(scan, real)
    tree = read_tree(scan, real, product, f"skill:{real}")
    item = scan.item("skill", Category.SKILLS, name, product, real, tree.digest(), source.label if source else "")
    scan._trees[key] = item
    if source is None:
        scan.report("SKL-SOURCE-UNKNOWN", "No lock file entry or Git remote records where it came from.", path=path,
                    product=product, item=item, until_accepted=True)
    else:
        hit = scan.indicators.source(source)
        if hit:
            scan.report("IOC-SOURCE" if hit.confirmed else "IOC-REPORTED", hit.description, path=path, product=product,
                        evidence=[source.label, "Source: " + scan.indicators.cite(hit)])
    # Identical copies in several directories would only repeat the same findings.
    duplicate = scan._trees.setdefault(f"digest:{scan.scope}:{item.fingerprint}", item)
    if duplicate is not item:
        return
    tree_findings(scan, tree, path, product, item)
    for label, text, _ in tree.texts:
        if label != "SKILL.md":
            continue
        scan.front_matter_findings(front_matter(text), path / "SKILL.md", product, Category.SKILLS)
        match = hx.RUN_ON_LOAD.search(text)
        if match:
            scan.report("SKL-RUN-ON-LOAD", "Some agents execute this as soon as the skill is loaded.",
                        path=path / "SKILL.md", product=product,
                        evidence=[f"line {hx.line_of(text, match.start())}: {redact(match[0], 90)}"])


def tree_findings(scan: Scan, tree: Tree, path: Path, product: str, item: Item) -> None:
    scan.text_findings(tree.texts, path=path, product=product, category=Category.SKILLS, item=item)
    if tree.vendored:
        scan.report("SKL-NODE-MODULES", "Recent malicious skills hid their loader in a vendored package.", path=path,
                    product=product, evidence=[clean(name, 100) for name in tree.vendored])
    if tree.binaries:
        scan.report("SKL-BINARY", "Only its hash was checked.", path=path, product=product,
                    evidence=[clean(name, 100) for name in tree.binaries])


def read_tree(scan: Scan, root: Path, product: str, owner: str) -> Tree:
    tree = Tree(root)
    _walk(scan, tree, root, "", product, owner, 0)
    return tree


def _walk(scan: Scan, tree: Tree, directory: Path, prefix: str, product: str, owner: str, depth: int) -> None:
    category = Category.SKILLS
    if depth > scan.reader.limits.max_depth:
        scan.report("INT-LIMIT", "directory is nested too deeply", path=directory, product=product, category=category)
        return
    for name in scan.listdir(directory, product, category):
        path, label = directory / name, prefix + name
        try:
            info = scan.reader.lstat(path)
            if info is None:
                continue
            if stat.S_ISDIR(info.st_mode):
                if name == ".git":
                    scan.note("Git metadata inside skills and plugins (.git) is not inspected.")
                    continue
                if name == "node_modules":
                    tree.vendored.append(label)
                _walk(scan, tree, path, label + "/", product, owner, depth + 1)
                continue
            if name == ".env" or name.startswith(".env."):
                scan.note(f"{scan.show(path)} may hold credentials and was not read.")
                continue
            if stat.S_ISLNK(info.st_mode):
                link = scan.reader.link_record(path, info)
                scan.track(link, category, product, owner)
                tree.records.append(link)
                real = scan.reader.resolve(path)
                if real == tree.root or tree.root in real.parents:
                    continue  # already covered by this walk
                target = scan.reader.lstat(real)
                if target is not None and stat.S_ISDIR(target.st_mode):
                    raise ReadProblem("INT-OUTSIDE", "a linked directory was not followed")
                path = real
            record, data = scan.reader.load(path)
        except ReadProblem as problem:
            scan.problem(problem, path, product=product, category=category)
            continue
        scan.track(record, category, product, owner)
        tree.records.append(record)
        if data is None:
            scan.report("INT-LIMIT", f"file is larger than {scan.reader.limits.max_text_bytes} bytes and was only hashed",
                        path=path, product=product, category=category)
        elif hx.is_executable_binary(data):
            tree.binaries.append(label)
        else:
            text = data.decode("utf-8", "replace")
            code = hx.is_code(name, text)
            # A stray NUL byte must not be enough to hide a script or prompt.
            if code or name.lower().endswith((".md", ".txt")) or not hx.is_binary(data):
                tree.texts.append((label, text, code))


def git_origin(scan: Scan, directory: Path) -> Source | None:
    """Read the origin URL of a skill that was cloned directly."""
    try:
        if scan.reader.lstat(directory / ".git/config") is None:
            return None
        _, data = scan.reader.load(directory / ".git/config")
    except ReadProblem:
        return None  # reported as an unknown source
    section = ""
    for line in (data or b"").decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == '[remote "origin"]' and line.replace(" ", "").startswith("url="):
            return normalise_source(line.split("=", 1)[1])
    return None


def load_lock(scan: Scan, path: Path) -> None:
    """Read the origin recorded by the skills CLI, keyed by the lock file's path."""
    data = scan.config_file(path, "json", "shared", track=False)
    skills = data.get("skills") if data else None
    found: dict[str, Source] = {}
    for name, entry in (skills.items() if isinstance(skills, dict) else ()):
        if not isinstance(entry, dict) or entry.get("sourceType") == "local":
            continue
        source = normalise_source(entry.get("sourceUrl")) or normalise_source(entry.get("source"))
        if source:
            found[name] = source
    scan.sources[str(path)] = found


def collect_plugin(scan: Scan, name: str, directory: Path, product: str, source: Source | None) -> Tree:
    """Hash and check every file of an installed plugin or extension."""
    tree = read_tree(scan, directory, product, f"plugin:{directory}")
    item = scan.item("plugin", Category.SKILLS, name, product, directory, tree.digest(), source.label if source else "")
    hit = scan.indicators.source(source)
    if hit:
        scan.report("IOC-SOURCE" if hit.confirmed else "IOC-REPORTED", hit.description, path=directory, product=product,
                    evidence=[source.label if source else "", "Source: " + scan.indicators.cite(hit)])
    elif source is None:
        scan.report("SKL-SOURCE-UNKNOWN", "No marketplace or repository is recorded.", path=directory, product=product,
                    title="Plugin source is unknown", item=item, until_accepted=True)
    tree_findings(scan, tree, directory, product, item)
    return tree

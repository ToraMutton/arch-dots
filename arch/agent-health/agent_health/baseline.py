"""Accepted snapshots: loading, comparing and atomically replacing them."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from . import __version__
from .model import PROJECT, Category

if TYPE_CHECKING:
    from .scan import Scan

SCHEMA = 1
MAX_STATE_BYTES = 64 * 1024 * 1024
_FILE_KEYS = {"type": str, "sha256": str, "mode": int, "uid": int, "gid": int, "target": str, "category": str,
              "product": str, "item": str}
_ITEM_KEYS = {"kind": str, "category": str, "name": str, "product": str, "path": str, "fingerprint": str, "summary": str}


class StateProblem(Exception):
    """The message never quotes state contents."""


@dataclass
class Snapshot:
    scope: str
    root: str = ""
    accepted_at: str = ""
    files: dict[str, dict] = field(default_factory=dict)
    items: dict[str, dict] = field(default_factory=dict)

    def content(self) -> dict:
        return {"scope": self.scope, "root": self.root, "files": self.files, "items": self.items}

    def digest(self) -> str:
        return _digest(self.content())


def _digest(value: dict) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def project_id(root: Path) -> str:
    return hashlib.sha256(os.fsencode(root)).hexdigest()[:24]


def state_path(state_dir: Path, scope: str, root: Path | None) -> Path:
    return state_dir / "projects" / f"{project_id(root)}.json" if scope == PROJECT and root else state_dir / "global.json"


def load(path: Path, scope: str, root: str) -> Snapshot | None:
    """None means no baseline was accepted. Damage raises StateProblem."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise StateProblem(f"cannot open ({os.strerror(error.errno or 0)})") from None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise StateProblem("not a regular file owned by the current user")
        if info.st_mode & 0o022:
            raise StateProblem("writable by other users")
        data = handle.read(MAX_STATE_BYTES + 1)
    if len(data) > MAX_STATE_BYTES:
        raise StateProblem("unexpectedly large")
    try:
        raw = json.loads(data)
        checksum = raw.pop("checksum")
        if raw["schema_version"] != SCHEMA:
            raise StateProblem("unsupported schema version")
        if checksum != _digest(raw):
            raise StateProblem("checksum mismatch")
        dt.datetime.fromisoformat(raw["accepted_at"])
        for entries, keys in ((raw["files"], _FILE_KEYS), (raw["items"], _ITEM_KEYS)):
            for entry in entries.values():
                if set(entry) != set(keys) or any(type(entry[key]) is not kind for key, kind in keys.items()):
                    raise ValueError
        snapshot = Snapshot(raw["scope"], raw["root"], raw["accepted_at"], raw["files"], raw["items"])
    except StateProblem:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise StateProblem("not a valid snapshot") from None
    if (snapshot.scope, snapshot.root) != (scope, root):
        raise StateProblem("belongs to a different scope")
    return snapshot


def build(scan: Scan, scope: str) -> Snapshot:
    """Describe the current state. Only identities and redacted summaries are kept."""
    root = str(scan.project.root) if scope == PROJECT and scan.project else ""
    snapshot = Snapshot(scope, root)
    for (owner, path), record in sorted(scan.files.items()):
        if owner == scope:
            snapshot.files[path] = {"type": record.type, "sha256": record.sha256, "mode": record.mode, "uid": record.uid,
                                    "gid": record.gid, "target": record.target, "category": record.category.name,
                                    "product": record.product, "item": record.owner_item}
    for (owner, key), item in sorted(scan.items.items()):
        if owner == scope:
            snapshot.items[key] = {"kind": item.kind, "category": item.category.name, "name": item.name,
                                   "product": item.product, "path": item.path, "fingerprint": item.fingerprint,
                                   "summary": item.summary}
    previous = scan.baselines.get(scope)
    if previous and scope == PROJECT:
        # Entries that only apply to a sibling subdirectory stay accepted.
        for path in _elsewhere(scan, previous):
            snapshot.files.setdefault(path, previous.files[path])
        for key, item in previous.items.items():
            if key not in snapshot.items and _undiscovered(scan, scope, item["path"]):
                snapshot.items[key] = item
    return snapshot


def _undiscovered(scan: Scan, scope: str, path: str) -> bool:
    """True if a path still exists but this run had no reason to look at it."""
    if (scope, path) in scan.files or any(owner == scope and item.path == path for (owner, _), item in scan.items.items()):
        return False
    return os.path.lexists(path)


def _elsewhere(scan: Scan, previous: Snapshot) -> list[str]:
    return [path for path in previous.files if _undiscovered(scan, previous.scope, path)]


@dataclass
class Change:
    kind: str  # "new", "changed" or "removed"
    what: str  # item kind, or "file"
    category: Category
    product: str
    path: str
    name: str = ""
    details: list[str] = field(default_factory=list)


_NOUNS = {"skill": "skill", "plugin": "plugin", "mcp": "MCP server", "acp": "ACP agent", "hook": "hook",
          "permissions": "permission settings", "entry": "plugin entry"}


def title(change: Change) -> str:
    noun = _NOUNS.get(change.what, "file")
    if change.what == "permissions":
        return {"new": "Permission settings added", "changed": "Permission settings changed",
                "removed": "Permission settings removed"}[change.kind]
    if change.kind == "new":
        return f"New {noun} detected"
    return f"{noun[0].upper()}{noun[1:]} {'changed' if change.kind == 'changed' else 'removed'}"


def compare(before: Snapshot, after: Snapshot, scan: Scan) -> list[Change]:
    """List differences, folding files into the skill or plugin that owns them."""
    disabled = set(scan.config.disabled_products)
    changes: list[Change] = []
    folded: dict[str, list[str]] = {}
    for path in sorted(before.files.keys() | after.files.keys()):
        old, new = before.files.get(path), after.files.get(path)
        if old == new:
            continue
        entry = new or old
        assert entry is not None
        if entry["product"] in disabled:
            continue
        if new is None and os.path.lexists(path):
            continue  # unreadable (already reported) or no longer in use
        kind = "new" if old is None else "removed" if new is None else "changed"
        if entry["item"]:
            root = entry["item"].split(":", 1)[1]
            folded.setdefault(root, []).append(f"{kind}: {path.removeprefix(root + '/')}")
            continue
        details = []
        if old and new:
            details = [label for key, label in (("sha256", "content"), ("mode", "permissions"), ("uid", "owner"),
                                                ("gid", "group"), ("target", "link target"), ("type", "file type"))
                       if old[key] != new[key]]
        changes.append(Change(kind, "file", Category[entry["category"]], entry["product"], path,
                              details=["changed: " + ", ".join(details)] if details else []))
    for key in sorted(before.items.keys() | after.items.keys()):
        old, new = before.items.get(key), after.items.get(key)
        entry = new or old
        assert entry is not None
        files = folded.pop(entry["path"], []) if entry["kind"] in ("skill", "plugin") else []
        same = old is not None and new is not None and old["fingerprint"] == new["fingerprint"]
        if entry["product"] in disabled or (same and not files):
            continue
        if new is None and entry["path"] in scan.failed:
            continue  # the file exists but could not be evaluated, which is reported separately
        kind = "new" if old is None else "removed" if new is None else "changed"
        if new is None and _undiscovered(scan, before.scope, entry["path"]):
            if not files:
                continue
            kind = "changed"
        details = [entry["summary"]] if entry["summary"] else []
        changes.append(Change(kind, entry["kind"], Category[entry["category"]], entry["product"], entry["path"],
                              entry["name"], details + (files if kind == "changed" else [])))
    for root, files in folded.items():
        changes.append(Change("changed", "file", Category.SKILLS, "", root, details=files))
    return changes


# -- writing --------------------------------------------------------------------


def _open_dir(path: Path) -> int:
    """Create a private directory if needed and open it without following a link."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    info = os.fstat(fd)
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        os.close(fd)
        raise StateProblem("the state directory is not owned by you or is writable by others")
    return fd


def save_all(state_dir: Path, snapshots: list[Snapshot]) -> list[Path]:
    """Write every snapshot to a temporary file first, then rename them all."""
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    staged: list[tuple[int, str, str, Path]] = []
    handles: list[int] = []
    try:
        for snapshot in snapshots:
            target = state_path(state_dir, snapshot.scope, Path(snapshot.root) if snapshot.root else None)
            for directory in ([state_dir] if target.parent == state_dir else [state_dir, target.parent]):
                fd = _open_dir(directory)
                handles.append(fd)
            body = {"schema_version": SCHEMA, "tool_version": __version__, "accepted_at": now, **snapshot.content()}
            body["checksum"] = _digest(body)
            name = f".{target.name}.{os.getpid()}.{os.urandom(6).hex()}.tmp"
            out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
            staged.append((fd, name, target.name, target))
            with os.fdopen(out, "w", encoding="ascii") as handle:
                json.dump(body, handle, indent=1, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
        written = []
        while staged:
            fd, name, final, target = staged[0]
            # rename() replaces a link instead of writing through it.
            os.replace(name, final, src_dir_fd=fd, dst_dir_fd=fd)
            staged.pop(0)
            os.fsync(fd)
            written.append(target)
        return written
    except OSError as error:
        raise StateProblem(f"cannot write state ({os.strerror(error.errno or 0)})") from None
    finally:
        for fd, name, _, _ in staged:
            try:
                os.unlink(name, dir_fd=fd)
            except OSError:
                pass
        for fd in handles:
            os.close(fd)

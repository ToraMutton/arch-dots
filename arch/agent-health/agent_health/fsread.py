"""Bounded, read-only file access.

Every read goes through Reader, which refuses to leave the audited roots, to open
special files, or to exceed the configured budgets. Failures are raised as
ReadProblem so callers cannot mistake "not checked" for "nothing found".
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .model import FileRecord

_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY


@dataclass
class Limits:
    max_text_bytes: int = 4 * 1024 * 1024
    max_file_bytes: int = 64 * 1024 * 1024
    max_total_bytes: int = 512 * 1024 * 1024
    max_files: int = 20000
    max_depth: int = 12


class ReadProblem(Exception):
    """rule_id names the finding to report; str(self) is safe to display.

    once marks an exhausted budget, which affects every later file as well.
    """

    def __init__(self, rule_id: str, message: str, once: bool = False):
        super().__init__(message)
        self.rule_id = rule_id
        self.once = once


# Never opened, even through a link inside an audited directory.
_PRIVATE = (
    ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".mozilla", ".thunderbird", ".password-store",
    ".netrc", ".git-credentials", ".config/gcloud", ".config/gh", ".config/google-chrome", ".config/chromium",
    ".config/BraveSoftware", ".config/vivaldi", ".config/microsoft-edge", ".local/share/keyrings",
)
_PRIVATE_NAMES = frozenset({".credentials.json", "auth.json", "oauth_creds.json", "google_accounts.json",
                            "mcp-oauth-tokens.json", "id_rsa", "id_ed25519", "id_ecdsa"})


@dataclass
class Reader:
    home: Path
    roots: list[Path]
    limits: Limits = field(default_factory=Limits)
    files_seen: int = 0
    bytes_read: int = 0

    def __post_init__(self) -> None:
        self._private = [os.path.realpath(self.home / name) for name in _PRIVATE]
        self.set_roots(self.roots)

    def set_roots(self, roots: list[Path]) -> None:
        # A product directory that is itself a link to the home directory (or above)
        # must not turn the whole home directory into an audited root.
        home = Path(os.path.realpath(self.home))
        resolved = [Path(os.path.realpath(root)) for root in roots]
        self.roots = [root for root in resolved if root != home and root not in home.parents]

    # -- path checks -----------------------------------------------------------

    def lstat(self, path: Path) -> os.stat_result | None:
        """None means the path is confirmed absent; anything unclear raises."""
        try:
            return os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except (OSError, ValueError) as error:
            raise ReadProblem("INT-UNREADABLE", f"cannot inspect path ({_reason(error)})") from None

    def resolve(self, path: Path) -> Path:
        try:
            real = Path(os.path.realpath(path, strict=True))
        except (FileNotFoundError, NotADirectoryError):
            raise ReadProblem("INT-BROKEN-LINK", "the link target does not exist") from None
        except (OSError, ValueError) as error:
            if getattr(error, "errno", None) == errno.ELOOP:
                raise ReadProblem("INT-UNREADABLE", "the symbolic link is circular") from None
            raise ReadProblem("INT-UNREADABLE", f"cannot resolve path ({_reason(error)})") from None
        if self._is_private(real):
            raise ReadProblem("INT-OUTSIDE", "the target is a location reserved for credentials, which is never opened")
        if not self.in_scope(real):
            raise ReadProblem("INT-OUTSIDE", "the target is outside the audited directories")
        return real

    def in_scope(self, real: Path) -> bool:
        return not self._is_private(real) and any(_within(str(real), str(root)) for root in self.roots)

    def _is_private(self, real: Path) -> bool:
        return real.name in _PRIVATE_NAMES or any(_within(str(real), private) for private in self._private)

    # -- reading ---------------------------------------------------------------

    def _open(self, path: Path, kind) -> tuple[int, os.stat_result, Path]:
        """Open a resolved path and verify the descriptor is the file we checked."""
        real = self.resolve(path)
        try:
            if not kind(os.lstat(real).st_mode):
                raise ReadProblem("INT-SPECIAL", "not a regular file or directory")
            fd = os.open(real, _FLAGS)
        except OSError as error:
            raise ReadProblem("INT-UNREADABLE", f"cannot open ({_reason(error)})") from None
        try:
            info = os.fstat(fd)
            # A swapped parent directory or link would show up here.
            if not kind(info.st_mode) or os.readlink(f"/proc/self/fd/{fd}") != str(real):
                raise ReadProblem("INT-UNREADABLE", "the path changed while it was being opened")
        except OSError as error:
            os.close(fd)
            raise ReadProblem("INT-UNREADABLE", f"cannot verify open file ({_reason(error)})") from None
        except ReadProblem:
            os.close(fd)
            raise
        return fd, info, real

    def load(self, path: Path) -> tuple[FileRecord, bytes | None]:
        """Hash a file. Contents are returned only when small enough to analyse."""
        self.files_seen += 1
        if self.files_seen > self.limits.max_files:
            raise ReadProblem("INT-LIMIT", f"more than {self.limits.max_files} files; the rest was not checked", once=True)
        fd, info, _ = self._open(path, stat.S_ISREG)
        try:
            if info.st_size > self.limits.max_file_bytes:
                raise ReadProblem("INT-LIMIT", f"file is larger than {self.limits.max_file_bytes} bytes")
            digest, chunks, size = hashlib.sha256(), [], 0
            while chunk := os.read(fd, 1 << 20):
                size += len(chunk)
                self.bytes_read += len(chunk)
                if size > self.limits.max_file_bytes:
                    raise ReadProblem("INT-LIMIT", f"file is larger than {self.limits.max_file_bytes} bytes")
                if self.bytes_read > self.limits.max_total_bytes:
                    raise ReadProblem("INT-LIMIT", f"more than {self.limits.max_total_bytes} bytes in total; the rest was not checked",
                                      once=True)
                digest.update(chunk)
                if size <= self.limits.max_text_bytes:
                    chunks.append(chunk)
            data = b"".join(chunks) if size <= self.limits.max_text_bytes else None
        except OSError as error:
            raise ReadProblem("INT-UNREADABLE", f"cannot read ({_reason(error)})") from None
        finally:
            os.close(fd)
        record = FileRecord(path=str(path), type="file", sha256=digest.hexdigest(), size=size,
                            mode=stat.S_IMODE(info.st_mode), uid=info.st_uid, gid=info.st_gid)
        return record, data

    def link_record(self, path: Path, info: os.stat_result) -> FileRecord:
        try:
            target = os.readlink(path)
        except OSError as error:
            raise ReadProblem("INT-UNREADABLE", f"cannot read link ({_reason(error)})") from None
        return FileRecord(path=str(path), type="symlink", target=target, uid=info.st_uid, gid=info.st_gid)

    def listdir(self, path: Path) -> list[str]:
        fd, _, _ = self._open(path, stat.S_ISDIR)
        try:
            names = os.listdir(fd)
        except OSError as error:
            raise ReadProblem("INT-UNREADABLE", f"cannot list directory ({_reason(error)})") from None
        finally:
            os.close(fd)
        if len(names) > self.limits.max_files:
            raise ReadProblem("INT-LIMIT", f"directory has more than {self.limits.max_files} entries")
        return sorted(names)


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def _reason(error: Exception) -> str:
    number = getattr(error, "errno", None)
    return os.strerror(number) if number else type(error).__name__

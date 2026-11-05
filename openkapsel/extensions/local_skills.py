"""Explicit local Skill discovery, immutable startup index and safe text reads.

Scanning only opens named files; it never imports, executes, or installs anything.
The index belongs to exactly one host (Server or one Mapping Client).
"""
from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Mapping

from openkapsel.files.safe_paths import SafePathAccess

MAX_ROOTS = 8
MAX_SCAN_ENTRIES = 1024
MAX_SCAN_DEPTH = 4
MAX_SKILLS = 256
MAX_SKILL_BYTES = 128 * 1024
MAX_RESOURCE_BYTES = 128 * 1024
MAX_FRONTMATTER_BYTES = 16 * 1024
MAX_LIST_LIMIT = 100
_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
_RESOURCE_PREFIXES = frozenset({"references", "assets"})
_TEXT_EXTENSIONS = frozenset({".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".csv", ".xml", ".py", ".sh"})


def _access_for_root(root: Path):
    # Windows does not support Python dir_fd; reuse its native handle-pinned
    # implementation instead of relying on pathname rechecks.
    if os.name == "nt":
        from openkapsel.client_runtime.client_windows import WindowsPaths
        return WindowsPaths(root)
    return SafePathAccess((root,))


@contextmanager
def _guarded_scandir(access: Any, directory: Path):
    # Scanning must be anchored too: lexical os.scandir(directory) by itself
    # could follow a symlink swapped in after lstat, even when file reads are
    # no-follow. On Windows native handles pin each ancestor during enumeration.
    if os.name == "nt":
        with access.guard(directory, include_final=True):
            with os.scandir(directory) as entries:
                yield entries
    else:
        fd = access.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            with os.scandir(fd) as entries:
                yield entries
        finally:
            os.close(fd)


@dataclass(frozen=True)
class SkillSettings:
    enabled: bool = False
    directories: tuple[Path, ...] = ()


def parse_settings(config: Mapping[str, Any] | None) -> SkillSettings:
    """Require explicit operator-configured roots. No HOME/workspace sweep."""
    raw = (config or {}).get("local_extensions")
    if raw is None:
        return SkillSettings()
    if not isinstance(raw, dict) or set(raw) - {"enabled", "scan_on_start", "directories", "skills"}:
        raise ValueError("local_extensions supports enabled, scan_on_start, directories, skills")
    enabled = raw.get("enabled", False)
    if type(enabled) is not bool:
        raise ValueError("local_extensions.enabled must be boolean")
    if raw.get("scan_on_start", True) is not True:
        raise ValueError("Phase A requires local_extensions.scan_on_start=true")
    skills = raw.get("skills", {})
    if not isinstance(skills, dict) or set(skills) - {"load"} or skills.get("load", "metadata_only") != "metadata_only":
        raise ValueError("local_extensions.skills.load must be metadata_only")
    paths = raw.get("directories", [])
    if not isinstance(paths, list) or len(paths) > MAX_ROOTS:
        raise ValueError("local_extensions.directories must be a bounded array")
    roots = []
    for path in paths:
        if not isinstance(path, str) or not path.strip() or "\x00" in path:
            raise ValueError("local_extensions.directories entries must be paths")
        candidate = Path(path).expanduser()
        if not candidate.is_absolute():
            raise ValueError("local_extensions.directories must be absolute paths")
        roots.append(candidate.absolute())
    if len(set(roots)) != len(roots):
        raise ValueError("local_extensions.directories has duplicate roots")
    if enabled and not roots:
        raise ValueError("enabled local_extensions requires directories")
    return SkillSettings(enabled, tuple(roots))


@dataclass(frozen=True)
class SkillRecord:
    name: str
    description: str
    root: Path
    directory: Path
    content_hash: str


class SkillRegistry:
    """A single immutable generation, independent of the Mapping transport."""

    def __init__(self, settings: SkillSettings):
        self.settings = settings
        self.generation = 1
        self.errors = 0
        self.conflicts: frozenset[str] = frozenset()
        self._roots: dict[Path, Any] = {}
        records: dict[str, SkillRecord] = {}
        conflicts: set[str] = set()
        if settings.enabled:
            for root in settings.directories:
                self._scan_root(root, records, conflicts)
        self.conflicts = frozenset(conflicts)
        self.records = MappingProxyType(records)

    @staticmethod
    def _regular(st: os.stat_result) -> bool:
        return stat.S_ISREG(st.st_mode) and not bool(
            getattr(st, "st_file_attributes", 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        )

    @staticmethod
    def _directory(st: os.stat_result) -> bool:
        return stat.S_ISDIR(st.st_mode) and not bool(
            getattr(st, "st_file_attributes", 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        )

    def _scan_root(self, root: Path, records: dict[str, SkillRecord], conflicts: set[str]) -> None:
        try:
            if not self._directory(root.lstat()) or root.is_symlink():
                raise OSError(errno.EACCES, "invalid Skill root")
            access = _access_for_root(root)
            self._roots[root] = access
        except OSError:
            self.errors += 1
            return

        stack = [(root, 0)]
        visited = 0
        while stack and len(records) < MAX_SKILLS:
            directory, depth = stack.pop()
            if depth:
                try:
                    if not self._directory(directory.lstat()):
                        self.errors += 1
                        continue
                except OSError:
                    self.errors += 1
                    continue
            skill_path = directory / "SKILL.md"
            try:
                st = skill_path.lstat()
            except FileNotFoundError:
                st = None
            except OSError:
                self.errors += 1
                st = None
            if st is not None:
                try:
                    if not self._regular(st):
                        raise ValueError("SKILL.md must be a regular file")
                    content = self._read(access, skill_path, MAX_SKILL_BYTES)
                    name, description = self._parse_frontmatter(content)
                    record = SkillRecord(name, description, root, directory, hashlib.sha256(content).hexdigest())
                    if name in records or name in conflicts:
                        records.pop(name, None)
                        conflicts.add(name)
                        self.errors += 1
                    else:
                        records[name] = record
                except (OSError, ValueError, UnicodeError):
                    self.errors += 1
                # A Skill's references/assets/scripts are never scanned as children.
                continue
            if depth >= MAX_SCAN_DEPTH:
                continue
            try:
                with _guarded_scandir(access, directory) as iterator:
                    entries = []
                    for entry in iterator:
                        visited += 1
                        if visited > MAX_SCAN_ENTRIES:
                            self.errors += 1
                            return
                        if entry.name.startswith(".") or entry.name in {"node_modules", "__pycache__", "venv", "build"}:
                            continue
                        if entry.is_dir(follow_symlinks=False) and not entry.is_symlink():
                            if self._directory(entry.stat(follow_symlinks=False)):
                                entries.append(directory / entry.name)
                stack.extend((item, depth + 1) for item in sorted(entries, reverse=True))
            except OSError:
                self.errors += 1

    @staticmethod
    def _read(access: Any, path: Path, limit: int) -> bytes:
        fd = access.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        try:
            st = os.fstat(fd)
            if not SkillRegistry._regular(st) or st.st_size > limit:
                raise OSError(errno.EFBIG, "Skill resource must be a bounded regular file")
            content = bytearray()
            while len(content) <= limit:
                chunk = os.read(fd, min(65536, limit + 1 - len(content)))
                if not chunk:
                    break
                content.extend(chunk)
            if len(content) > limit:
                raise OSError(errno.EFBIG, "Skill resource too large")
            return bytes(content)
        finally:
            os.close(fd)

    @staticmethod
    def _parse_frontmatter(content: bytes) -> tuple[str, str]:
        if not content.startswith(b"---\n") and not content.startswith(b"---\r\n"):
            raise ValueError("Skill requires YAML frontmatter")
        # Decode the entire already-bounded file; slicing arbitrary UTF-8
        # bytes at 16 KiB may split a character in the Markdown body.
        lines = content.decode("utf-8").splitlines()
        try:
            end = next(index for index, line in enumerate(lines[1:], 1) if line.strip() == "---")
        except StopIteration:
            raise ValueError("Skill frontmatter missing closing delimiter") from None
        if len("\n".join(lines[:end]).encode("utf-8")) > MAX_FRONTMATTER_BYTES:
            raise ValueError("Skill frontmatter too large")
        # PyYAML is a client/server extra, not a base dependency. Import only
        # when an explicitly enabled directory contains SKILL.md.
        try:
            import yaml
        except ImportError:
            raise ValueError("Skill parsing requires PyYAML") from None
        try:
            meta = yaml.safe_load("\n".join(lines[1:end]))
        except yaml.YAMLError:
            raise ValueError("invalid Skill YAML frontmatter") from None
        if not isinstance(meta, dict):
            raise ValueError("Skill frontmatter must be an object")
        name, description = meta.get("name"), meta.get("description")
        if not isinstance(name, str) or not _NAME.fullmatch(name) or len(name) > 64:
            raise ValueError("invalid Skill name")
        if not isinstance(description, str) or not 1 <= len(description.strip()) <= 1024:
            raise ValueError("invalid Skill description")
        return name, description.strip()

    def _record(self, name: Any, expected_hash: Any = None) -> SkillRecord:
        if not isinstance(name, str) or name not in self.records:
            raise OSError(errno.ENOENT, "Skill does not exist")
        record = self.records[name]
        if expected_hash is not None and expected_hash != record.content_hash:
            raise OSError(errno.EAGAIN, "Skill index changed; restart to rescan")
        return record

    def _check_current(self, record: SkillRecord) -> bytes:
        try:
            content = self._read(self._roots[record.root], record.directory / "SKILL.md", MAX_SKILL_BYTES)
        except OSError:
            raise OSError(errno.EAGAIN, "Skill source changed; restart to rescan") from None
        if hashlib.sha256(content).hexdigest() != record.content_hash:
            raise OSError(errno.EAGAIN, "Skill source changed; restart to rescan")
        return content

    def list(self, *, offset: int = 0, limit: int = 50, origin: str) -> dict[str, Any]:
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= MAX_LIST_LIMIT:
            raise OSError(errno.EINVAL, "invalid Skill pagination")
        names = sorted(self.records)
        return {
            "items": [{"id": name, "name": name, "description": self.records[name].description,
                       "hash": self.records[name].content_hash, "origin": origin, "status": "available"}
                      for name in names[offset:offset+limit]],
            "total": len(names), "offset": offset, "limit": limit,
            "generation": self.generation, "errors": self.errors,
            "conflicts": sorted(self.conflicts)[:MAX_LIST_LIMIT],
        }

    def read(self, name: str, *, expected_hash: str | None = None, origin: str) -> dict[str, Any]:
        record = self._record(name, expected_hash)
        return {"id": name, "origin": origin, "hash": record.content_hash,
                "generation": self.generation, "content": self._check_current(record).decode("utf-8")}

    def resource(self, name: str, path: str, *, expected_hash: str | None = None, origin: str) -> dict[str, Any]:
        record = self._record(name, expected_hash)
        if not isinstance(path, str) or not path or len(path) > 512 or "\\" in path or "\x00" in path or path.startswith("/"):
            raise OSError(errno.EINVAL, "invalid Skill resource path")
        parts = path.split("/")
        if len(parts) < 2 or len(parts) > 10 or parts[0] not in _RESOURCE_PREFIXES or any(
            part in {"", ".", ".."} or part.startswith(".") or ":" in part for part in parts
        ):
            raise OSError(errno.EACCES, "Skill resource path not allowed")
        if PurePosixPath(parts[-1]).suffix.lower() not in _TEXT_EXTENSIONS:
            raise OSError(errno.EACCES, "only Skill text resources are readable")
        self._check_current(record)
        try:
            content = self._read(self._roots[record.root], record.directory.joinpath(*parts), MAX_RESOURCE_BYTES)
            decoded = content.decode("utf-8")
        except (OSError, UnicodeError):
            raise OSError(errno.ENOENT, "Skill resource is unavailable") from None
        if "\x00" in decoded:
            raise OSError(errno.EACCES, "binary Skill resource not allowed")
        return {"id": name, "origin": origin, "hash": record.content_hash,
                "generation": self.generation, "path": path, "content": decoded}

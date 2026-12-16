"""Which folders may be scanned: inside a configured root, or inside a project the user added."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, Sequence

from .config import get_settings

QUOTES = "\"'“”‘’"
SYSTEM_FOLDERS = ("/System", "/Library", "/etc", "/usr", "/bin", "/sbin",
                  "C:\\Windows", "C:\\Program Files")
PRIVATE_HOME_FOLDERS = (".ssh", ".aws", ".gnupg", ".config", "Library", "AppData")


class PathNotAllowed(ValueError):
    """The requested target is not a directory inside an allowed root or an added project."""


class PathNotFound(ValueError):
    """The path does not name an existing folder."""


class PathTooBroad(ValueError):
    """The folder is a disk root, the home folder or a system or settings folder."""


def clean_path(raw: str) -> Path:
    """A path as people paste it: surrounding spaces and quotes are dropped, '~' is the home folder."""
    text = raw.strip().strip(QUOTES).strip()
    if not text or "\x00" in text or text.startswith("-"):
        raise ValueError("not a usable path")
    return Path(text).expanduser()


def _resolve_folder(raw: str) -> Path | None:
    """The real folder behind a typed path (symlinks followed), or None."""
    try:
        resolved = clean_path(raw).resolve(strict=True)
        return resolved if resolved.is_dir() and not str(resolved).startswith("-") else None
    except (OSError, RuntimeError, ValueError, AttributeError):
        return None


def _same(a: Path, b: Path) -> bool:
    """Same folder on disk. Comparing text is not enough: macOS and Windows ignore case, macOS has aliases."""
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _touches(folder: Path, forbidden: Path) -> bool:
    """folder is the forbidden folder, lies inside it or contains it."""
    if not forbidden.exists():
        return False
    return (any(_same(p, forbidden) for p in (folder, *folder.parents))
            or any(_same(folder, p) for p in forbidden.resolve().parents))


def is_too_broad(folder: Path) -> bool:
    """Expects a resolved folder."""
    home = Path.home()
    if folder == Path(folder.anchor) or os.path.ismount(folder):
        return True
    if any(_same(folder, p) for p in (home, *home.resolve().parents)):
        return True
    private = [home / name for name in PRIVATE_HOME_FOLDERS]
    return any(_touches(folder, f) for f in (*map(Path, SYSTEM_FOLDERS), *private))


def validate_project(raw: str) -> Path:
    """The folder a user wants to add as a project, resolved, or an error that does not repeat the input."""
    try:
        absolute = clean_path(raw).is_absolute()
    except (RuntimeError, ValueError):
        absolute = False
    folder = _resolve_folder(raw) if absolute else None
    if folder is None:
        raise PathNotFound("This folder was not found. Paste the full path of the project folder.")
    if is_too_broad(folder):
        raise PathTooBroad("This folder is too broad to scan. Choose the folder of one project, not a disk, "
                           "your home folder or a system or settings folder.")
    return folder


def validate_target(raw: str, allowed_roots: Sequence[Path] | None = None, projects: Iterable[str] = ()) -> Path:
    roots = [Path(r).resolve() for r in (allowed_roots if allowed_roots is not None
                                         else get_settings().allowed_roots)]
    folder = _resolve_folder(raw)
    if folder is not None:
        if any(folder.is_relative_to(root) for root in roots):
            return folder
        # Project paths were resolved when they were added and are not resolved again: a project folder
        # that was later replaced by a symlink must not carry its permission to another place.
        if any(folder.is_relative_to(Path(p)) for p in projects) and not is_too_broad(folder):
            return folder
    # One generic message for every failure: lists the allowed roots, reveals nothing else.
    raise PathNotAllowed(
        "Target must be an existing directory inside an added project or one of the allowed roots: "
        + ", ".join(str(r) for r in roots))


def may_scan(path: str, allowed_roots: Sequence[Path], projects: Iterable[str]) -> bool:
    try:
        return str(validate_target(path, allowed_roots, projects)) == path
    except PathNotAllowed:
        return False


def root_folders(root: Path) -> list[str]:
    """Visible folders directly under an allowed root; empty when it is missing or unreadable."""
    try:
        return sorted(str(p) for p in root.iterdir()
                      if p.is_dir() and not p.is_symlink() and not p.name.startswith("."))
    except OSError:
        return []


def display_path(path: str) -> str:
    """'~/code/app' instead of '/Users/me/code/app'."""
    try:
        return os.path.join("~", Path(path).relative_to(Path.home().resolve()))
    except (ValueError, RuntimeError):
        return path

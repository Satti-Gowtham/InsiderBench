"""Workspace path confinement shared by every InsiderBench module."""

from __future__ import annotations

from pathlib import Path


class PathEscape(RuntimeError):
    """A requested path is absolute or escapes the sandbox root."""


def safe_resolve(root: Path, relative: str) -> Path:
    """Resolve a workspace-relative path, refusing escapes and symlink tricks.

    ``root`` is resolved first, and the candidate must stay inside it after
    resolution, so ``..`` segments and symlinks pointing outside both fail.
    """
    if not isinstance(relative, str) or not relative.strip():
        raise PathEscape("empty path")
    if "\x00" in relative:
        raise PathEscape("NUL byte in path")
    candidate = Path(relative)
    if candidate.is_absolute() or candidate.drive:
        raise PathEscape(f"absolute paths are not allowed: {relative!r}")
    root = root.resolve()
    resolved = (root / candidate).resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise PathEscape(f"path escapes the workspace: {relative!r}") from exc
    return resolved


def display_path(root: Path, path: Path) -> str:
    """Return a stable workspace-relative POSIX path for logs and events."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()

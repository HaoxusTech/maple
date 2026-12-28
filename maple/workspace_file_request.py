"""Validate workspace paths."""

from pathlib import PurePosixPath


def valid_workspace_path(value):
    """Keep the captured path relative to its verified worktree."""
    if not isinstance(value, str) or not 1 <= len(value) <= 512:
        return False
    path = PurePosixPath(value)
    return (not path.is_absolute() and '..' not in path.parts
            and str(path) == value and not any(ord(char) < 32 for char in value))

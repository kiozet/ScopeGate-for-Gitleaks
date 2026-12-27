import re

from gitleaks_exceptions.errors import PathError

_CONTROL_PATTERN = re.compile(r"[\x00-\x1f\x7f]")
_DRIVE_PREFIX = re.compile(r"[A-Za-z]:")


def validate_repo_path(value: object) -> str:
    if not isinstance(value, str):
        raise PathError("path: expected a string")
    if _CONTROL_PATTERN.search(value):
        raise PathError("path: control characters are not allowed")
    if "\\" in value:
        raise PathError("path: backslashes are not allowed")
    if value.startswith("/"):
        raise PathError("path: absolute paths are not allowed")
    if _DRIVE_PREFIX.match(value):
        raise PathError("path: drive prefixes are not allowed")
    segments = value.split("/")
    if any(segment == "" for segment in segments):
        raise PathError("path: empty segments are not allowed")
    if any(segment in (".", "..") for segment in segments):
        raise PathError("path: relative segments are not allowed")
    return value
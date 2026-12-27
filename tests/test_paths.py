import pytest

from gitleaks_exceptions import PathError, validate_repo_path

PRESERVED_PATHS = [
    "README.md",
    "src/main.py",
    "a/b/c/d.txt",
    "File.TXT",
    "café/naïve.txt",
    "with spaces/file name.txt",
    "config/.env",
    "file",
    "a/b",
]

REJECTED_PATHS = [
    "/absolute/path",
    "//double-leading",
    "/a/b",
    "C:/drive/x",
    "c:x",
    "D:x",
    "a\\b",
    "\\windows\\file",
    "",
    "a//b",
    "a//b//c",
    ".",
    "..",
    "./a",
    "a/..",
    "../a",
    "a/./b",
    "a/../b",
    "a\x00b",
    "\x00",
    "a\tb",
    "a\nb",
    "a\x1bb",
    "a\x7f",
]

NON_STRING_PATHS = [
    None,
    123,
    1.5,
    True,
    b"README.md",
    ["a"],
    {"path": "a"},
]


@pytest.mark.parametrize("path", PRESERVED_PATHS)
def test_validate_repo_path_preserves_exact_value(path):
    assert validate_repo_path(path) == path


@pytest.mark.parametrize("path", REJECTED_PATHS)
def test_validate_repo_path_rejects_invalid(path):
    with pytest.raises(PathError) as excinfo:
        validate_repo_path(path)
    assert excinfo.value.code == "PATH_INVALID"


@pytest.mark.parametrize("path", NON_STRING_PATHS)
def test_validate_repo_path_rejects_non_string(path):
    with pytest.raises(PathError) as excinfo:
        validate_repo_path(path)
    assert excinfo.value.code == "PATH_INVALID"
    assert "expected a string" in str(excinfo.value)


def test_validate_repo_path_rejects_control_characters_without_leaking():
    with pytest.raises(PathError) as excinfo:
        validate_repo_path("secret\x00value")
    assert "\x00" not in str(excinfo.value)
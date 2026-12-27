import os
import re
import shutil
import stat
import subprocess
import tempfile
import tomllib
from contextlib import contextmanager
from dataclasses import dataclass, field

from gitleaks_exceptions.errors import ScannerError

PINNED_VERSION = "8.30.1"
ALLOWED_PROFILES = ("default", "custom")
VERSION_TIMEOUT_SECONDS = 30
SCAN_TIMEOUT_SECONDS = 300
MAX_REPORT_BYTES = 10 * 1024 * 1024
MAX_LOG_BYTES = 64 * 1024
_LEAKS_FOUND_PATTERN = re.compile(r"\d{1,2}:\d{2}[AP]M WRN leaks found: ([1-9][0-9]*)")


@dataclass(frozen=True, slots=True)
class ScanResult:
    raw_report: bytes = field(repr=False)
    exit_status: int
    expected_count: int = 0


def _require_absolute_path(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value or not os.path.isabs(value):
        raise ScannerError(f"{field_name}: not an absolute path")
    if value.startswith("//"):
        raise ScannerError(f"{field_name}: not a canonical Linux path")
    if os.path.normpath(value) != value:
        raise ScannerError(f"{field_name}: not a canonical Linux path")
    return value


def _validate_binary(path: str) -> None:
    try:
        info = os.lstat(path)
    except OSError:
        raise ScannerError("binary: not accessible") from None
    if not stat.S_ISREG(info.st_mode):
        raise ScannerError("binary: not a regular file")
    if not os.access(path, os.X_OK):
        raise ScannerError("binary: not executable")


def _validate_checkout(path: str) -> None:
    try:
        info = os.lstat(path)
    except OSError:
        raise ScannerError("checkout: not accessible") from None
    if not stat.S_ISDIR(info.st_mode):
        raise ScannerError("checkout: not a directory")
    if os.path.lexists(os.path.join(path, ".gitleaksignore")):
        raise ScannerError("checkout: root .gitleaksignore not allowed")


def _reject_symlink_ancestors(path: str, field: str) -> None:
    parent = os.path.dirname(path)
    while True:
        try:
            info = os.lstat(parent)
        except OSError:
            return
        if stat.S_ISLNK(info.st_mode):
            raise ScannerError(f"{field}: path ancestor is a symlink")
        root = os.path.dirname(parent)
        if root == parent:
            return
        parent = root


def _reject_inside_checkout(path: str, checkout: str, field: str) -> None:
    normalized_path = os.path.normpath(path)
    normalized_checkout = os.path.normpath(checkout)
    if normalized_path == normalized_checkout:
        raise ScannerError(f"{field}: inside checkout")
    suffix = "" if normalized_checkout.endswith(os.sep) else os.sep
    prefix = normalized_checkout + suffix
    if normalized_path.startswith(prefix):
        raise ScannerError(f"{field}: inside checkout")


def validate_registry_location(registry: str, checkout: str) -> None:
    target = _require_absolute_path(checkout, "checkout")
    if registry.startswith("//"):
        raise ScannerError("registry: not a canonical Linux path")
    root = os.path.abspath(registry)
    _reject_inside_checkout(root, target, "registry")
    _reject_inside_checkout(target, root, "checkout")


@contextmanager
def _private_directory(checkout: str, prefix: str):
    try:
        parent = os.path.realpath(tempfile.gettempdir(), strict=True)
        _reject_inside_checkout(parent, checkout, "temporary storage")
        workdir = tempfile.mkdtemp(prefix=prefix, dir=parent)
    except OSError:
        raise ScannerError("scanner: private storage unavailable") from None
    try:
        yield workdir
    finally:
        try:
            shutil.rmtree(workdir)
        except OSError:
            raise ScannerError("scanner: private storage cleanup failed") from None


def _validate_config(config_root: object, profile: object, checkout: str) -> str:
    if not isinstance(profile, str) or profile not in ALLOWED_PROFILES:
        raise ScannerError("profile: not allowlisted")
    root = _require_absolute_path(config_root, "config_root")
    _reject_symlink_ancestors(root, "config_root")
    _reject_inside_checkout(root, checkout, "config_root")
    try:
        info = os.lstat(root)
    except OSError:
        raise ScannerError("config: not accessible") from None
    if not stat.S_ISDIR(info.st_mode):
        raise ScannerError("config: not accessible")
    path = os.path.join(root, f"gitleaks-{profile}.toml")
    try:
        info = os.lstat(path)
    except OSError:
        raise ScannerError("config: not accessible") from None
    if not stat.S_ISREG(info.st_mode):
        raise ScannerError("config: not a regular file")
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError):
        raise ScannerError("scanner: invalid configuration") from None
    for table_name, table in data.items():
        if table_name.lower() != "extend" or not isinstance(table, dict):
            continue
        for key in table:
            if key.lower() == "path":
                raise ScannerError("config: extend.path not allowed")
    return path


def _open_private(path: str):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        return os.fdopen(fd, "wb")
    except OSError:
        os.close(fd)
        raise ScannerError("scanner: could not open output file") from None


def _read_capped(path: str, max_bytes: int) -> bytes:
    try:
        size = os.lstat(path).st_size
    except OSError:
        raise ScannerError("scanner: output not readable") from None
    if size > max_bytes:
        raise ScannerError("scanner: output exceeds size limit") from None
    with open(path, "rb") as handle:
        return handle.read(max_bytes)


def _run_captured(
    argv: list[str],
    cwd: str,
    timeout: float,
    report_cap: int,
    log_cap: int,
) -> tuple[int, bytes, bytes]:
    with _private_directory(cwd, "gitleaks-scan-") as workdir:
        report_path = os.path.join(workdir, "report.out")
        log_path = os.path.join(workdir, "scan.log")
        with _open_private(report_path) as report_handle, _open_private(log_path) as log_handle:
            try:
                completed = subprocess.run(
                    argv,
                    cwd=cwd,
                    env={},
                    stdin=subprocess.DEVNULL,
                    stdout=report_handle,
                    stderr=log_handle,
                    timeout=timeout,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                raise ScannerError("scanner: timed out") from None
            except OSError:
                raise ScannerError("scanner: could not run scanner") from None
        exit_status = completed.returncode
        report = _read_capped(report_path, report_cap)
        log = _read_capped(log_path, log_cap)
        return exit_status, report, log



def _check_version(binary: str, checkout: str) -> None:
    exit_status, out, log = _run_captured(
        [binary, "version"],
        checkout,
        VERSION_TIMEOUT_SECONDS,
        MAX_LOG_BYTES,
        MAX_LOG_BYTES,
    )
    if exit_status != 0:
        raise ScannerError("scanner: version check failed")
    if log:
        raise ScannerError("scanner: unexpected version output")
    try:
        version = out.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise ScannerError("scanner: invalid version output") from None
    if version != PINNED_VERSION:
        raise ScannerError("scanner: version mismatch")


def _build_argv(config_path: str, ignore_path: str) -> list[str]:
    return [
        "dir",
        "--config",
        config_path,
        "--exit-code",
        "23",
        "--ignore-gitleaks-allow",
        "--gitleaks-ignore-path",
        ignore_path,
        "--report-format",
        "json",
        "--report-path",
        "-",
        "--log-level",
        "warn",
        "--no-banner",
        "--no-color",
        "--max-decode-depth",
        "0",
        "--max-archive-depth",
        "0",
        "--",
        ".",
    ]


def _validate_scan_result(exit_status: int, log: bytes) -> int:
    if exit_status not in (0, 23):
        raise ScannerError(f"scanner: unexpected exit status {exit_status}")
    if exit_status == 0:
        if log:
            raise ScannerError("scanner: unexpected scanner output")
        return 0
    try:
        text = log.decode("utf-8")
    except UnicodeDecodeError:
        raise ScannerError("scanner: unexpected scanner output") from None
    if text.endswith("\n"):
        text = text[:-1]
    match = _LEAKS_FOUND_PATTERN.fullmatch(text)
    if match is None:
        raise ScannerError("scanner: unexpected scanner output")
    return int(match.group(1))


def run_scan(
    binary: object,
    checkout: object,
    config_root: object,
    profile: object,
) -> ScanResult:
    binary_path = _require_absolute_path(binary, "binary")
    checkout_path = _require_absolute_path(checkout, "checkout")
    _reject_symlink_ancestors(binary_path, "binary")
    _reject_symlink_ancestors(checkout_path, "checkout")
    _reject_inside_checkout(binary_path, checkout_path, "binary")
    _validate_binary(binary_path)
    _validate_checkout(checkout_path)
    config_path = _validate_config(config_root, profile, checkout_path)
    _check_version(binary_path, checkout_path)
    with _private_directory(checkout_path, "gitleaks-ignore-") as workdir:
        ignore_path = os.path.join(workdir, "empty.ignore")
        try:
            fd = os.open(ignore_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except OSError:
            raise ScannerError("scanner: could not create ignore file") from None
        os.close(fd)
        argv = [binary_path] + _build_argv(config_path, ignore_path)
        exit_status, report, log = _run_captured(
            argv,
            checkout_path,
            SCAN_TIMEOUT_SECONDS,
            MAX_REPORT_BYTES,
            MAX_LOG_BYTES,
        )
        expected_count = _validate_scan_result(exit_status, log)
        return ScanResult(
            raw_report=report, exit_status=exit_status, expected_count=expected_count
        )

import json
import os
import re
import secrets
import sys
from pathlib import Path

import pytest

from gitleaks_exceptions import scanner
from gitleaks_exceptions.errors import ScannerError

REPO_ROOT = Path(__file__).resolve().parents[2]
BINARY = REPO_ROOT / ".tools" / "gitleaks"
CONFIGS = REPO_ROOT / "configs"

REAL_FIXTURES = (
    BINARY.is_file()
    and os.access(BINARY, os.X_OK)
    and (CONFIGS / "gitleaks-default.toml").is_file()
    and (CONFIGS / "gitleaks-custom.toml").is_file()
)


def write_fake(tmp_path, body: str, name: str = "fake-gitleaks") -> str:
    path = tmp_path / name
    path.write_text(f"#!{sys.executable}\n{body}")
    path.chmod(0o755)
    return str(path)


def contract_body() -> str:
    return f"""
import json
import os
import sys

if sys.argv[1] == "version":
    print("{scanner.PINNED_VERSION}")
    sys.exit(0)

raw_env = open("/proc/self/environ", "rb").read().decode("utf-8", "replace")
capture = {{
    "argv": sys.argv,
    "env": dict(
        item.split("=", 1) for item in raw_env.split("\\0") if item
    ),
    "cwd": os.getcwd(),
}}
target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "capture.json")
with open(target, "w") as handle:
    json.dump(capture, handle)
print("[]")
"""


def fake_after_version(tmp_path, tail: str) -> str:
    body = f"""
import sys

if sys.argv[1] == "version":
    print("{scanner.PINNED_VERSION}")
    sys.exit(0)
{tail}
"""
    return write_fake(tmp_path, body)


def run_contract_scan(tmp_path, checkout_dir, config_dir):
    binary = write_fake(tmp_path, contract_body())
    result = scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")
    with open(tmp_path / "capture.json") as handle:
        capture = json.load(handle)
    return result, binary, capture


@pytest.fixture
def fake_binary(tmp_path):
    return write_fake(tmp_path, "import sys\nsys.exit(0)\n")


@pytest.fixture
def checkout_dir(tmp_path):
    path = tmp_path / "checkout"
    path.mkdir()
    return path


@pytest.fixture
def config_dir(tmp_path):
    path = tmp_path / "configs"
    path.mkdir()
    (path / "gitleaks-default.toml").write_text("[extend]\nuseDefault = true\n")
    (path / "gitleaks-custom.toml").write_text("[extend]\nuseDefault = true\n")
    return path


@pytest.fixture
def clean_snapshot(tmp_path):
    path = tmp_path / "clean-checkout"
    path.mkdir()
    return path


@pytest.fixture
def leaky_snapshot(tmp_path):
    path = tmp_path / "leaky-checkout"
    path.mkdir()
    (path / "probe.txt").write_text("probe_token=synthetic_" + secrets.token_hex(12) + "\n")
    return path


def test_scan_rejects_relative_binary(checkout_dir, config_dir):
    with pytest.raises(ScannerError, match=re.escape("binary: not an absolute path")):
        scanner.run_scan("relative/gitleaks", str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_relative_checkout(fake_binary, config_dir):
    with pytest.raises(ScannerError, match=re.escape("checkout: not an absolute path")):
        scanner.run_scan(fake_binary, "relative/checkout", str(config_dir), "default")


def test_scan_rejects_relative_config_root(fake_binary, checkout_dir):
    with pytest.raises(ScannerError, match=re.escape("config_root: not an absolute path")):
        scanner.run_scan(fake_binary, str(checkout_dir), "relative/configs", "default")


def test_scan_rejects_non_canonical_binary(fake_binary, checkout_dir, config_dir):
    directory = os.path.dirname(fake_binary)
    binary = os.path.join(directory, ".", os.path.basename(fake_binary))
    with pytest.raises(
        ScannerError, match=re.escape("binary: not a canonical Linux path")
    ):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_non_canonical_checkout(fake_binary, checkout_dir, config_dir):
    checkout = str(checkout_dir) + "/."
    with pytest.raises(
        ScannerError, match=re.escape("checkout: not a canonical Linux path")
    ):
        scanner.run_scan(fake_binary, checkout, str(config_dir), "default")


def test_scan_rejects_non_canonical_config_root(fake_binary, checkout_dir, config_dir):
    config_root = str(config_dir) + "/."
    with pytest.raises(
        ScannerError, match=re.escape("config_root: not a canonical Linux path")
    ):
        scanner.run_scan(fake_binary, str(checkout_dir), config_root, "default")


def test_scan_rejects_double_slash_binary(fake_binary, checkout_dir, config_dir):
    binary = "/" + fake_binary
    with pytest.raises(
        ScannerError, match=re.escape("binary: not a canonical Linux path")
    ):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_double_slash_checkout(fake_binary, checkout_dir, config_dir):
    checkout = "/" + str(checkout_dir)
    with pytest.raises(
        ScannerError, match=re.escape("checkout: not a canonical Linux path")
    ):
        scanner.run_scan(fake_binary, checkout, str(config_dir), "default")


def test_scan_rejects_double_slash_config_root(fake_binary, checkout_dir, config_dir):
    config_root = "/" + str(config_dir)
    with pytest.raises(
        ScannerError, match=re.escape("config_root: not a canonical Linux path")
    ):
        scanner.run_scan(fake_binary, str(checkout_dir), config_root, "default")


@pytest.mark.parametrize("profile", ["evil", "../default", ""])
def test_scan_rejects_profile_outside_allowlist(fake_binary, checkout_dir, config_dir, profile):
    with pytest.raises(ScannerError, match=re.escape("profile: not allowlisted")):
        scanner.run_scan(fake_binary, str(checkout_dir), str(config_dir), profile)


@pytest.mark.parametrize("kind", ["file", "symlink"])
def test_scan_rejects_root_gitleaks_ignored(fake_binary, checkout_dir, config_dir, kind):
    ignore = checkout_dir / ".gitleaksignore"
    if kind == "file":
        ignore.write_text("synthetic entry\n")
    else:
        os.symlink("/nonexistent/synthetic-target", ignore)
    with pytest.raises(
        ScannerError, match=re.escape("checkout: root .gitleaksignore not allowed")
    ):
        scanner.run_scan(fake_binary, str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_symlinked_binary(fake_binary, tmp_path, checkout_dir, config_dir):
    link = tmp_path / "fake-gitleaks-link"
    os.symlink(fake_binary, link)
    with pytest.raises(ScannerError, match=re.escape("binary: not a regular file")):
        scanner.run_scan(str(link), str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_file_checkout(fake_binary, tmp_path, config_dir):
    target = tmp_path / "not-a-dir"
    target.write_text("synthetic\n")
    with pytest.raises(ScannerError, match=re.escape("checkout: not a directory")):
        scanner.run_scan(fake_binary, str(target), str(config_dir), "default")


def test_scan_rejects_symlinked_checkout(fake_binary, tmp_path, checkout_dir, config_dir):
    link = tmp_path / "checkout-link"
    os.symlink(checkout_dir, link)
    with pytest.raises(ScannerError, match=re.escape("checkout: not a directory")):
        scanner.run_scan(fake_binary, str(link), str(config_dir), "default")


def test_scan_rejects_binary_inside_checkout(fake_binary, checkout_dir, config_dir):
    binary = write_fake(checkout_dir, "import sys\nsys.exit(0)\n", name="gitleaks")
    with pytest.raises(ScannerError, match=re.escape("binary: inside checkout")):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_config_root_inside_checkout(fake_binary, checkout_dir):
    config_root = checkout_dir / "configs"
    config_root.mkdir()
    (config_root / "gitleaks-default.toml").write_text("[extend]\nuseDefault = true\n")
    with pytest.raises(ScannerError, match=re.escape("config_root: inside checkout")):
        scanner.run_scan(fake_binary, str(checkout_dir), str(config_root), "default")


def test_scan_rejects_symlinked_binary_ancestor(fake_binary, tmp_path, checkout_dir, config_dir):
    alias = tmp_path / "binary-alias"
    os.symlink(fake_binary, alias)
    with pytest.raises(
        ScannerError, match=re.escape("binary: path ancestor is a symlink")
    ):
        scanner.run_scan(str(alias / "nested"), str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_symlinked_checkout_ancestor(fake_binary, tmp_path, checkout_dir, config_dir):
    alias = tmp_path / "checkout-link"
    os.symlink(str(checkout_dir), alias)
    with pytest.raises(
        ScannerError, match=re.escape("checkout: path ancestor is a symlink")
    ):
        scanner.run_scan(fake_binary, str(alias / "nested"), str(config_dir), "default")


def test_scan_rejects_symlinked_config_root_ancestor(
    fake_binary, checkout_dir, config_dir, tmp_path
):
    alias = tmp_path / "configs-alias"
    os.symlink(str(config_dir), alias)
    with pytest.raises(
        ScannerError, match=re.escape("config_root: path ancestor is a symlink")
    ):
        scanner.run_scan(fake_binary, str(checkout_dir), str(alias / "nested"), "default")


def test_scan_rejects_missing_config_file(fake_binary, checkout_dir, config_dir):
    (config_dir / "gitleaks-custom.toml").unlink()
    with pytest.raises(ScannerError, match=re.escape("config: not accessible")):
        scanner.run_scan(fake_binary, str(checkout_dir), str(config_dir), "custom")


def test_scan_rejects_extend_path(fake_binary, checkout_dir, config_dir):
    content = '[extend]\npath = "/tmp/synthetic.toml"\nuseDefault = true\n'
    (config_dir / "gitleaks-custom.toml").write_text(content)
    with pytest.raises(ScannerError, match=re.escape("config: extend.path not allowed")):
        scanner.run_scan(fake_binary, str(checkout_dir), str(config_dir), "custom")


def test_scan_rejects_case_insensitive_extend_path(fake_binary, checkout_dir, config_dir):
    content = '[Extend]\nPath = "/tmp/synthetic.toml"\n'
    (config_dir / "gitleaks-custom.toml").write_text(content)
    with pytest.raises(ScannerError, match=re.escape("config: extend.path not allowed")):
        scanner.run_scan(fake_binary, str(checkout_dir), str(config_dir), "custom")


def test_scan_rejects_version_mismatch(tmp_path, checkout_dir, config_dir):
    binary = write_fake(tmp_path, "import sys\nprint('9.9.9')\nsys.exit(0)\n")
    with pytest.raises(ScannerError, match=re.escape("scanner: version mismatch")):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_version_check_failure(tmp_path, checkout_dir, config_dir):
    binary = write_fake(tmp_path, "import sys\nsys.exit(3)\n")
    with pytest.raises(ScannerError, match=re.escape("scanner: version check failed")):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_version_log_noise(tmp_path, checkout_dir, config_dir):
    body = (
        "import sys\n"
        "print('synthetic noise', file=sys.stderr)\n"
        f"print('{scanner.PINNED_VERSION}')\n"
        "sys.exit(0)\n"
    )
    binary = write_fake(tmp_path, body)
    with pytest.raises(ScannerError, match=re.escape("scanner: unexpected version output")):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_unexpected_exit_status(tmp_path, checkout_dir, config_dir):
    binary = fake_after_version(tmp_path, "sys.exit(1)")
    with pytest.raises(
        ScannerError, match=re.escape("scanner: unexpected exit status 1")
    ):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_garbage_log_on_findings(tmp_path, checkout_dir, config_dir):
    tail = 'print("synthetic noise", file=sys.stderr)\nsys.exit(23)'
    binary = fake_after_version(tmp_path, tail)
    with pytest.raises(
        ScannerError, match=re.escape("scanner: unexpected scanner output")
    ):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_log_on_clean_exit(tmp_path, checkout_dir, config_dir):
    binary = fake_after_version(tmp_path, 'print("synthetic noise", file=sys.stderr)')
    with pytest.raises(
        ScannerError, match=re.escape("scanner: unexpected scanner output")
    ):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_timeout(tmp_path, checkout_dir, config_dir, monkeypatch):
    binary = fake_after_version(tmp_path, "import time\ntime.sleep(60)")
    monkeypatch.setattr(scanner, "SCAN_TIMEOUT_SECONDS", 1)
    with pytest.raises(ScannerError, match=re.escape("scanner: timed out")):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")


def test_scan_rejects_oversized_report(tmp_path, checkout_dir, config_dir, monkeypatch):
    binary = fake_after_version(tmp_path, 'print("x" * 100000)')
    monkeypatch.setattr(scanner, "MAX_REPORT_BYTES", 10)
    with pytest.raises(
        ScannerError, match=re.escape("scanner: output exceeds size limit")
    ):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")


def test_scan_returns_expected_count_from_log(tmp_path, checkout_dir, config_dir):
    tail = (
        "import json\n"
        "payload = [{'RuleID': 'synthetic-probe', 'File': 'probe.txt',"
        " 'Secret': 'synthetic_x'}]\n"
        "print(json.dumps(payload))\n"
        'print("12:34AM WRN leaks found: 1", file=sys.stderr)\n'
        "sys.exit(23)"
    )
    binary = fake_after_version(tmp_path, tail)
    result = scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")
    assert result.exit_status == 23
    assert result.expected_count == 1
    assert json.loads(result.raw_report) == [
        {"RuleID": "synthetic-probe", "File": "probe.txt", "Secret": "synthetic_x"}
    ]


def test_scan_returns_multi_digit_expected_count(tmp_path, checkout_dir, config_dir):
    tail = (
        'print("1:02AM WRN leaks found: 12", file=sys.stderr)\n'
        "sys.exit(23)"
    )
    binary = fake_after_version(tmp_path, tail)
    result = scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")
    assert result.expected_count == 12


def test_scan_rejects_zero_count_log_on_findings(tmp_path, checkout_dir, config_dir):
    tail = (
        'print("12:34AM WRN leaks found: 0", file=sys.stderr)\n'
        "sys.exit(23)"
    )
    binary = fake_after_version(tmp_path, tail)
    with pytest.raises(
        ScannerError, match=re.escape("scanner: unexpected scanner output")
    ):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")


def test_contract_argv_shape(tmp_path, checkout_dir, config_dir):
    result, binary, capture = run_contract_scan(tmp_path, checkout_dir, config_dir)
    argv = capture["argv"]
    assert result.exit_status == 0
    assert result.expected_count == 0
    assert json.loads(result.raw_report) == []
    assert argv[0] == binary
    assert argv[1] == "dir"
    assert argv[2:4] == ["--config", str(config_dir / "gitleaks-default.toml")]
    assert argv[4:6] == ["--exit-code", "23"]
    assert "--ignore-gitleaks-allow" in argv
    ignore_path = argv[argv.index("--gitleaks-ignore-path") + 1]
    assert os.path.isabs(ignore_path)
    assert argv[argv.index("--report-format") + 1] == "json"
    assert argv[argv.index("--report-path") + 1] == "-"
    assert argv[argv.index("--log-level") + 1] == "warn"
    assert "--no-banner" in argv
    assert "--no-color" in argv
    assert argv[argv.index("--max-decode-depth") + 1] == "0"
    assert argv[-4:] == ["--max-archive-depth", "0", "--", "."]


def test_contract_empty_env_and_checkout_cwd(tmp_path, checkout_dir, config_dir):
    _, _, capture = run_contract_scan(tmp_path, checkout_dir, config_dir)
    assert capture["env"] == {}
    assert os.path.realpath(capture["cwd"]) == os.path.realpath(str(checkout_dir))


def test_contract_hmac_and_config_env_not_inherited(
    tmp_path, checkout_dir, config_dir, monkeypatch
):
    monkeypatch.setenv("GITLEAKS_EXCEPTION_HMAC_KEY", "synthetic-key-material")
    monkeypatch.setenv("GITLEAKS_EXCEPTION_HMAC_KEY_ID", "synthetic-key-1")
    monkeypatch.setenv("GITLEAKS_CONFIG", "/tmp/synthetic.toml")
    monkeypatch.setenv("GITLEAKS_CONFIG_TOML", "/tmp/synthetic.toml")
    _, _, capture = run_contract_scan(tmp_path, checkout_dir, config_dir)
    assert capture["env"] == {}
    for name in (
        "GITLEAKS_EXCEPTION_HMAC_KEY",
        "GITLEAKS_EXCEPTION_HMAC_KEY_ID",
        "GITLEAKS_CONFIG",
        "GITLEAKS_CONFIG_TOML",
    ):
        assert name not in capture["env"]


@pytest.mark.skipif(not REAL_FIXTURES, reason="gitleaks binary or configs missing")
def test_clean_scan_returns_empty_report(clean_snapshot):
    result = scanner.run_scan(str(BINARY), str(clean_snapshot), str(CONFIGS), "default")
    assert result.exit_status == 0
    assert result.expected_count == 0
    assert json.loads(result.raw_report) == []


@pytest.mark.skipif(not REAL_FIXTURES, reason="gitleaks binary or configs missing")
def test_findings_scan_returns_custom_rule_finding(leaky_snapshot):
    result = scanner.run_scan(str(BINARY), str(leaky_snapshot), str(CONFIGS), "custom")
    assert result.exit_status == 23
    assert result.expected_count == 1
    findings = json.loads(result.raw_report)
    assert [finding["RuleID"] for finding in findings] == ["synthetic-probe"]

@pytest.mark.parametrize("outcome", ["success", "timeout", "failure", "oversize"])
def test_private_storage_lifetime(tmp_path, checkout_dir, config_dir, monkeypatch, outcome):
    import stat
    import subprocess

    storage = tmp_path / "protected"
    storage.mkdir()
    monkeypatch.setattr(scanner.tempfile, "tempdir", str(storage))
    binary = fake_after_version(tmp_path, "print('[]')")
    original = subprocess.run
    checked = []

    def inspect(argv, **kwargs):
        handles = [kwargs["stdout"], kwargs["stderr"]]
        paths = [Path(os.readlink(f"/proc/self/fd/{stream.fileno()}")) for stream in handles]
        if argv[1] == "dir":
            paths.append(Path(argv[argv.index("--gitleaks-ignore-path") + 1]))
        for path in paths:
            assert path.parent.parent == storage
            assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        checked.append(argv[1])
        if argv[1] == "dir":
            if outcome == "timeout":
                raise subprocess.TimeoutExpired(argv, 1)
            if outcome == "failure":
                raise OSError()
            if outcome == "oversize":
                kwargs["stdout"].truncate(scanner.MAX_REPORT_BYTES + 1)
        return original(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", inspect)
    args = (binary, str(checkout_dir), str(config_dir), "default")
    if outcome == "success":
        scanner.run_scan(*args)
    else:
        with pytest.raises(ScannerError):
            scanner.run_scan(*args)
    assert checked == ["version", "dir"]
    assert not list(storage.iterdir())


def test_storage_inside_checkout_refused(tmp_path, checkout_dir, config_dir, monkeypatch):
    alias = tmp_path / "tmp-alias"
    alias.symlink_to(checkout_dir)
    monkeypatch.setattr(scanner.tempfile, "tempdir", str(alias))
    binary = fake_after_version(tmp_path, "print('[]')")
    with pytest.raises(ScannerError, match="temporary storage"):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")
    assert not list(checkout_dir.iterdir())


def test_cleanup_failure_is_fatal(tmp_path, checkout_dir, config_dir, monkeypatch):
    original = scanner.shutil.rmtree

    def fail_cleanup(path):
        original(path)
        raise PermissionError()

    binary = fake_after_version(tmp_path, "print('[]')")
    monkeypatch.setattr(scanner.shutil, "rmtree", fail_cleanup)
    with pytest.raises(ScannerError, match="cleanup failed"):
        scanner.run_scan(binary, str(checkout_dir), str(config_dir), "default")
